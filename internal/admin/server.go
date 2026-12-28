package admin

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/LORE-AILabs/tsgateway/internal/gateway"
	"github.com/LORE-AILabs/tsgateway/internal/httputil"
	"github.com/LORE-AILabs/tsgateway/internal/netutil"
)

//go:embed ui/*
var uiFiles embed.FS

const (
	sessionCookieName  = "tg_admin_session"
	sessionProofHeader = "X-TG-Admin-Session"
	oneTimeCodeTTL     = 60 * time.Second
	sessionTTL         = 24 * time.Hour
	maxLoginBody       = 1024
	logoutPath         = "/api/logout"
)

type adminSession struct {
	id, proof, csrf string
	expires         time.Time
}

// Server serves the Tailnet-inaccessible local management Web UI on an ephemeral 127.0.0.1:0 port.
type Server struct {
	mgr      *gateway.Manager
	version  string
	httpSrv  *http.Server
	listener net.Listener
	addr     string
	staticFS http.Handler
	now      func() time.Time
	entropy  io.Reader

	mu      sync.Mutex
	session *adminSession
	codes   map[string]time.Time
	closed  bool
}

// NewServer binds exclusively on 127.0.0.1:0 (random ephemeral port separate from Tailscale Serve's 18789).
func NewServer(mgr *gateway.Manager, version string) (*Server, error) {
	ln, err := netutil.ListenLoopback(0)
	if err != nil {
		return nil, err
	}
	s, err := newServer(mgr, version, ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	s.listener = ln
	if mgr != nil {
		mgr.AddInternalReservedPort(s.Port())
	}
	return s, nil
}

func newServer(mgr *gateway.Manager, version, addr string) (*Server, error) {
	sub, err := fs.Sub(uiFiles, "ui")
	if err != nil {
		return nil, err
	}
	s := &Server{
		mgr:      mgr,
		version:  version,
		addr:     addr,
		staticFS: http.FileServer(http.FS(sub)),
		now:      time.Now,
		entropy:  rand.Reader,
		codes:    make(map[string]time.Time),
	}
	s.httpSrv = &http.Server{
		Handler:           httputil.WithWriteDeadline(s),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       httputil.RequestReadTimeout,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 * 1024,
	}
	return s, nil
}

func (s *Server) randomSecret() (string, error) {
	var b [32]byte
	if _, err := io.ReadFull(s.entropy, b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func (s *Server) Addr() string   { return s.addr }
func (s *Server) Port() int      { return s.listener.Addr().(*net.TCPAddr).Port }
func (s *Server) origin() string { return "http://" + s.addr }

// IssueLoginURL creates a single-use 60-second link with the code in the URL fragment.
func (s *Server) IssueLoginURL() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return "", errors.New("admin server is closed")
	}
	code, err := s.randomSecret()
	if err != nil {
		return "", errors.New("could not generate an admin login code")
	}
	now := s.now()
	for code, expires := range s.codes {
		if !now.Before(expires) {
			delete(s.codes, code)
		}
	}
	s.codes[code] = now.Add(oneTimeCodeTTL)
	return fmt.Sprintf("%s/#code=%s", s.origin(), code), nil
}

func (s *Server) redeemCode(code string) (*adminSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	expires, ok := s.codes[code]
	if s.closed || !ok {
		return nil, nil
	}
	if !s.now().Before(expires) {
		delete(s.codes, code)
		return nil, nil
	}
	session := &adminSession{}
	for _, value := range []*string{&session.id, &session.proof, &session.csrf} {
		secret, err := s.randomSecret()
		if err != nil {
			return nil, err
		}
		*value = secret
	}
	now := s.now()
	if !now.Before(expires) {
		delete(s.codes, code)
		return nil, nil
	}
	session.expires = now.Add(sessionTTL)
	s.session = session
	clear(s.codes)
	return session, nil
}

func secretMatches(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func (s *Server) authorize(r *http.Request, logout bool) (*adminSession, int, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	session := s.session
	if session != nil && !s.now().Before(session.expires) {
		s.session = nil
		session = nil
	}
	cookie, err := r.Cookie(sessionCookieName)
	if session == nil || err != nil || !secretMatches(cookie.Value, session.id) {
		return nil, http.StatusUnauthorized, "admin_auth_required"
	}
	proof := r.Header.Values(sessionProofHeader)
	if len(proof) != 1 || !secretMatches(proof[0], session.proof) {
		return nil, http.StatusForbidden, "admin_session_proof_required"
	}
	if r.Method != http.MethodGet && !secretMatches(r.Header.Get("X-CSRF-Token"), session.csrf) {
		return nil, http.StatusForbidden, "csrf_invalid"
	}
	if logout {
		s.session = nil
		clear(s.codes)
	}
	return session, 0, ""
}

func (s *Server) Serve() error {
	err := s.httpSrv.Serve(s.listener)
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	s.closed = true
	s.session = nil
	clear(s.codes)
	s.mu.Unlock()
	if s.listener != nil {
		defer s.listener.Close()
	}
	return s.httpSrv.Shutdown(ctx)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; frame-ancestors 'none'")
	w.Header().Set("Cache-Control", "no-store")

	switch {
	case r.Host != s.addr:
		writeAdminError(w, http.StatusMisdirectedRequest, "invalid_admin_host")
	case r.URL.Path == "/auth":
		s.exchangeLogin(w, r)
	case strings.HasPrefix(r.URL.Path, "/api/"):
		logout := r.URL.Path == logoutPath && r.Method == http.MethodPost
		session, status, code := s.authorize(r, logout)
		if session == nil {
			writeAdminError(w, status, code)
			return
		}
		s.serveAPI(w, r, session)
	case r.URL.Path == "/" || r.URL.Path == "/app.js" || r.URL.Path == "/style.css":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			writeAdminError(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		s.staticFS.ServeHTTP(w, r)
	default:
		http.NotFound(w, r)
	}
}

func writeAdminError(w http.ResponseWriter, status int, code string) {
	httputil.WriteJSON(w, status, map[string]string{"error": code})
}

func (s *Server) exchangeLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeAdminError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	origins := r.Header.Values("Origin")
	if len(origins) != 1 || origins[0] != s.origin() {
		writeAdminError(w, http.StatusForbidden, "invalid_admin_origin")
		return
	}
	contentTypes := r.Header.Values("Content-Type")
	if len(contentTypes) != 1 {
		writeAdminError(w, http.StatusUnsupportedMediaType, "unsupported_media_type")
		return
	}
	mediaType, _, err := mime.ParseMediaType(contentTypes[0])
	if err != nil || mediaType != "application/json" {
		writeAdminError(w, http.StatusUnsupportedMediaType, "unsupported_media_type")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxLoginBody)
	body, err := io.ReadAll(r.Body)
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeAdminError(w, http.StatusRequestEntityTooLarge, "body_too_large")
		return
	}
	if err != nil || !utf8.Valid(body) {
		writeAdminError(w, http.StatusBadRequest, "invalid_json")
		return
	}
	code, valid := parseLoginCode(string(body))
	if !valid {
		writeAdminError(w, http.StatusBadRequest, "invalid_json")
		return
	}
	session, err := s.redeemCode(code)
	if err != nil {
		writeAdminError(w, http.StatusServiceUnavailable, "admin_login_unavailable")
		return
	}
	if session == nil {
		writeAdminError(w, http.StatusUnauthorized, "invalid_or_expired_code")
		return
	}
	cookie := adminCookie()
	cookie.Value = session.id
	cookie.Expires = session.expires
	http.SetCookie(w, cookie)
	httputil.WriteJSON(w, http.StatusOK, map[string]string{"session_proof": session.proof})
}

// Read at most one exact field and require the whole input to be one object.
func parseLoginCode(body string) (string, bool) {
	dec := json.NewDecoder(strings.NewReader(body))
	if token, err := dec.Token(); err != nil || token != json.Delim('{') {
		return "", false
	}
	var code *string
	if dec.More() {
		if field, err := dec.Token(); err != nil || field != "code" {
			return "", false
		}
		if err := dec.Decode(&code); err != nil || code == nil {
			return "", false
		}
	}
	if token, err := dec.Token(); err != nil || token != json.Delim('}') {
		return "", false
	}
	if _, err := dec.Token(); err != io.EOF {
		return "", false
	}
	if code == nil {
		return "", true
	}
	return *code, true
}

func adminCookie() *http.Cookie {
	return &http.Cookie{
		Name:     sessionCookieName,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	}
}
