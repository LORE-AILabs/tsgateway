package admin

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/LORE-AILabs/tsgateway/internal/gateway"
)

func testAdmin(t *testing.T, mgr *gateway.Manager) *Server {
	t.Helper()
	s, err := newServer(mgr, "test", "127.0.0.1:32123")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func adminRequest(s *Server, method, target, body string) *http.Request {
	return httptest.NewRequest(method, s.origin()+target, strings.NewReader(body))
}

func apiRequest(s *Server, method, target, body string, cookie *http.Cookie, proof, csrf string) *http.Request {
	r := adminRequest(s, method, target, body)
	if cookie != nil {
		r.AddCookie(cookie)
	}
	if proof != "" {
		r.Header.Set(sessionProofHeader, proof)
	}
	if csrf != "" {
		r.Header.Set("X-CSRF-Token", csrf)
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	return r
}

func loginRequest(s *Server, code string) *http.Request {
	body, _ := json.Marshal(map[string]string{"code": code})
	r := adminRequest(s, http.MethodPost, "/auth", string(body))
	r.Header.Set("Origin", s.origin())
	r.Header.Set("Content-Type", "application/json")
	return r
}

func serve(s *Server, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func issueCode(t *testing.T, s *Server) string {
	t.Helper()
	link, err := s.IssueLoginURL()
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(link)
	if err != nil || u.Scheme != "http" || u.Host != s.Addr() || u.Path != "/" || u.RawQuery != "" || !strings.HasPrefix(u.Fragment, "code=") {
		t.Fatal("invalid login link shape")
	}
	code := strings.TrimPrefix(u.Fragment, "code=")
	requireSecret(t, code)
	return code
}

func requireSecret(t *testing.T, value string) {
	t.Helper()
	if b, err := base64.RawURLEncoding.DecodeString(value); err != nil || len(b) != 32 {
		t.Fatal("expected a base64url secret with 32 random bytes")
	}
}

func requireStatus(t *testing.T, w *httptest.ResponseRecorder, status int) {
	t.Helper()
	if w.Code != status {
		t.Fatalf("status = %d, want %d", w.Code, status)
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("response may be cached")
	}
}

func requireAdminError(t *testing.T, w *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	requireStatus(t, w, status)
	var data map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &data); err != nil || len(data) != 1 || data["error"] != code {
		t.Fatalf("expected only the %s error", code)
	}
	if w.Header().Get("Set-Cookie") != "" || w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("denial returned a cookie or CORS allowance")
	}
}

func requireLogin(t *testing.T, w *httptest.ResponseRecorder) (*http.Cookie, string) {
	t.Helper()
	requireStatus(t, w, http.StatusOK)
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatal("expected a single login cookie")
	}
	cookie := cookies[0]
	if cookie.Name != sessionCookieName || !cookie.HttpOnly || cookie.Path != "/" || cookie.Domain != "" ||
		cookie.SameSite != http.SameSiteStrictMode || cookie.Expires.IsZero() {
		t.Fatal("invalid login cookie attributes")
	}
	var data map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &data); err != nil || len(data) != 1 {
		t.Fatal("expected only the session proof in the login response")
	}
	proof := data["session_proof"]
	requireSecret(t, cookie.Value)
	requireSecret(t, proof)
	if proof == cookie.Value || strings.Contains(w.Header().Get("Set-Cookie"), proof) {
		t.Fatal("proof and cookie are insufficiently separated")
	}
	return cookie, proof
}

func TestAdminLoginRequestValidation(t *testing.T) {
	s := testAdmin(t, nil)
	code := issueCode(t, s)
	for _, tc := range []struct {
		name, method, body, mediaType string
		change                        func(*http.Request)
		status                        int
		errorCode                     string
	}{
		{name: "wrong host first", method: http.MethodGet, change: func(r *http.Request) { r.Host = "localhost:32123" }, status: 421, errorCode: "invalid_admin_host"},
		{name: "old GET exchange", method: http.MethodGet, status: 405, errorCode: "method_not_allowed"},
		{name: "missing origin", change: func(r *http.Request) { r.Header.Del("Origin") }, status: 403, errorCode: "invalid_admin_origin"},
		{name: "wrong origin port", change: func(r *http.Request) { r.Header.Set("Origin", "http://127.0.0.1:32124") }, status: 403, errorCode: "invalid_admin_origin"},
		{name: "duplicate origin", change: func(r *http.Request) { r.Header.Add("Origin", s.origin()) }, status: 403, errorCode: "invalid_admin_origin"},
		{name: "wrong media type", mediaType: "text/plain", status: 415, errorCode: "unsupported_media_type"},
		{name: "no media type", change: func(r *http.Request) { r.Header.Del("Content-Type") }, status: 415, errorCode: "unsupported_media_type"},
		{name: "oversized", body: strings.Repeat(" ", maxLoginBody+1), status: 413, errorCode: "body_too_large"},
		{name: "malformed", body: `{"code":`, status: 400, errorCode: "invalid_json"},
		{name: "non-UTF-8", body: `{"code":"` + "\xff" + `"}`, status: 400, errorCode: "invalid_json"},
		{name: "array", body: `[]`, status: 400, errorCode: "invalid_json"},
		{name: "null object", body: `null`, status: 400, errorCode: "invalid_json"},
		{name: "unknown field", body: `{"unknown":"value"}`, status: 400, errorCode: "invalid_json"},
		{name: "wrong casing", body: `{"Code":"value"}`, status: 400, errorCode: "invalid_json"},
		{name: "duplicate field", body: `{"code":"a","code":"b"}`, status: 400, errorCode: "invalid_json"},
		{name: "null field", body: `{"code":null}`, status: 400, errorCode: "invalid_json"},
		{name: "nonstring field", body: `{"code":1}`, status: 400, errorCode: "invalid_json"},
		{name: "trailing JSON", body: `{"code":"value"} {}`, status: 400, errorCode: "invalid_json"},
		{name: "missing code", body: `{}`, status: 401, errorCode: "invalid_or_expired_code"},
		{name: "empty code", body: `{"code":""}`, status: 401, errorCode: "invalid_or_expired_code"},
		{name: "unknown code", body: `{"code":"wrong"}`, status: 401, errorCode: "invalid_or_expired_code"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := loginRequest(s, code)
			if tc.method != "" {
				r.Method = tc.method
				r.URL.RawQuery = url.Values{"code": {code}}.Encode()
			}
			if tc.body != "" {
				r.Body = io.NopCloser(strings.NewReader(tc.body))
			}
			if tc.mediaType != "" {
				r.Header.Set("Content-Type", tc.mediaType)
			}
			if tc.change != nil {
				tc.change(r)
			}
			requireAdminError(t, serve(s, r), tc.status, tc.errorCode)
			if s.session != nil || len(s.codes) != 1 {
				t.Fatal("failed exchange changed the login state")
			}
		})
	}
	r := loginRequest(s, code)
	body := `{"code":"` + code + `"}`
	r.Body = io.NopCloser(strings.NewReader(body + strings.Repeat(" ", maxLoginBody-len(body))))
	r.Header.Set("Content-Type", "application/json; charset=utf-8")
	requireLogin(t, serve(s, r))
}

func TestAdminStaticAllowlist(t *testing.T) {
	s := testAdmin(t, nil)
	for _, path := range []string{"/", "/app.js", "/style.css"} {
		w := serve(s, adminRequest(s, http.MethodGet, path, ""))
		requireStatus(t, w, http.StatusOK)
		if w.Header().Get("Content-Security-Policy") == "" || w.Header().Get("X-Frame-Options") != "DENY" ||
			w.Header().Get("Referrer-Policy") != "no-referrer" || w.Header().Get("Set-Cookie") != "" {
			t.Fatalf("unexpected headers for %s", path)
		}
		requireAdminError(t, serve(s, adminRequest(s, http.MethodHead, path, "")), http.StatusMethodNotAllowed, "method_not_allowed")
		r := adminRequest(s, http.MethodGet, path, "")
		r.Host = "127.0.0.1:32124"
		requireAdminError(t, serve(s, r), http.StatusMisdirectedRequest, "invalid_admin_host")
	}
	for _, path := range []string{"/index.html", "/ui/app.js", "/unknown"} {
		requireStatus(t, serve(s, adminRequest(s, http.MethodGet, path, "")), http.StatusNotFound)
	}
}

func TestAdminCookieOnlyDenialMatrix(t *testing.T) {
	// A nil manager makes any privileged dispatch that accesses it fail the test.
	s := testAdmin(t, nil)
	cookie, _ := requireLogin(t, serve(s, loginRequest(s, issueCode(t, s))))
	active := s.session
	pending := issueCode(t, s)

	for _, tc := range []struct {
		method string
		paths  []string
	}{
		{http.MethodGet, []string{
			"/api/session", "/api/status", "/api/shell/config", "/api/shell/transcripts",
			"/api/shell/transcripts?id=test", "/api/tokens", "/api/audit", "/api/unregistered",
		}},
		{http.MethodPost, []string{
			"/api/remote-config/toggle", "/api/remote-config/approve",
			"/api/remote-config/reject", "/api/shell/toggle", "/api/shell/approve", "/api/shell/reject",
			"/api/shell/kill-all", "/api/shell/processes/kill", "/api/shell/config", "/api/shell/credentials",
			"/api/shell/credentials/delete", "/api/shell/verify-user", "/api/shell/workdir/reenroll",
			"/api/experimental/panic-off",
			"/api/tokens/master/rotate", "/api/tokens/scoped/create", "/api/tokens/scoped/revoke",
			"/api/autostart", "/api/logout",
		}},
		{http.MethodOptions, []string{"/api/session"}},
	} {
		for _, path := range tc.paths {
			t.Run(tc.method+" "+path, func(t *testing.T) {
				req := apiRequest(s, tc.method, path, "", cookie, "", "")
				requireAdminError(t, serve(s, req), http.StatusForbidden, "admin_session_proof_required")
				if s.session != active || len(s.codes) != 1 || s.codes[pending].IsZero() {
					t.Fatal("cookie-only request changed the session or pending login")
				}
			})
		}
	}
	r := loginRequest(s, "")
	r.AddCookie(cookie)
	requireAdminError(t, serve(s, r), http.StatusUnauthorized, "invalid_or_expired_code")
}

func TestAdminSessionReplacementAndLogout(t *testing.T) {
	s := testAdmin(t, nil)
	oldCookie, oldProof := requireLogin(t, serve(s, loginRequest(s, issueCode(t, s))))
	oldCSRF := s.session.csrf
	code, staleCode := issueCode(t, s), issueCode(t, s)
	cookie, proof := requireLogin(t, serve(s, loginRequest(s, code)))
	csrf := s.session.csrf
	if cookie.Value == oldCookie.Value || proof == oldProof || csrf == oldCSRF {
		t.Fatal("replacement did not rotate all credentials")
	}
	requireAdminError(t, serve(s, loginRequest(s, staleCode)), http.StatusUnauthorized, "invalid_or_expired_code")

	for _, tc := range []struct {
		name       string
		cookie     *http.Cookie
		proof      string
		extraProof string
		status     int
		code       string
	}{
		{"old cookie alone", oldCookie, "", "", 401, "admin_auth_required"},
		{"pre-upgrade cookie", &http.Cookie{Name: sessionCookieName, Value: "pre-upgrade"}, proof, "", 401, "admin_auth_required"},
		{"old proof", cookie, oldProof, "", 403, "admin_session_proof_required"},
		{"wrong proof", cookie, "wrong", "", 403, "admin_session_proof_required"},
		{"duplicate proof", cookie, proof, proof, 403, "admin_session_proof_required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := apiRequest(s, http.MethodGet, "/api/session", "", tc.cookie, tc.proof, "")
			if tc.extraProof != "" {
				r.Header.Add(sessionProofHeader, tc.extraProof)
			}
			requireAdminError(t, serve(s, r), tc.status, tc.code)
		})
	}
	r := apiRequest(s, http.MethodGet, "/api/session?session_proof="+proof, "", cookie, "", "")
	requireAdminError(t, serve(s, r), http.StatusForbidden, "admin_session_proof_required")

	pending := issueCode(t, s)
	logout := func(c *http.Cookie, p, x string) *httptest.ResponseRecorder {
		return serve(s, apiRequest(s, http.MethodPost, logoutPath, "", c, p, x))
	}
	requireAdminError(t, logout(oldCookie, oldProof, oldCSRF), http.StatusUnauthorized, "admin_auth_required")
	requireAdminError(t, logout(cookie, oldProof, oldCSRF), http.StatusForbidden, "admin_session_proof_required")
	requireAdminError(t, logout(cookie, proof, oldCSRF), http.StatusForbidden, "csrf_invalid")
	requireAdminError(t, serve(s, apiRequest(s, http.MethodGet, logoutPath, "", cookie, proof, "")), http.StatusMethodNotAllowed, "method_not_allowed")
	if len(s.codes) != 1 || s.session == nil {
		t.Fatal("stale or invalid logout changed the active login")
	}
	w := logout(cookie, proof, csrf)
	requireStatus(t, w, http.StatusNoContent)
	deleted := w.Result().Cookies()
	if w.Body.Len() != 0 || len(deleted) != 1 || deleted[0].Name != cookie.Name || deleted[0].Path != cookie.Path ||
		deleted[0].Domain != cookie.Domain || deleted[0].Value != "" || deleted[0].MaxAge >= 0 ||
		!deleted[0].HttpOnly || deleted[0].SameSite != cookie.SameSite || !deleted[0].Expires.Before(cookie.Expires) {
		t.Fatal("logout did not expire the corresponding cookie")
	}
	requireAdminError(t, logout(cookie, proof, csrf), http.StatusUnauthorized, "admin_auth_required")
	requireAdminError(t, serve(s, apiRequest(s, http.MethodGet, "/api/session", "", cookie, proof, "")), http.StatusUnauthorized, "admin_auth_required")
	requireAdminError(t, serve(s, loginRequest(s, pending)), http.StatusUnauthorized, "invalid_or_expired_code")
}

func TestAdminAbsoluteExpiry(t *testing.T) {
	s := testAdmin(t, nil)
	start := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	now := start
	s.now = func() time.Time { return now }
	expired := issueCode(t, s)
	now = start.Add(60 * time.Second)
	requireAdminError(t, serve(s, loginRequest(s, expired)), http.StatusUnauthorized, "invalid_or_expired_code")

	valid := issueCode(t, s)
	now = now.Add(60*time.Second - time.Nanosecond)
	cookie, proof := requireLogin(t, serve(s, loginRequest(s, valid)))
	deadline := now.Add(24 * time.Hour)
	if !cookie.Expires.Equal(deadline.Truncate(time.Second)) {
		t.Fatal("cookie expiry did not match the absolute server deadline at HTTP date precision")
	}
	probe := func() *httptest.ResponseRecorder {
		return serve(s, apiRequest(s, http.MethodGet, "/api/unregistered", "", cookie, proof, ""))
	}
	now = deadline.Add(-time.Nanosecond)
	requireStatus(t, probe(), http.StatusNotFound)
	now = deadline
	requireAdminError(t, probe(), http.StatusUnauthorized, "admin_auth_required")
	if s.session != nil {
		t.Fatal("expired session remained installed")
	}
}

func TestAdminEntropyFailureLeavesSessionAndCode(t *testing.T) {
	s := testAdmin(t, nil)
	requireLogin(t, serve(s, loginRequest(s, issueCode(t, s))))
	active := s.session
	code := issueCode(t, s)
	reader := s.entropy
	s.entropy = io.MultiReader(strings.NewReader(strings.Repeat("x", 32)), iotest.ErrReader(errors.New("entropy unavailable")))
	requireAdminError(t, serve(s, loginRequest(s, code)), http.StatusServiceUnavailable, "admin_login_unavailable")
	if link, err := s.IssueLoginURL(); link != "" || err == nil {
		t.Fatal("login issuance succeeded without entropy")
	}
	if s.session != active || len(s.codes) != 1 || s.codes[code].IsZero() {
		t.Fatal("entropy failure changed the login state")
	}
	s.entropy = reader
	requireLogin(t, serve(s, loginRequest(s, code)))
}

func TestAdminShutdownClearsLogins(t *testing.T) {
	s := testAdmin(t, nil)
	cookie, proof := requireLogin(t, serve(s, loginRequest(s, issueCode(t, s))))
	code := issueCode(t, s)
	if err := s.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if link, err := s.IssueLoginURL(); link != "" || err == nil {
		t.Fatal("login issuance succeeded after shutdown")
	}
	if s.session != nil || len(s.codes) != 0 {
		t.Fatal("shutdown retained a credential")
	}
	for _, server := range []*Server{s, testAdmin(t, nil)} {
		requireAdminError(t, serve(server, loginRequest(server, code)), http.StatusUnauthorized, "invalid_or_expired_code")
		req := apiRequest(server, http.MethodGet, "/api/session", "", cookie, proof, "")
		requireAdminError(t, serve(server, req), http.StatusUnauthorized, "admin_auth_required")
	}
}

func TestAdminConcurrentRedemption(t *testing.T) {
	s := testAdmin(t, nil)
	code := issueCode(t, s)
	other := issueCode(t, s)
	a, b := serveTogether(s, loginRequest(s, code), loginRequest(s, code))
	if b.Code == http.StatusOK {
		a, b = b, a
	}
	requireLogin(t, a)
	requireAdminError(t, b, http.StatusUnauthorized, "invalid_or_expired_code")
	requireAdminError(t, serve(s, loginRequest(s, other)), http.StatusUnauthorized, "invalid_or_expired_code")
}

func TestAdminConcurrentReplacementAndLogout(t *testing.T) {
	s := testAdmin(t, nil)
	cookie, proof := requireLogin(t, serve(s, loginRequest(s, issueCode(t, s))))
	logout := apiRequest(s, http.MethodPost, logoutPath, "", cookie, proof, s.session.csrf)
	replace := loginRequest(s, issueCode(t, s))
	newLogin, loggedOut := serveTogether(s, replace, logout)
	if newLogin.Code == http.StatusOK {
		c, p := requireLogin(t, newLogin)
		requireAdminError(t, loggedOut, http.StatusUnauthorized, "admin_auth_required")
		requireStatus(t, serve(s, apiRequest(s, http.MethodGet, "/api/unregistered", "", c, p, "")), http.StatusNotFound)
	} else {
		requireStatus(t, loggedOut, http.StatusNoContent)
		requireAdminError(t, newLogin, http.StatusUnauthorized, "invalid_or_expired_code")
		if s.session != nil {
			t.Fatal("logout won but a session remained installed")
		}
	}
}

func serveTogether(s *Server, a, b *http.Request) (*httptest.ResponseRecorder, *httptest.ResponseRecorder) {
	start := make(chan struct{})
	first := make(chan *httptest.ResponseRecorder, 1)
	second := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		<-start
		first <- serve(s, a)
	}()
	go func() {
		<-start
		second <- serve(s, b)
	}()
	close(start)
	return <-first, <-second
}
