package gateway

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/LORE-AILabs/tsgateway/internal/audit"
	"github.com/LORE-AILabs/tsgateway/internal/auth"
	"github.com/LORE-AILabs/tsgateway/internal/httputil"
	"github.com/LORE-AILabs/tsgateway/internal/netutil"
)

// Server hosts the loopback-only tsgateway HTTP/1.1 API server.
type Server struct {
	mgr             *Manager
	httpSrv         *http.Server
	listener        net.Listener
	slots           chan struct{}
	shellDisable    chan struct{}
	manageDisable   chan struct{}
	approvalDisable chan struct{}
	attested        *attestedListener
}

// NewServer binds exclusively to 127.0.0.1:<port> (port 0 for tests) with Slowloris and concurrency protections.
func NewServer(mgr *Manager, port int) (*Server, error) {
	ln, err := netutil.ListenLoopback(port)
	if err != nil {
		return nil, err
	}
	s := newServerHandler(mgr)
	s.listener = ln
	s.httpSrv = newHTTPServer(s)
	s.attested, err = s.newAttestedListener(mgr.GatewayConfig().ApprovalAttestedListener)
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	mgr.AddInternalReservedPort(s.Port())
	return s, nil
}

func newServerHandler(mgr *Manager) *Server {
	maxConc := mgr.GatewayConfig().Security.MaxConcurrentHTTP
	if maxConc <= 0 {
		maxConc = 64
	}
	return &Server{
		mgr:             mgr,
		slots:           make(chan struct{}, maxConc),
		shellDisable:    make(chan struct{}, 1),
		manageDisable:   make(chan struct{}, 1),
		approvalDisable: make(chan struct{}, 1),
	}
}

func newHTTPServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           httputil.WithWriteDeadline(handler),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       httputil.RequestReadTimeout,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 * 1024,
	}
}

func (s *Server) Addr() string { return s.listener.Addr().String() }
func (s *Server) Port() int    { return s.listener.Addr().(*net.TCPAddr).Port }

// Serve begins accepting requests until Shutdown is called.
func (s *Server) Serve() error {
	err := s.httpSrv.Serve(s.listener)
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

// Shutdown gracefully stops accepting new connections and waits up to timeout for active requests.
func (s *Server) Shutdown(ctx context.Context) error {
	if s.attested != nil {
		done := make(chan error, 1)
		go func() { done <- shutdownListener(ctx, s.attested.server, s.attested.listener) }()
		return errors.Join(shutdownListener(ctx, s.httpSrv, s.listener), <-done)
	}
	return s.httpSrv.Shutdown(ctx)
}

func shutdownListener(ctx context.Context, srv *http.Server, ln net.Listener) error {
	err := srv.Shutdown(ctx)
	// Shutdown only closes listeners after Serve has registered them.
	_ = ln.Close()
	if err != nil {
		_ = srv.Close()
	}
	return err
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()

	var emergency chan struct{}
	var ignoreEmergencyBody bool
	if r.Method == http.MethodPost {
		switch r.URL.Path {
		case "/shell/disable":
			emergency = s.shellDisable
			ignoreEmergencyBody = true
		case "/manage/disable":
			emergency = s.manageDisable
			ignoreEmergencyBody = true
		case "/approvals/disable":
			emergency = s.approvalDisable
		}
	}
	if emergency != nil {
		if ignoreEmergencyBody {
			httputil.IgnoreRequestBody(w, r)
		}
	} else {
		if !takeRequestSlot(w, r, s.slots) {
			return
		}
		defer func() { <-s.slots }()
	}

	defer func() {
		if rec := recover(); rec != nil {
			s.recordHTTPAudit(r, auth.Principal{}, audit.Event{
				Kind:      "request",
				Method:    r.Method,
				Path:      r.URL.Path,
				Status:    http.StatusInternalServerError,
				ErrorCode: "internal_panic",
			})
			httputil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "internal_error"})
		}
	}()

	// 1. Authenticate Bearer token. The legacy listener also checks its global login allowlist here.
	var principal auth.Principal
	var err error
	if _, ok := attestedIdentityFrom(r); ok {
		principal, err = s.mgr.Auth().AuthenticateBearer(r)
	} else {
		principal, err = s.mgr.Auth().Authenticate(r)
	}
	if err != nil {
		s.recordHTTPAudit(r, principal, audit.Event{
			Kind:          "auth_denied",
			Method:        r.Method,
			Path:          r.URL.Path,
			Status:        http.StatusUnauthorized,
			ErrorCode:     "unauthorized",
			LatencyMS:     time.Since(start).Milliseconds(),
			TailscaleUser: principal.TailscaleUser,
		})
		httputil.WriteError(w, httputil.NewError(http.StatusUnauthorized, "unauthorized", ""))
		return
	}

	// 2. Route prefix resolution.
	rawPath := r.URL.Path
	trimmed := strings.TrimPrefix(rawPath, "/")
	prefix, _, _ := strings.Cut(trimmed, "/")

	var (
		status          int
		errCode         string
		auditDetail     string
		approvalID      string
		svcName         string
		triggerShutdown bool
	)

	switch {
	case prefix == "approvals":
		svcName = "approvals"
		if !isUnifiedApproverPath(rawPath) {
			if !principal.IsApprover() {
				status, errCode = s.denyScope(w, r, start, principal, svcName)
				return
			}
			status, errCode = httputil.WriteError(w, httputil.NewError(http.StatusNotFound, "route_not_found", ""))
		} else {
			bundle, ok := s.authorizeUnifiedApprover(w, r, start, principal)
			if !ok {
				return
			}
			principal = bundle.auditPrincipal()
			if emergency != nil {
				if !takeRequestSlot(w, r, emergency) {
					return
				}
				defer func() { <-emergency }()
			}
			status, errCode = s.serveUnifiedApprover(w, r, bundle)
		}

	case prefix == "manage":
		svcName = "manage"
		if isManageApproverPath(rawPath) {
			if !principal.IsManageApprover() {
				status, errCode = s.denyScope(w, r, start, principal, svcName)
				return
			}
			if !s.authorizeApprover(w, r, start, &principal, svcName) {
				return
			}
			if emergency != nil {
				if !takeRequestSlot(w, r, emergency) {
					return
				}
				defer func() { <-emergency }()
			}
			status, errCode = s.serveManageApprover(w, r, principal)
		} else {
			if rawPath == "/manage/restart" || rawPath == "/manage/system/info" {
				if !principal.AllowsManageRestart() {
					status, errCode = s.denyScope(w, r, start, principal, svcName)
					return
				}
			} else if !principal.Allows("provision", "") {
				status, errCode = s.denyScope(w, r, start, principal, svcName)
				return
			}
			status, errCode, auditDetail, triggerShutdown = s.serveManage(w, r, principal, &approvalID)
		}

	case prefix == "shell":
		svcName = "shell"
		if isShellApproverPath(rawPath) {
			if !principal.IsShellApprover() {
				status, errCode = s.denyScope(w, r, start, principal, svcName)
				return
			}
			if !s.authorizeApprover(w, r, start, &principal, svcName) {
				return
			}
			if emergency != nil {
				if !takeRequestSlot(w, r, emergency) {
					return
				}
				defer func() { <-emergency }()
			}
			status, errCode = s.serveShellApprover(w, r, principal)
		} else {
			if !principal.AllowsShell() {
				status, errCode = s.denyScope(w, r, start, principal, svcName)
				return
			}
			status, errCode = s.serveShell(w, r, principal, &approvalID)
		}

	case prefix == "system":
		svcName = "system"
		if !principal.AllowsRestart() {
			status, errCode = s.denyScope(w, r, start, principal, svcName)
			return
		}
		status, errCode, auditDetail, triggerShutdown = s.serveSystem(w, r, principal)

	default:
		status, errCode = httputil.WriteError(w, httputil.NewError(http.StatusNotFound, "route_not_found", ""))
	}

	s.recordHTTPAudit(r, principal, audit.Event{
		Kind:          "request",
		Service:       svcName,
		Method:        r.Method,
		Path:          rawPath,
		Status:        status,
		ErrorCode:     errCode,
		LatencyMS:     time.Since(start).Milliseconds(),
		TokenLabel:    principal.Label,
		TailscaleUser: principal.TailscaleUser,
		Detail:        auditDetail,
		TokenID:       principal.ID, ApprovalID: approvalID,
	})
	if triggerShutdown {
		go s.mgr.TriggerRestartShutdown()
	}
}

func takeRequestSlot(w http.ResponseWriter, r *http.Request, slots chan struct{}) bool {
	select {
	case slots <- struct{}{}:
		return true
	default:
		httputil.IgnoreRequestBody(w, r)
		httputil.WriteJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "gateway_busy"})
		return false
	}
}

func (s *Server) denyScope(w http.ResponseWriter, r *http.Request, start time.Time, p auth.Principal, svcName string) (int, string) {
	s.recordHTTPAudit(r, p, audit.Event{
		Kind:          "auth_denied",
		Service:       svcName,
		Method:        r.Method,
		Path:          r.URL.Path,
		Status:        http.StatusForbidden,
		ErrorCode:     "forbidden",
		LatencyMS:     time.Since(start).Milliseconds(),
		TokenLabel:    p.Label,
		TailscaleUser: p.TailscaleUser,
	})
	return httputil.WriteError(w, httputil.NewError(http.StatusForbidden, "forbidden", "Token scope does not allow this service."))
}

func (s *Server) denyApprover(w http.ResponseWriter, r *http.Request, start time.Time, p auth.Principal, svcName, code, detail string) {
	s.recordHTTPAudit(r, p, audit.Event{
		Kind:          "auth_denied",
		Service:       svcName,
		Method:        r.Method,
		Path:          r.URL.Path,
		Status:        http.StatusForbidden,
		ErrorCode:     code,
		LatencyMS:     time.Since(start).Milliseconds(),
		TokenLabel:    p.Label,
		TailscaleUser: p.TailscaleUser,
	})
	httputil.WriteError(w, httputil.NewError(http.StatusForbidden, "forbidden", detail))
}
