package gateway

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/LORE-AILabs/tsgateway/internal/approvalrelay"
	"github.com/LORE-AILabs/tsgateway/internal/audit"
	"github.com/LORE-AILabs/tsgateway/internal/auth"
	"github.com/LORE-AILabs/tsgateway/internal/config"
	"github.com/LORE-AILabs/tsgateway/internal/httputil"
	"github.com/LORE-AILabs/tsgateway/internal/netutil"
)

type attestedListener struct {
	server   *http.Server
	listener net.Listener
}

func (s *Server) newAttestedListener(c config.ApprovalAttestedConfig) (*attestedListener, error) {
	if !c.Enabled {
		return nil, nil
	}
	cert, clientCAs, err := netutil.LoadTLSIdentity(c.CertFile, c.KeyFile, c.ClientCAFile)
	if err != nil {
		return nil, fmt.Errorf("approval_attested_listener: %w", err)
	}
	ln, err := netutil.ListenLoopback(c.Port)
	if err != nil {
		return nil, fmt.Errorf("approval_attested_listener: %w", err)
	}
	server := newHTTPServer(http.HandlerFunc(s.serveAttested))
	server.DisableGeneralOptionsHandler = true
	return &attestedListener{
		server: server,
		listener: tls.NewListener(ln, &tls.Config{
			Certificates: []tls.Certificate{cert},
			ClientAuth:   tls.RequireAndVerifyClientCert,
			ClientCAs:    clientCAs,
			MinVersion:   tls.VersionTLS12,
		}),
	}, nil
}

// ServeAttested begins accepting mTLS approval requests if the listener is enabled.
func (s *Server) ServeAttested() error {
	if s.attested == nil {
		return nil
	}
	err := s.attested.server.Serve(s.attested.listener)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

type attestedIdentityKey struct{}

type attestedIdentity struct {
	user string
	node string
}

func attestedIdentityFrom(r *http.Request) (attestedIdentity, bool) {
	identity, ok := r.Context().Value(attestedIdentityKey{}).(attestedIdentity)
	return identity, ok
}

func singleAssertion(h http.Header, name string) string {
	values := h.Values(name)
	if len(values) != 1 || strings.TrimSpace(values[0]) == "" || strings.Contains(values[0], ",") {
		return ""
	}
	return values[0]
}

// serveAttested is installed only on the TLS listener after mTLS configuration.
func (s *Server) serveAttested(w http.ResponseWriter, r *http.Request) {
	if !approvalrelay.Allows(r) {
		httputil.IgnoreRequestBody(w, r)
		httputil.WriteError(w, httputil.NewError(http.StatusNotFound, "route_not_found", ""))
		return
	}
	identity := attestedIdentity{
		user: strings.TrimSpace(singleAssertion(r.Header, approvalrelay.UserHeader)),
		node: singleAssertion(r.Header, approvalrelay.NodeHeader),
	}
	s.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), attestedIdentityKey{}, identity)))
}

func (s *Server) authorizeApprover(w http.ResponseWriter, r *http.Request, start time.Time, p *auth.Principal, service string) bool {
	if identity, ok := attestedIdentityFrom(r); ok {
		enrollment := config.VerifiedApprover{
			Scope:         "approve:" + service,
			TailscaleUser: strings.ToLower(identity.user),
			StableNodeID:  identity.node,
		}
		if identity.user == "" || identity.node == "" || !slices.Contains(s.mgr.cfg.Security.VerifiedApprovers, enrollment) ||
			!s.mgr.Auth().CheckAllowedTailscaleUser(identity.user) {
			s.denyApprover(w, r, start, *p, service, "approver_identity_denied", "Verified Tailscale identity is not allowed to approve this scope.")
			return false
		}
		p.TailscaleUser = identity.user
		p.VerifiedDevice = true
		return true
	}
	if s.mgr.cfg.LegacyApprovalRetired(service, start) {
		s.denyApprover(w, r, start, *p, service, "approver_legacy_retired", "This scope requires the verified approval ingress.")
		return false
	}
	if !s.mgr.Auth().CheckApproverTailscaleUser(*p) {
		s.denyApprover(w, r, start, *p, service, "approver_user_denied", "Tailscale user is not allowed to approve requests.")
		return false
	}
	return true
}

func (s *Server) recordHTTPAudit(r *http.Request, p auth.Principal, event audit.Event) {
	if identity, ok := attestedIdentityFrom(r); ok {
		event.Transport = "attested_mtls"
		event.VerifiedUser = identity.user
		event.VerifiedNode = identity.node
		event.TokenID = p.ID
		event.TailscaleUser = ""
	}
	s.mgr.Audit().Record(event)
}
