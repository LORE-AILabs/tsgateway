package gateway

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LORE-AILabs/tsgateway/internal/approvalrelay"
	"github.com/LORE-AILabs/tsgateway/internal/audit"
	"github.com/LORE-AILabs/tsgateway/internal/auth"
	"github.com/LORE-AILabs/tsgateway/internal/config"
)

func TestAttestedListenerRefusesMissingTLSMaterial(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.crt")
	listener, err := (&Server{}).newAttestedListener(config.ApprovalAttestedConfig{
		Enabled: true, Port: 18790, CertFile: path, KeyFile: path, ClientCAFile: path,
	})
	if listener != nil || err == nil || !strings.Contains(err.Error(), "read TLS certificate") {
		t.Fatalf("expected a startup error for missing TLS material, got %v, %v", listener, err)
	}
}

func newApprovalTestServer(t *testing.T, cfg config.GatewayConfig, users []string) *Server {
	t.Helper()
	authMgr := auth.NewMemoryManager(strings.Repeat("m", 43), users)
	authMgr.SetApproverTailscaleUsers([]string{"alice@example.com"})
	log, err := audit.Open("")
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := NewManager(config.BuildPaths(t.TempDir(), t.TempDir()), cfg, authMgr, log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mgr.Close)
	return newServerHandler(mgr)
}

func issueApprovalTestToken(t *testing.T, s *Server, scope string) (auth.ScopedToken, string) {
	t.Helper()
	token, raw, err := s.mgr.Auth().CreateScoped("test", []string{scope}, 0)
	if err != nil {
		t.Fatal(err)
	}
	return token, "Bearer " + raw
}

func TestAttestedApprovalIdentityAndScope(t *testing.T) {
	cfg := config.DefaultGatewayConfig()
	cfg.Security.VerifiedApprovers = []config.VerifiedApprover{{Scope: "approve:manage", TailscaleUser: "alice@example.com", StableNodeID: "nPhone"}}
	s := newApprovalTestServer(t, cfg, []string{"alice@example.com"})
	token, manage := issueApprovalTestToken(t, s, "approve:manage")
	_, shell := issueApprovalTestToken(t, s, "approve:shell")
	_, star := issueApprovalTestToken(t, s, "*")

	for _, tc := range []struct {
		name, service, bearer string
		user, node            []string
		want                  int
		code                  string
	}{
		{"enrolled", "manage", manage, []string{" ALICE@example.com "}, []string{"nPhone"}, 200, ""},
		{"wrong_node", "manage", manage, []string{"alice@example.com"}, []string{"nphone"}, 403, "approver_identity_denied"},
		{"wrong_login", "manage", manage, []string{"other@example.com"}, []string{"nPhone"}, 403, "approver_identity_denied"},
		{"missing", "manage", manage, nil, []string{"nPhone"}, 403, "approver_identity_denied"},
		{"empty", "manage", manage, []string{"alice@example.com"}, []string{" "}, 403, "approver_identity_denied"},
		{"duplicate", "manage", manage, []string{"alice@example.com", "alice@example.com"}, []string{"nPhone"}, 403, "approver_identity_denied"},
		{"combined", "manage", manage, []string{"alice@example.com"}, []string{"nPhone,nOther"}, 403, "approver_identity_denied"},
		{"wrong_enrollment_scope", "shell", shell, []string{"alice@example.com"}, []string{"nPhone"}, 403, "approver_identity_denied"},
		{"wrong_token_scope", "manage", shell, []string{"alice@example.com"}, []string{"nPhone"}, 403, "forbidden"},
		{"wildcard", "manage", star, []string{"alice@example.com"}, []string{"nPhone"}, 403, "forbidden"},
		{"no_token", "manage", "", []string{"alice@example.com"}, []string{"nPhone"}, 401, "unauthorized"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/"+tc.service+"/requests", nil)
			r.Header.Set("Authorization", tc.bearer)
			r.Header.Set("Tailscale-User-Login", "ignored@example.com")
			for _, user := range tc.user {
				r.Header.Add(approvalrelay.UserHeader, user)
			}
			for _, node := range tc.node {
				r.Header.Add(approvalrelay.NodeHeader, node)
			}
			w := httptest.NewRecorder()
			s.serveAttested(w, r)
			if w.Code != tc.want {
				t.Fatalf("got %d %s, want %d", w.Code, w.Body, tc.want)
			}
			event := s.mgr.Audit().Recent(1, "", "")[0]
			if event.ErrorCode != tc.code || event.Transport != "attested_mtls" || event.TailscaleUser != "" {
				t.Fatalf("incorrect audit event: %+v", event)
			}
			if tc.want == 200 && (event.VerifiedUser != "ALICE@example.com" || event.VerifiedNode != "nPhone" || event.TokenID != token.ID) {
				t.Fatalf("missing verified audit fields: %+v", event)
			}
		})
	}

	s.mgr.Auth().SetAllowedTailscaleUsers([]string{"other@example.com"})
	r := httptest.NewRequest(http.MethodGet, "/manage/requests", nil)
	r.Header.Set("Authorization", manage)
	r.Header.Set(approvalrelay.UserHeader, "alice@example.com")
	r.Header.Set(approvalrelay.NodeHeader, "nPhone")
	r.Header.Set("Tailscale-User-Login", "other@example.com")
	w := httptest.NewRecorder()
	s.serveAttested(w, r)
	if w.Code != 403 {
		t.Fatalf("global login allowlist accepted claimed legacy login: %d %s", w.Code, w.Body)
	}
}

func TestLegacyApprovalPolicyAndForgedAssertion(t *testing.T) {
	past := time.Now().Add(-time.Minute)
	future := time.Now().Add(24 * time.Hour)
	for _, tc := range []struct {
		name, login, service string
		mode                 config.LegacyApprovalMode
		until                *time.Time
		want                 int
		code                 string
	}{
		{"forged_assertion", "", "manage", "", nil, 403, "approver_user_denied"},
		{"default_allow", "ALICE@example.com", "manage", "", nil, 200, ""},
		{"explicit_allow", "alice@example.com", "manage", config.LegacyApprovalAllow, &future, 200, ""},
		{"explicit_retirement", "alice@example.com", "manage", config.LegacyApprovalVerifiedOnly, nil, 403, "approver_legacy_retired"},
		{"retirement_is_scoped", "alice@example.com", "shell", config.LegacyApprovalVerifiedOnly, nil, 200, ""},
		{"expired_manage", "alice@example.com", "manage", config.LegacyApprovalAllow, &past, 403, "approver_legacy_retired"},
		{"expired_shell", "alice@example.com", "shell", config.LegacyApprovalAllow, &past, 403, "approver_legacy_retired"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.DefaultGatewayConfig()
			cfg.Security.VerifiedApprovers = []config.VerifiedApprover{{Scope: "approve:manage", TailscaleUser: "alice@example.com", StableNodeID: "nPhone"}}
			cfg.Security.LegacyApproval.Manage = tc.mode
			cfg.LegacyApprovalUntil = tc.until
			s := newApprovalTestServer(t, cfg, nil)
			_, bearer := issueApprovalTestToken(t, s, "approve:"+tc.service)
			r := httptest.NewRequest(http.MethodGet, "/"+tc.service+"/requests", nil)
			r.Header.Set("Authorization", bearer)
			r.Header.Set("Tailscale-User-Login", tc.login)
			r.Header.Set(approvalrelay.UserHeader, "alice@example.com")
			r.Header.Set(approvalrelay.NodeHeader, "nPhone")
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("got %d %s, want %d", w.Code, w.Body, tc.want)
			}
			event := s.mgr.Audit().Recent(1, "", "")[0]
			if event.ErrorCode != tc.code || event.TailscaleUser != tc.login || event.VerifiedUser != "" || event.VerifiedNode != "" || event.Transport != "" {
				t.Fatalf("incorrect legacy audit event: %+v", event)
			}
		})
	}
}

func TestAttestedApprovalsUseMainGatewayState(t *testing.T) {
	cfg := config.DefaultGatewayConfig()
	cfg.ApprovalAttestedListener = config.ApprovalAttestedConfig{Enabled: true, Port: 18790}
	cfg.Security.LegacyApproval.Manage = config.LegacyApprovalVerifiedOnly
	cfg.Security.VerifiedApprovers = []config.VerifiedApprover{{Scope: "approve:manage", TailscaleUser: "alice@example.com", StableNodeID: "nPhone"}}
	s := newApprovalTestServer(t, cfg, nil)
	if !s.mgr.internalReserved[18790] || s.mgr.publicReservedPorts()[18790] {
		t.Fatal("attested port must be reserved internally")
	}
	_, approver := issueApprovalTestToken(t, s, "approve:manage")
	_, provision := issueApprovalTestToken(t, s, "provision")
	call := func(handler http.HandlerFunc, method, path, bearer, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", bearer)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set(approvalrelay.UserHeader, "alice@example.com")
		r.Header.Set(approvalrelay.NodeHeader, "nPhone")
		w := httptest.NewRecorder()
		handler(w, r)
		return w
	}
	for _, route := range []struct{ method, path string }{
		{"GET", "/health"}, {"POST", "/manage/request"}, {"GET", "/shell/status"}, {"POST", "/system/restart"},
		{"GET", "/manage/disable"}, {"HEAD", "/shell/requests"}, {"GET", "/manage/%72equests"},
	} {
		if w := call(s.serveAttested, route.method, route.path, provision, ""); w.Code != 404 {
			t.Fatalf("attested %s %s got %d %s", route.method, route.path, w.Code, w.Body)
		}
	}
	if w := call(s.ServeHTTP, "POST", "/manage/request", provision, `{"reason":"verify shared state"}`); w.Code != http.StatusCreated {
		t.Fatalf("main listener could not submit request: %d %s", w.Code, w.Body)
	}
	requests, _, _, _, _ := s.mgr.PendingManageRequests()
	if len(requests) != 1 {
		t.Fatalf("expected one pending request, got %v", requests)
	}
	if w := call(s.serveAttested, "GET", "/manage/requests", approver, ""); w.Code != 200 || !strings.Contains(w.Body.String(), requests[0].ID) {
		t.Fatalf("attested listener could not list main request: %d %s", w.Code, w.Body)
	}
	if w := call(s.serveAttested, "POST", "/manage/enable", approver, fmt.Sprintf(`{"request_id":%q}`, requests[0].ID)); w.Code != 200 || !s.mgr.RemoteConfigEnabled() {
		t.Fatalf("attested listener could not enable main gate: %d %s", w.Code, w.Body)
	}
	if s.mgr.Snapshot().RemoteConfigApprovalSource != approvalVerified {
		t.Fatal("verified transport provenance missing")
	}
	if w := call(s.serveAttested, "POST", "/manage/disable", approver, ""); w.Code != 200 || s.mgr.RemoteConfigEnabled() {
		t.Fatalf("attested listener could not disable main gate: %d %s", w.Code, w.Body)
	}
}
