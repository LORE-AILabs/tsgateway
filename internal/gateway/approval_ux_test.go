package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LORE-AILabs/tsgateway/internal/approvalrelay"
	"github.com/LORE-AILabs/tsgateway/internal/audit"
	"github.com/LORE-AILabs/tsgateway/internal/auth"
	"github.com/LORE-AILabs/tsgateway/internal/config"
)

func TestApprovalRequestTTLUnified15MinutesByDefault(t *testing.T) {
	root := t.TempDir()
	state := t.TempDir()
	workDir := t.TempDir()
	paths := config.BuildPaths(root, state)

	// Simulate an existing gateway.json without explicit manage/shell TTL fields.
	if err := os.MkdirAll(filepath.Dir(paths.ConfigFile), 0o700); err != nil {
		t.Fatal(err)
	}
	rawCfg := `{
  "port": 18789,
  "security": {
    "max_concurrent_http": 64
  },
  "shell": {
    "enabled": true,
    "run_as_user": ".\\muse-shell",
    "working_dir": ` + mustJSON(t, workDir) + `
  }
}`
	if err := os.WriteFile(paths.ConfigFile, []byte(rawCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadGatewayConfig(paths.ConfigFile)
	if err != nil {
		t.Fatalf("LoadGatewayConfig: %v", err)
	}
	cfg.Port = 0

	authMgr, _, err := auth.NewManager(paths.MasterTokenFile, paths.ScopedTokensFile, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	auditLog, err := audit.Open(paths.AuditLogFile)
	if err != nil {
		t.Fatal(err)
	}
	defer auditLog.Close()

	mgr, err := NewManagerWithShellBackend(paths, cfg, authMgr, auditLog, &stubShellBackend{})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	if got := mgr.Snapshot().ManageRequestTTLMinutes; got != 15 {
		t.Fatalf("snapshot ManageRequestTTLMinutes = %d, want 15", got)
	}
	if got := mgr.Snapshot().Shell.Config.EffectiveRequestTTLMinutes(); got != 15 {
		t.Fatalf("snapshot shell effective TTL = %d, want 15", got)
	}

	mReq, mOut, err := mgr.RequestManageAccess("ttl check manage", "muse", "")
	if err != nil || mOut != approvalOutcomeCreated {
		t.Fatalf("RequestManageAccess: out=%s err=%v", mOut, err)
	}
	mDur := mReq.ExpiresAt.Sub(mReq.CreatedAt)
	if mDur != 15*time.Minute {
		t.Fatalf("manage request TTL = %v, want 15m", mDur)
	}

	sReq, sOut, err := mgr.RequestShellAccess("ttl check shell", "whoami", "muse", "")
	if err != nil || sOut != approvalOutcomeCreated {
		t.Fatalf("RequestShellAccess: out=%s err=%v", sOut, err)
	}
	sDur := sReq.ExpiresAt.Sub(sReq.CreatedAt)
	if sDur != 15*time.Minute {
		t.Fatalf("shell request TTL = %v, want 15m", sDur)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestUnifiedApprovalsIsolationAndDualTokenFlow(t *testing.T) {
	env := newRestartTestEnv(t)
	defer env.cleanup()

	masterTok := testMaster(t, env.authMgr)
	_, starTok, _ := env.authMgr.CreateScoped("star", []string{"*"}, time.Hour)
	_, provTok, _ := env.authMgr.CreateScoped("muse-prov", []string{"provision"}, time.Hour)
	_, restartTok, _ := env.authMgr.CreateScoped("ops-restart", []string{"restart"}, 0)
	_, shellTok, _ := env.authMgr.CreateScoped("muse-shell", []string{"shell"}, 0)
	_, appManageTok, _ := env.authMgr.CreateScoped("iphone-manage", []string{"approve:manage"}, 0)
	_, appShellTok, _ := env.authMgr.CreateScoped("iphone-shell", []string{"approve:shell"}, 0)

	callDual := func(method, path, primaryTok, secondaryTok, tsUser string, body any) (*http.Response, []byte) {
		t.Helper()
		var r io.Reader
		if body != nil {
			switch v := body.(type) {
			case string:
				r = strings.NewReader(v)
			default:
				b, _ := json.Marshal(v)
				r = bytes.NewReader(b)
			}
		}
		req, err := http.NewRequest(method, "http://"+env.srv.Addr()+path, r)
		if err != nil {
			t.Fatal(err)
		}
		if primaryTok != "" {
			req.Header.Set("Authorization", "Bearer "+primaryTok)
		}
		if secondaryTok != "" {
			req.Header.Set(approvalrelay.SecondaryAuthHeader, "Bearer "+secondaryTok)
		}
		if tsUser != "" {
			req.Header.Set("Tailscale-User-Login", tsUser)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := env.srv.testClient().Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp, raw
	}

	// 1. Non-approver tokens MUST receive 403 on all /approvals/* routes.
	for name, tok := range map[string]string{
		"master":    masterTok,
		"wildcard":  starTok,
		"provision": provTok,
		"restart":   restartTok,
		"shell":     shellTok,
	} {
		for _, ep := range []struct {
			m, p string
			body any
		}{
			{http.MethodGet, "/approvals/requests", nil},
			{http.MethodPost, "/approvals/enable", map[string]any{"request_id": "11111111-1111-4111-8111-111111111111"}},
			{http.MethodPost, "/approvals/reject", map[string]any{"request_id": "11111111-1111-4111-8111-111111111111"}},
			{http.MethodPost, "/approvals/disable", nil},
			{http.MethodGet, "/approvals/unknown", nil},
		} {
			resp, _ := callDual(ep.m, ep.p, tok, "", "", ep.body)
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("%s on %s %s expected 403, got %d", name, ep.m, ep.p, resp.StatusCode)
			}
		}
	}

	// 2. Fail-closed validation of X-Secondary-Authorization (invalid / wrong scope / duplicate scope).
	if resp, _ := callDual(http.MethodGet, "/approvals/requests", appManageTok, "invalid-secondary-token-12345678901234567890", "", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("invalid secondary token expected 401, got %d", resp.StatusCode)
	}
	if resp, _ := callDual(http.MethodGet, "/approvals/requests", appManageTok, provTok, "", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("non-approver secondary token expected 403, got %d", resp.StatusCode)
	}
	if resp, _ := callDual(http.MethodGet, "/approvals/requests", appManageTok, appManageTok, "", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("duplicate approve:manage secondary token expected 403, got %d", resp.StatusCode)
	}

	// 3. Create both pending requests (/manage and /shell).
	mReq, _, err := env.mgr.RequestManageAccess("manage batch reason", "muse", "")
	if err != nil {
		t.Fatal(err)
	}
	sReq, _, err := env.mgr.RequestShellAccess("shell batch reason", "Get-Location", "muse", "")
	if err != nil {
		t.Fatal(err)
	}

	// 4. Single approve:manage token sees ONLY manage (zero shell leakage) and CANNOT touch shell.
	resp, raw := callDual(http.MethodGet, "/approvals/requests", appManageTok, "", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("single manage GET /approvals/requests failed: %d %s", resp.StatusCode, string(raw))
	}
	var listBody map[string]any
	if err := json.Unmarshal(raw, &listBody); err != nil {
		t.Fatal(err)
	}
	if _, hasShell := listBody["shell"]; hasShell {
		t.Fatalf("approve:manage-only response MUST NOT include shell data: %s", string(raw))
	}
	if strings.Contains(string(raw), sReq.ID) || strings.Contains(string(raw), "shell batch reason") {
		t.Fatalf("approve:manage-only response leaked shell pending request: %s", string(raw))
	}
	if int(listBody["pending_count"].(float64)) != 1 {
		t.Fatalf("expected pending_count=1 for manage-only, got %s", string(raw))
	}

	// Attempting to approve/reject/disable shell with only approve:manage MUST fail 403 without mutating manage either.
	if resp, _ := callDual(http.MethodPost, "/approvals/enable", appManageTok, "", "", map[string]any{"target": "shell", "request_id": sReq.ID}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("approve:manage enabling shell expected 403, got %d", resp.StatusCode)
	}
	if resp, _ := callDual(http.MethodPost, "/approvals/enable", appManageTok, "", "", map[string]any{
		"requests": []map[string]any{
			{"target": "manage", "request_id": mReq.ID},
			{"target": "shell", "request_id": sReq.ID},
		},
	}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("batch with unauthorized shell target expected 403, got %d", resp.StatusCode)
	}
	if env.mgr.RemoteConfigEnabled() || env.mgr.ShellEnabled() {
		t.Fatal("failed upfront authorization must not mutate either gate")
	}
	if resp, _ := callDual(http.MethodPost, "/approvals/disable", appManageTok, "", "", map[string]any{"targets": []string{"manage", "shell"}}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("disable with unauthorized shell target expected 403, got %d", resp.StatusCode)
	}

	// Single approve:shell token sees ONLY shell and CANNOT touch manage.
	resp, raw = callDual(http.MethodGet, "/approvals/requests", appShellTok, "", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("single shell GET /approvals/requests failed: %d %s", resp.StatusCode, string(raw))
	}
	if strings.Contains(string(raw), mReq.ID) || strings.Contains(string(raw), "manage batch reason") {
		t.Fatalf("approve:shell-only response leaked manage pending request: %s", string(raw))
	}
	if resp, _ := callDual(http.MethodPost, "/approvals/enable", appShellTok, "", "", map[string]any{"target": "manage", "request_id": mReq.ID}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("approve:shell enabling manage expected 403, got %d", resp.StatusCode)
	}

	// 5. Dual-token (order-independent: shell primary + manage secondary) lists BOTH and batch-approves BOTH!
	resp, raw = callDual(http.MethodGet, "/approvals/requests", appShellTok, appManageTok, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("dual GET /approvals/requests failed: %d %s", resp.StatusCode, string(raw))
	}
	if !strings.Contains(string(raw), mReq.ID) || !strings.Contains(string(raw), sReq.ID) {
		t.Fatalf("dual GET /approvals/requests missing pending requests: %s", string(raw))
	}
	if err := json.Unmarshal(raw, &listBody); err != nil {
		t.Fatal(err)
	}
	if int(listBody["pending_count"].(float64)) != 2 {
		t.Fatalf("expected pending_count=2, got %s", string(raw))
	}

	// Batch approve BOTH in one request (even with target omitted on one item to verify authorized-scope lookup).
	resp, raw = callDual(http.MethodPost, "/approvals/enable", appManageTok, appShellTok, "", map[string]any{
		"requests": []map[string]any{
			{"target": "manage", "request_id": mReq.ID},
			{"request_id": sReq.ID},
		},
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"all_succeeded":true`) {
		t.Fatalf("dual batch enable failed: %d %s", resp.StatusCode, string(raw))
	}
	if !env.mgr.RemoteConfigEnabled() || !env.mgr.ShellEnabled() {
		t.Fatalf("both gates should be enabled: manage=%v shell=%v", env.mgr.RemoteConfigEnabled(), env.mgr.ShellEnabled())
	}

	// 6. Dual-token POST /approvals/disable (empty body -> disables BOTH) works even when regular HTTP slots are saturated!
	// Saturate all regular s.slots to prove emergency stop slot bypass.
	drained := 0
	for drained < cap(env.srv.slots) {
		env.srv.slots <- struct{}{}
		drained++
	}
	resp, raw = callDual(http.MethodPost, "/approvals/disable", appManageTok, appShellTok, "", nil)
	for i := 0; i < drained; i++ {
		<-env.srv.slots
	}
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"ok":true`) {
		t.Fatalf("emergency POST /approvals/disable while slots full failed: %d %s", resp.StatusCode, string(raw))
	}
	if env.mgr.RemoteConfigEnabled() || env.mgr.ShellEnabled() {
		t.Fatalf("both gates must be OFF after unified disable: manage=%v shell=%v", env.mgr.RemoteConfigEnabled(), env.mgr.ShellEnabled())
	}

	// 7. Partial failure in batch enable (manage expired, shell valid) -> 200 with ok=false, partial=true, shell enabled.
	mReq2, _, err := env.mgr.RequestManageAccess("expiring manage", "muse", "")
	if err != nil {
		t.Fatal(err)
	}
	sReq2, _, err := env.mgr.RequestShellAccess("valid shell", "whoami", "muse", "")
	if err != nil {
		t.Fatal(err)
	}
	env.mgr.manageGate.mu.Lock()
	env.mgr.manageGate.pending.ExpiresAt = time.Now().Add(-time.Second)
	env.mgr.manageGate.mu.Unlock()
	env.mgr.RunMonitorTick(context.Background())

	resp, raw = callDual(http.MethodPost, "/approvals/enable", appManageTok, appShellTok, "", map[string]any{
		"requests": []map[string]any{
			{"target": "manage", "request_id": mReq2.ID},
			{"target": "shell", "request_id": sReq2.ID},
		},
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"partial":true`) || !strings.Contains(string(raw), `"request_expired"`) {
		t.Fatalf("expected partial batch response, got %d %s", resp.StatusCode, string(raw))
	}
	if env.mgr.RemoteConfigEnabled() || !env.mgr.ShellEnabled() {
		t.Fatalf("expected manage=false shell=true after partial enable, got manage=%v shell=%v", env.mgr.RemoteConfigEnabled(), env.mgr.ShellEnabled())
	}

	// Targeted disable of shell only via POST /approvals/disable {"targets":["shell"]}.
	resp, raw = callDual(http.MethodPost, "/approvals/disable", appManageTok, appShellTok, "", map[string]any{"targets": []string{"shell"}})
	if resp.StatusCode != http.StatusOK || env.mgr.ShellEnabled() {
		t.Fatalf("targeted shell disable failed: %d %s", resp.StatusCode, string(raw))
	}

	// 8. Dual batch reject.
	mReq3, _, _ := env.mgr.RequestManageAccess("rej manage", "muse", "")
	sReq3, _, _ := env.mgr.RequestShellAccess("rej shell", "whoami", "muse", "")
	resp, raw = callDual(http.MethodPost, "/approvals/reject", appManageTok, appShellTok, "", map[string]any{
		"requests": []map[string]any{
			{"target": "manage", "request_id": mReq3.ID, "reason": "nope manage"},
			{"target": "shell", "request_id": sReq3.ID, "reason": "nope shell"},
		},
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"all_succeeded":true`) {
		t.Fatalf("dual batch reject failed: %d %s", resp.StatusCode, string(raw))
	}

	// 9. Audit hygiene: zero plaintext token secrets logged anywhere.
	events := env.auditLog.Recent(200, "", "")
	blob, _ := json.Marshal(events)
	auditStr := string(blob)
	for _, secret := range []string{masterTok, starTok, provTok, restartTok, shellTok, appManageTok, appShellTok} {
		if strings.Contains(auditStr, secret) {
			t.Fatalf("audit log leaked plaintext token!")
		}
	}
}

func TestUnifiedApprovalsAttestedPerScopeEnrollment(t *testing.T) {
	// Enroll iPhone for approve:manage ONLY (not approve:shell).
	cfg := config.DefaultGatewayConfig()
	cfg.Security.VerifiedApprovers = []config.VerifiedApprover{
		{Scope: "approve:manage", TailscaleUser: "alice@example.com", StableNodeID: "nPhone"},
	}
	s := newApprovalTestServer(t, cfg, []string{"alice@example.com"})
	_, manageBearer := issueApprovalTestToken(t, s, "approve:manage")
	_, shellBearer := issueApprovalTestToken(t, s, "approve:shell")

	// Single approve:manage on /approvals/requests succeeds via attested listener.
	r1 := httptest.NewRequest(http.MethodGet, "/approvals/requests", nil)
	r1.Header.Set("Authorization", manageBearer)
	r1.Header.Set(approvalrelay.UserHeader, "alice@example.com")
	r1.Header.Set(approvalrelay.NodeHeader, "nPhone")
	w1 := httptest.NewRecorder()
	s.serveAttested(w1, r1)
	if w1.Code != http.StatusOK {
		t.Fatalf("enrolled manage on attested /approvals/requests expected 200, got %d %s", w1.Code, w1.Body)
	}

	// Adding unenrolled approve:shell as secondary header MUST be denied 403 approver_identity_denied.
	r2 := httptest.NewRequest(http.MethodGet, "/approvals/requests", nil)
	r2.Header.Set("Authorization", manageBearer)
	r2.Header.Set(approvalrelay.SecondaryAuthHeader, shellBearer)
	r2.Header.Set(approvalrelay.UserHeader, "alice@example.com")
	r2.Header.Set(approvalrelay.NodeHeader, "nPhone")
	w2 := httptest.NewRecorder()
	s.serveAttested(w2, r2)
	if w2.Code != http.StatusForbidden {
		t.Fatalf("unenrolled shell secondary on attested /approvals/requests expected 403, got %d %s", w2.Code, w2.Body)
	}

	// When both scopes are enrolled, dual attested /approvals/requests succeeds and records verified audit fields.
	cfg2 := config.DefaultGatewayConfig()
	cfg2.Security.VerifiedApprovers = []config.VerifiedApprover{
		{Scope: "approve:manage", TailscaleUser: "alice@example.com", StableNodeID: "nPhone"},
		{Scope: "approve:shell", TailscaleUser: "alice@example.com", StableNodeID: "nPhone"},
	}
	s2 := newApprovalTestServer(t, cfg2, []string{"alice@example.com"})
	tokM, mB := issueApprovalTestToken(t, s2, "approve:manage")
	tokS, sB := issueApprovalTestToken(t, s2, "approve:shell")
	r3 := httptest.NewRequest(http.MethodGet, "/approvals/requests", nil)
	r3.Header.Set("Authorization", mB)
	r3.Header.Set(approvalrelay.SecondaryAuthHeader, sB)
	r3.Header.Set(approvalrelay.UserHeader, "alice@example.com")
	r3.Header.Set(approvalrelay.NodeHeader, "nPhone")
	w3 := httptest.NewRecorder()
	s2.serveAttested(w3, r3)
	if w3.Code != http.StatusOK {
		t.Fatalf("dual enrolled attested /approvals/requests expected 200, got %d %s", w3.Code, w3.Body)
	}
	ev := s2.mgr.Audit().Recent(1, "", "")[0]
	if ev.Transport != "attested_mtls" || ev.VerifiedUser != "alice@example.com" || ev.VerifiedNode != "nPhone" || ev.TokenID != tokM.ID+"+"+tokS.ID {
		t.Fatalf("unexpected attested audit event: %+v", ev)
	}

	// Legacy per-scope retirement is enforced on /approvals/*: if manage is verified_only,
	// legacy /approvals/requests carrying approve:manage (as primary or secondary) is denied 403.
	cfg3 := config.DefaultGatewayConfig()
	cfg3.Security.LegacyApproval.Manage = config.LegacyApprovalVerifiedOnly
	s3 := newApprovalTestServer(t, cfg3, nil)
	_, mB3 := issueApprovalTestToken(t, s3, "approve:manage")
	_, sB3 := issueApprovalTestToken(t, s3, "approve:shell")

	rLegShell := httptest.NewRequest(http.MethodGet, "/approvals/requests", nil)
	rLegShell.Header.Set("Authorization", sB3)
	rLegShell.Header.Set("Tailscale-User-Login", "alice@example.com")
	wLegShell := httptest.NewRecorder()
	s3.ServeHTTP(wLegShell, rLegShell)
	if wLegShell.Code != http.StatusOK {
		t.Fatalf("unretired shell scope on legacy /approvals/requests expected 200, got %d %s", wLegShell.Code, wLegShell.Body)
	}

	rLegDual := httptest.NewRequest(http.MethodGet, "/approvals/requests", nil)
	rLegDual.Header.Set("Authorization", sB3)
	rLegDual.Header.Set(approvalrelay.SecondaryAuthHeader, mB3)
	rLegDual.Header.Set("Tailscale-User-Login", "alice@example.com")
	wLegDual := httptest.NewRecorder()
	s3.ServeHTTP(wLegDual, rLegDual)
	if wLegDual.Code != http.StatusForbidden {
		t.Fatalf("retired manage scope in secondary header on legacy /approvals/requests expected 403, got %d %s", wLegDual.Code, wLegDual.Body)
	}
}

func TestManageRestartIntegrationAndLegacyCompatibility(t *testing.T) {
	t.Run("manage restart requires gate ON and provision or master scope", func(t *testing.T) {
		env := newRestartTestEnv(t)
		defer env.cleanup()

		var spawnCount atomic.Int32
		shutdownCh := make(chan struct{}, 2)
		env.mgr.SetRestartHooks(RestartHooks{
			Spawn: func() (RestartSpawnResult, error) {
				spawnCount.Add(1)
				return RestartSpawnResult{PID: 55111, Breakaway: true}, nil
			},
			Shutdown: func() { shutdownCh <- struct{}{} },
		})

		masterTok := testMaster(t, env.authMgr)
		_, provTok, _ := env.authMgr.CreateScoped("muse-prov", []string{"provision"}, time.Hour)
		_, starTok, _ := env.authMgr.CreateScoped("star", []string{"*"}, time.Hour)
		_, restartTok, _ := env.authMgr.CreateScoped("legacy-restart", []string{"restart"}, 0)
		_, shellTok, _ := env.authMgr.CreateScoped("muse-shell", []string{"shell"}, 0)
		_, appManageTok, _ := env.authMgr.CreateScoped("iphone-manage", []string{"approve:manage"}, 0)
		_, appShellTok, _ := env.authMgr.CreateScoped("iphone-shell", []string{"approve:shell"}, 0)

		// 1. GET /manage/system/info works for provision & master even when /manage is OFF (post-restart check).
		for name, tok := range map[string]string{"master": masterTok, "provision": provTok} {
			resp, raw := env.call(http.MethodGet, "/manage/system/info", tok, nil)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("GET /manage/system/info with %s expected 200, got %d %s", name, resp.StatusCode, string(raw))
			}
			var info SystemInfo
			if err := json.Unmarshal(raw, &info); err != nil || info.Version != "v0.4.1-test" || info.PID != os.Getpid() {
				t.Fatalf("unexpected /manage/system/info payload: %s err=%v", string(raw), err)
			}
		}

		// Disallowed scopes get 403 on GET /manage/system/info and POST /manage/restart (even before gate check).
		for name, tok := range map[string]string{
			"wildcard":       starTok,
			"restart":        restartTok,
			"shell":          shellTok,
			"approve:manage": appManageTok,
			"approve:shell":  appShellTok,
		} {
			if resp, _ := env.call(http.MethodGet, "/manage/system/info", tok, nil); resp.StatusCode != http.StatusForbidden {
				t.Fatalf("GET /manage/system/info with %s expected 403, got %d", name, resp.StatusCode)
			}
			if resp, _ := env.call(http.MethodPost, "/manage/restart", tok, nil); resp.StatusCode != http.StatusForbidden {
				t.Fatalf("POST /manage/restart with %s expected 403, got %d", name, resp.StatusCode)
			}
		}

		// 2. While /manage is OFF, POST /manage/restart returns 503 remote_config_disabled for provision & master.
		for name, tok := range map[string]string{"master": masterTok, "provision": provTok} {
			resp, raw := env.call(http.MethodPost, "/manage/restart", tok, nil)
			if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(raw), `"remote_config_disabled"`) {
				t.Fatalf("POST /manage/restart while OFF with %s expected 503, got %d %s", name, resp.StatusCode, string(raw))
			}
		}
		if spawnCount.Load() != 0 {
			t.Fatalf("must not spawn while /manage is OFF, got %d", spawnCount.Load())
		}

		// 3. Open /manage via standard iPhone approval flow (POST /manage/request -> POST /manage/enable).
		resp, raw := env.call(http.MethodPost, "/manage/request", provTok, map[string]any{"reason": "gateway update restart"})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("POST /manage/request failed: %d %s", resp.StatusCode, string(raw))
		}
		var reqResp struct {
			Request ApprovalRequest `json:"request"`
		}
		_ = json.Unmarshal(raw, &reqResp)
		if resp, raw := env.call(http.MethodPost, "/manage/request", starTok, map[string]any{"reason": "check"}); resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "already_pending") {
			t.Fatalf("wildcard request: %d %s", resp.StatusCode, raw)
		}
		if resp, raw := env.call(http.MethodGet, "/manage/request/"+reqResp.Request.ID, starTok, nil); resp.StatusCode != http.StatusOK {
			t.Fatalf("wildcard request status: %d %s", resp.StatusCode, raw)
		}
		if resp, raw := env.call(http.MethodPost, "/manage/enable", appManageTok, map[string]any{"request_id": reqResp.Request.ID}); resp.StatusCode != http.StatusOK {
			t.Fatalf("POST /manage/enable failed: %d %s", resp.StatusCode, string(raw))
		}

		for _, path := range []string{"/manage/status", "/manage/schema"} {
			if resp, raw := env.call(http.MethodGet, path, starTok, nil); resp.StatusCode != http.StatusOK {
				t.Fatalf("wildcard %s: %d %s", path, resp.StatusCode, raw)
			}
		}

		// Even with /manage ON, wildcard/restart/shell/approver tokens MUST STILL get 403 on POST /manage/restart.
		for name, tok := range map[string]string{
			"wildcard":       starTok,
			"restart":        restartTok,
			"shell":          shellTok,
			"approve:manage": appManageTok,
			"approve:shell":  appShellTok,
		} {
			if resp, _ := env.call(http.MethodPost, "/manage/restart", tok, nil); resp.StatusCode != http.StatusForbidden {
				t.Fatalf("POST /manage/restart (ON) with %s expected 403, got %d", name, resp.StatusCode)
			}
		}

		// Strict body validation on POST /manage/restart.
		if resp, _ := env.call(http.MethodPost, "/manage/restart", provTok, `{"unknown":true}`); resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("POST /manage/restart invalid body expected 400, got %d", resp.StatusCode)
		}

		// 4. Busy guard applies identically on POST /manage/restart when /shell has an active background job.
		env.shellB.mu.Lock()
		env.shellB.blocking = true
		env.shellB.mu.Unlock()
		if _, err := env.mgr.ToggleShellDetailed(true); err != nil {
			t.Fatal(err)
		}
		if resp, raw := env.call(http.MethodPost, "/shell/exec", shellTok, map[string]any{"script": "sleep 60", "background": true}); resp.StatusCode != http.StatusAccepted {
			t.Fatalf("start bg shell job failed: %d %s", resp.StatusCode, string(raw))
		}
		if resp, raw := env.call(http.MethodPost, "/manage/restart", provTok, nil); resp.StatusCode != http.StatusConflict || !strings.Contains(string(raw), `"gateway_busy"`) {
			t.Fatalf("POST /manage/restart with busy shell expected 409 gateway_busy, got %d %s", resp.StatusCode, string(raw))
		}

		// 5. Override busy guard with {"force": true} via POST /manage/restart -> 202 Accepted + shutdown!
		resp, raw = env.call(http.MethodPost, "/manage/restart", provTok, map[string]any{"force": true})
		if resp.StatusCode != http.StatusAccepted || !strings.Contains(string(raw), `"child_pid":55111`) {
			t.Fatalf("POST /manage/restart force=true expected 202, got %d %s", resp.StatusCode, string(raw))
		}
		select {
		case <-shutdownCh:
		case <-time.After(2 * time.Second):
			t.Fatal("expected shutdown hook after POST /manage/restart")
		}
	})

	t.Run("legacy standalone restart token and /system/restart keep working unchanged while /manage is OFF", func(t *testing.T) {
		env := newRestartTestEnv(t)
		defer env.cleanup()

		shutdownCh := make(chan struct{}, 2)
		env.mgr.SetRestartHooks(RestartHooks{
			Spawn: func() (RestartSpawnResult, error) {
				return RestartSpawnResult{PID: 55222, Breakaway: true}, nil
			},
			Shutdown: func() { shutdownCh <- struct{}{} },
		})

		_, restartTok, err := env.authMgr.CreateScoped("gateway-restart-connector", []string{"restart"}, 0)
		if err != nil {
			t.Fatal(err)
		}

		// /manage is OFF (default), yet existing gateway-restart connector continues working unchanged.
		if env.mgr.RemoteConfigEnabled() {
			t.Fatal("/manage should start OFF")
		}
		if resp, raw := env.call(http.MethodGet, "/system/info", restartTok, nil); resp.StatusCode != http.StatusOK {
			t.Fatalf("legacy GET /system/info failed: %d %s", resp.StatusCode, string(raw))
		}
		if resp, raw := env.call(http.MethodPost, "/system/restart", restartTok, nil); resp.StatusCode != http.StatusAccepted || !strings.Contains(string(raw), `"child_pid":55222`) {
			t.Fatalf("legacy POST /system/restart failed: %d %s", resp.StatusCode, string(raw))
		}
		select {
		case <-shutdownCh:
		case <-time.After(2 * time.Second):
			t.Fatal("expected shutdown hook after legacy POST /system/restart")
		}
	})
}
