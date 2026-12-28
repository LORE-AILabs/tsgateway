package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LORE-AILabs/tsgateway/internal/audit"
	"github.com/LORE-AILabs/tsgateway/internal/auth"
	"github.com/LORE-AILabs/tsgateway/internal/config"
)

func TestManageIPhoneApprovalFlowAndIsolation(t *testing.T) {
	paths := config.BuildPaths(t.TempDir(), t.TempDir())
	cfg := config.DefaultGatewayConfig()
	cfg.Port = 0
	cfg.Security.ManageRequestTTLMinutes = 10

	authMgr, _, err := auth.NewManager(paths.MasterTokenFile, paths.ScopedTokensFile, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	auditLog, err := audit.Open(paths.AuditLogFile)
	if err != nil {
		t.Fatal(err)
	}
	defer auditLog.Close()

	mgr, err := NewManager(paths, cfg, authMgr, auditLog)
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	var notifyMu sync.Mutex
	var notifications []string
	mgr.SetHooks(func(title, msg string) {
		notifyMu.Lock()
		notifications = append(notifications, title+": "+msg)
		notifyMu.Unlock()
	}, nil)

	srv, err := integrationServer(t, mgr)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve() }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	masterTok := testMaster(t, authMgr)
	_, starTok, _ := authMgr.CreateScoped("star", []string{"*"}, time.Hour)
	prov, provTok, _ := authMgr.CreateScoped("muse-prov", []string{"provision"}, time.Hour)
	_, appManageTok, _ := authMgr.CreateScoped("iphone-manage", []string{"approve:manage"}, 0)
	_, appShellTok, _ := authMgr.CreateScoped("iphone-shell", []string{"approve:shell"}, 0)
	_, shellTok, _ := authMgr.CreateScoped("muse-shell", []string{"shell"}, 0)

	call := func(method, path, token, tsUser string, body any) (*http.Response, []byte) {
		var r io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			r = bytes.NewReader(b)
		}
		httpReq, _ := http.NewRequest(method, "http://"+srv.Addr()+path, r)
		if token != "" {
			httpReq.Header.Set("Authorization", "Bearer "+token)
		}
		if tsUser != "" {
			httpReq.Header.Set("Tailscale-User-Login", tsUser)
		}
		if body != nil {
			httpReq.Header.Set("Content-Type", "application/json")
		}
		resp, err := srv.testClient().Do(httpReq)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp, raw
	}

	// 1. Strict isolation: master, "*", provision, approve:shell, and shell tokens MUST get 403 on all /manage approver routes!
	nonApprovers := []struct {
		name string
		tok  string
	}{
		{"master", masterTok},
		{"wildcard", starTok},
		{"provision", provTok},
		{"approve:shell", appShellTok},
		{"shell", shellTok},
	}
	for _, tc := range nonApprovers {
		for _, ep := range []struct{ m, p string }{
			{http.MethodGet, "/manage/requests"},
			{http.MethodPost, "/manage/enable"},
			{http.MethodPost, "/manage/reject"},
			{http.MethodPost, "/manage/disable"},
		} {
			var body any
			if ep.m == http.MethodPost {
				body = map[string]any{}
			}
			resp, _ := call(ep.m, ep.p, tc.tok, "", body)
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("%s calling %s %s expected 403, got %d", tc.name, ep.m, ep.p, resp.StatusCode)
			}
		}
	}

	// 2. Approver token MUST NOT access operational or requester endpoints!
	for _, ep := range []struct {
		m, p string
		body any
	}{
		{http.MethodGet, "/manage/status", nil},
		{http.MethodGet, "/manage/schema", nil},
		{http.MethodPost, "/manage/request", map[string]any{"reason": "forged"}},
		{http.MethodGet, "/system/info", nil},
		{http.MethodGet, "/shell/status", nil},
	} {
		resp, _ := call(ep.m, ep.p, appManageTok, "", ep.body)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("approve:manage calling %s %s expected 403, got %d", ep.m, ep.p, resp.StatusCode)
		}
	}

	// 3. Approver without pending request cannot enable (404).
	resp, _ := call(http.MethodPost, "/manage/enable", appManageTok, "", map[string]any{"request_id": "11111111-1111-4111-8111-111111111111"})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("enable without pending request expected 404, got %d", resp.StatusCode)
	}

	// 4. Muse creates a /manage approval request while /manage is OFF.
	resp, raw := call(http.MethodPost, "/manage/request", provTok, "", map[string]any{
		"reason":    "新しい検証エンジン登録のため",
		"requester": "muse",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /manage/request expected 201, got %d %s", resp.StatusCode, string(raw))
	}
	var createRes struct {
		Status  string          `json:"status"`
		Enabled bool            `json:"enabled"`
		Request ApprovalRequest `json:"request"`
	}
	if err := json.Unmarshal(raw, &createRes); err != nil {
		t.Fatal(err)
	}
	if createRes.Status != "pending" || createRes.Enabled || createRes.Request.ID == "" {
		t.Fatalf("unexpected create response: %+v", createRes)
	}
	reqID := createRes.Request.ID
	if createRes.Request.RequesterID != prov.ID || createRes.Request.RequesterLabel != "muse-prov" || createRes.Request.Requester != "muse" {
		t.Fatal("authenticated requester conflated with display name")
	}

	// Duplicate request while pending returns 200 already_pending with the SAME ID (no ID swap).
	resp, raw = call(http.MethodPost, "/manage/request", provTok, "", map[string]any{"reason": "overwrite attempt"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("duplicate request expected 200 already_pending, got %d %s", resp.StatusCode, string(raw))
	}
	var dupRes struct {
		Status  string          `json:"status"`
		Request ApprovalRequest `json:"request"`
	}
	_ = json.Unmarshal(raw, &dupRes)
	if dupRes.Status != "already_pending" || dupRes.Request.ID != reqID {
		t.Fatalf("duplicate request should preserve original pending ID: %+v", dupRes)
	}

	// Snapshot reflects pending request; tray notification fired.
	if snap := mgr.Snapshot(); snap.PendingManageRequest == nil || snap.PendingManageRequest.ID != reqID {
		t.Fatalf("snapshot missing pending request: %+v", snap.PendingManageRequest)
	}
	notifyMu.Lock()
	nCount := len(notifications)
	notifyMu.Unlock()
	if nCount == 0 {
		t.Fatal("expected tray notification when request created")
	}

	// Muse polls GET /manage/request/{id}.
	resp, raw = call(http.MethodGet, "/manage/request/"+reqID, provTok, "", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"pending"`) {
		t.Fatalf("GET /manage/request/{id} failed: %d %s", resp.StatusCode, string(raw))
	}

	// Approver Tailscale-User-Login allowlist check.
	authMgr.SetApproverTailscaleUsers([]string{"master@example.com"})
	if resp, _ := call(http.MethodGet, "/manage/requests", appManageTok, "", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("approver without Tailscale-User-Login expected 403 when allowlist set, got %d", resp.StatusCode)
	}
	if resp, _ := call(http.MethodGet, "/manage/requests", appManageTok, "intruder@example.com", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong approver Tailscale user expected 403, got %d", resp.StatusCode)
	}

	// iPhone lists pending requests with allowed Tailscale user.
	resp, raw = call(http.MethodGet, "/manage/requests", appManageTok, "Master@Example.com", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /manage/requests failed: %d %s", resp.StatusCode, string(raw))
	}
	var listRes struct {
		PendingCount  int               `json:"pending_count"`
		ActiveEnabled bool              `json:"active_enabled"`
		Pending       *ApprovalRequest  `json:"pending"`
		Requests      []ApprovalRequest `json:"requests"`
	}
	if err := json.Unmarshal(raw, &listRes); err != nil {
		t.Fatal(err)
	}
	if listRes.PendingCount != 1 || listRes.ActiveEnabled || listRes.Pending == nil || listRes.Pending.ID != reqID {
		t.Fatalf("unexpected /manage/requests payload: %+v", listRes)
	}

	// 5. iPhone approves via POST /manage/enable (request_id only, no TTL).
	resp, raw = call(http.MethodPost, "/manage/enable", appManageTok, "Master@Example.com", map[string]any{"request_id": reqID})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /manage/enable failed: %d %s", resp.StatusCode, string(raw))
	}
	if !mgr.RemoteConfigEnabled() {
		t.Fatal("/manage must be enabled after approval")
	}

	// Replay of consumed request ID MUST fail with 409!
	if resp, _ := call(http.MethodPost, "/manage/enable", appManageTok, "Master@Example.com", map[string]any{"request_id": reqID}); resp.StatusCode != http.StatusConflict {
		t.Fatalf("replayed request_id expected 409, got %d", resp.StatusCode)
	}

	// Muse verifies /manage/status is now 200 and remains ON across monitor sweeps (no active TTL).
	if resp, _ := call(http.MethodGet, "/manage/status", provTok, "", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /manage/status after approval expected 200, got %d", resp.StatusCode)
	}
	mgr.RunMonitorTick(context.Background())
	if !mgr.RemoteConfigEnabled() {
		t.Fatal("/manage must stay ON without active TTL window")
	}

	// Request while already ON returns 200 already_enabled.
	resp, raw = call(http.MethodPost, "/manage/request", provTok, "", map[string]any{"reason": "again"})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"already_enabled"`) {
		t.Fatalf("request while ON expected 200 already_enabled, got %d %s", resp.StatusCode, string(raw))
	}

	found := false
	for _, ev := range auditLog.Recent(100, "request", "manage") {
		if ev.Path == "/manage/status" && ev.TokenID == prov.ID && ev.ApprovalID == reqID {
			found = true
		}
	}
	if !found {
		t.Fatal("missing executor ID and approval ID")
	}
	// 6. Layer 1 emergency stop: iPhone disables /manage directly (empty POST body accepted).
	resp, raw = call(http.MethodPost, "/manage/disable", appManageTok, "Master@Example.com", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /manage/disable failed: %d %s", resp.StatusCode, string(raw))
	}
	if mgr.RemoteConfigEnabled() {
		t.Fatal("/manage must be OFF after /manage/disable")
	}
	if resp, _ := call(http.MethodGet, "/manage/status", provTok, "", nil); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("GET /manage/status after disable expected 503, got %d", resp.StatusCode)
	}

	// 7. Reject flow + expired request flow + Panic OFF cancellation + rate limiting.
	authMgr.SetApproverTailscaleUsers(nil)

	// Reject flow
	resp, raw = call(http.MethodPost, "/manage/request", provTok, "", map[string]any{"reason": "reject test"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create reject-test request failed: %d %s", resp.StatusCode, string(raw))
	}
	_ = json.Unmarshal(raw, &createRes)
	rejID := createRes.Request.ID
	resp, _ = call(http.MethodPost, "/manage/reject", appManageTok, "", map[string]any{"request_id": rejID, "reason": "not now"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /manage/reject failed: %d", resp.StatusCode)
	}
	resp, raw = call(http.MethodGet, "/manage/request/"+rejID, provTok, "", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"rejected"`) {
		t.Fatalf("expected rejected status, got %d %s", resp.StatusCode, string(raw))
	}
	if resp, _ := call(http.MethodPost, "/manage/enable", appManageTok, "", map[string]any{"request_id": rejID}); resp.StatusCode != http.StatusConflict {
		t.Fatalf("enabling rejected request expected 409, got %d", resp.StatusCode)
	}

	// Expiration flow -> 410 Gone
	resp, raw = call(http.MethodPost, "/manage/request", provTok, "", map[string]any{"reason": "expiry test"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create expiry-test request failed: %d %s", resp.StatusCode, string(raw))
	}
	_ = json.Unmarshal(raw, &createRes)
	expID := createRes.Request.ID
	mgr.manageGate.mu.Lock()
	mgr.manageGate.pending.ExpiresAt = time.Now().Add(-time.Second)
	mgr.manageGate.mu.Unlock()
	mgr.RunMonitorTick(context.Background())
	if resp, _ := call(http.MethodPost, "/manage/enable", appManageTok, "", map[string]any{"request_id": expID}); resp.StatusCode != http.StatusGone {
		t.Fatalf("enabling expired request expected 410, got %d", resp.StatusCode)
	}

	// Panic OFF cancels pending request
	resp, raw = call(http.MethodPost, "/manage/request", provTok, "", map[string]any{"reason": "panic cancel test"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create panic-test request failed: %d %s", resp.StatusCode, string(raw))
	}
	_ = json.Unmarshal(raw, &createRes)
	panicID := createRes.Request.ID
	mgr.PanicOffExperimental()
	if resp, _ := call(http.MethodPost, "/manage/enable", appManageTok, "", map[string]any{"request_id": panicID}); resp.StatusCode != http.StatusConflict {
		t.Fatalf("enabling panic-canceled request expected 409, got %d", resp.StatusCode)
	}

	// Rate limiting: we have created 4 requests so far; 2 more succeed (total 6), 7th returns 429!
	for i := 0; i < 2; i++ {
		resp, raw = call(http.MethodPost, "/manage/request", provTok, "", map[string]any{"reason": "burst test"})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("burst %d expected 201, got %d %s", i, resp.StatusCode, string(raw))
		}
		_ = json.Unmarshal(raw, &createRes)
		_, _ = call(http.MethodPost, "/manage/reject", appManageTok, "", map[string]any{"request_id": createRes.Request.ID})
	}
	if resp, _ := call(http.MethodPost, "/manage/request", provTok, "", map[string]any{"reason": "7th spam"}); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("7th request within rate window expected 429, got %d", resp.StatusCode)
	}

	// 8. Audit log hygiene: approval lifecycle events recorded, and NO plaintext token ever logged!
	events := auditLog.Recent(200, "", "")
	blob, _ := json.Marshal(events)
	auditStr := string(blob)
	for _, secret := range []string{masterTok, provTok, appManageTok, appShellTok, shellTok} {
		if strings.Contains(auditStr, secret) {
			t.Fatalf("audit log leaked plaintext token!")
		}
	}
	for _, expectedAction := range []string{
		"manage_request_created",
		"manage_request_approved",
		"manage_request_rejected",
		"manage_request_expired",
		"manage_request_canceled",
		"remote_config_enabled",
		"remote_config_disabled",
	} {
		if !strings.Contains(auditStr, expectedAction) {
			t.Fatalf("audit log missing expected action %q", expectedAction)
		}
	}
}

func TestGateProvenanceAndRequesterIdentity(t *testing.T) {
	s := newApprovalTestServer(t, config.DefaultGatewayConfig(), nil)
	p := auth.Principal{ID: "provision-id", Label: "authenticated"}
	req, _, err := s.mgr.requestManageAccess("settings", "local", p)
	if err != nil || req.Requester != "local" || req.RequesterID != p.ID || req.RequesterLabel != p.Label || req.ApprovalScope != "gate" {
		t.Fatalf("bad request %+v: %v", req, err)
	}
	events := s.mgr.audit.Recent(1, "lifecycle", "manage")
	if len(events) != 1 || events[0].TokenID != p.ID || events[0].TokenLabel != p.Label || events[0].ApprovalID != req.ID {
		t.Fatalf("bad audit %+v", events)
	}
	resolved, err := s.mgr.approveManageRequest(req.ID, "local", "", approvalSource(auth.Principal{Label: "local"}))
	if err != nil || resolved.ApprovalSource != approvalBearer || s.mgr.Snapshot().RemoteConfigApprovalSource != approvalBearer {
		t.Fatal("ordinary token labelled as local or verified")
	}
	if err := s.mgr.ToggleRemoteConfig(false); err != nil {
		t.Fatal(err)
	}
	if err := s.mgr.ToggleRemoteConfig(true); err != nil {
		t.Fatal(err)
	}
	if s.mgr.Snapshot().RemoteConfigApprovalSource != approvalLocal {
		t.Fatal("local source missing")
	}
}

func TestManageRestartRejectsReopenedGate(t *testing.T) {
	s := newApprovalTestServer(t, config.DefaultGatewayConfig(), nil)
	m := s.mgr
	m.SetRestartHooks(RestartHooks{Spawn: func() (RestartSpawnResult, error) {
		t.Fatal("stale approval reached spawn")
		return RestartSpawnResult{}, nil
	}, Shutdown: func() {}})
	if err := m.ToggleRemoteConfig(true); err != nil {
		t.Fatal(err)
	}
	_, old, _, _ := m.manageGate.admission()
	for _, enabled := range []bool{false, true} {
		if err := m.ToggleRemoteConfig(enabled); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := m.requestRestart(context.Background(), true, "test", "", &old); err == nil {
		t.Fatal("stale generation accepted")
	}
	if m.SystemInfo().Ready {
		t.Fatal("premature ready status")
	}
	m.SetReady(true)
	if !m.SystemInfo().Ready {
		t.Fatal("ready status missing")
	}
}
