package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/LORE-AILabs/tsgateway/internal/audit"
	"github.com/LORE-AILabs/tsgateway/internal/auth"
	"github.com/LORE-AILabs/tsgateway/internal/config"
)

func TestGatewayAuthRetiredRoutesAndManageLifecycle(t *testing.T) {
	root := t.TempDir()
	state := t.TempDir()
	paths := config.BuildPaths(root, state)

	cfg := config.DefaultGatewayConfig()
	cfg.Port = 0

	authMgr, _, err := auth.NewManager(paths.MasterTokenFile, paths.ScopedTokensFile, nil, true)
	if err != nil {
		t.Fatalf("NewManager auth: %v", err)
	}
	auditLog, err := audit.Open(paths.AuditLogFile)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	defer auditLog.Close()

	mgr, err := NewManager(paths, cfg, authMgr, auditLog)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Close()

	srv, err := integrationServer(t, mgr)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	go func() { _ = srv.Serve() }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	call := func(method, path, token string, body any) (*http.Response, []byte) {
		t.Helper()
		var r io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			r = bytes.NewReader(b)
		}
		httpReq, _ := http.NewRequest(method, "http://"+srv.Addr()+path, r)
		if token != "" {
			httpReq.Header.Set("Authorization", "Bearer "+token)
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

	master := testMaster(t, authMgr)
	_, restartTok, err := authMgr.CreateScoped("restart-only", []string{"restart"}, time.Hour)
	if err != nil {
		t.Fatalf("CreateScoped restart: %v", err)
	}
	_, provTok, err := authMgr.CreateScoped("prov-only", []string{"provision"}, time.Hour)
	if err != nil {
		t.Fatalf("CreateScoped provision: %v", err)
	}

	// 1. Unauthenticated request returns 401 and gets logged to audit.
	if resp, _ := call(http.MethodGet, "/system/info", "", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}
	if denied := auditLog.Recent(10, "auth_denied", ""); len(denied) == 0 {
		t.Fatal("expected auth_denied audit event")
	}

	// 2. Remote config starts OFF by default.
	if resp, _ := call(http.MethodGet, "/manage/status", master, nil); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when remote config is OFF, got %d", resp.StatusCode)
	}

	// 3. Turn Remote Config ON and verify scope & routes.
	if err := mgr.ToggleRemoteConfig(true); err != nil {
		t.Fatal(err)
	}
	if resp, _ := call(http.MethodGet, "/manage/status", restartTok, nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("token without provision scope expected 403, got %d", resp.StatusCode)
	}
	if resp, raw := call(http.MethodGet, "/manage/schema", provTok, nil); resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "approval_flow") {
		t.Fatalf("GET /manage/schema failed: %d %s", resp.StatusCode, string(raw))
	}
	if resp, raw := call(http.MethodGet, "/manage/status", provTok, nil); resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"remote_config_enabled":true`) {
		t.Fatalf("GET /manage/status failed: %d %s", resp.StatusCode, string(raw))
	}

	// 4. Retired routes (ComfyUI, generic proxy/services, experiments, deprecated /manage endpoints) must return 404.
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/health"},
		{http.MethodGet, "/comfyui/health"},
		{http.MethodGet, "/comfyui/workflows"},
		{http.MethodGet, "/experiments"},
		{http.MethodGet, "/llama/models"},
		{http.MethodGet, "/manage/services"},
		{http.MethodPost, "/manage/services"},
		{http.MethodGet, "/manage/experiments"},
		{http.MethodPost, "/manage/experiments/upsert"},
		{http.MethodPost, "/manage/comfyui/toggle"},
		{http.MethodPut, "/manage/comfyui/edits-policy"},
	} {
		if resp, raw := call(tc.method, tc.path, master, nil); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("retired route %s %s expected 404, got %d: %s", tc.method, tc.path, resp.StatusCode, string(raw))
		}
	}

	// 5. /manage stays ON across monitor ticks until explicitly closed via Panic OFF.
	mgr.RunMonitorTick(context.Background())
	if !mgr.RemoteConfigEnabled() {
		t.Fatal("remote config must remain ON without active TTL window until explicitly disabled")
	}
	mgr.PanicOffExperimental()
	if mgr.RemoteConfigEnabled() {
		t.Fatal("remote config must be disabled by Panic OFF")
	}
	if resp, _ := call(http.MethodGet, "/manage/status", provTok, nil); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("disabled remote config expected 503, got %d", resp.StatusCode)
	}
}

func testMaster(t *testing.T, m *auth.Manager) string {
	t.Helper()
	tok, err := m.RotateMaster("gateway-test-only-master-token-000000000000")
	if err != nil {
		t.Fatal(err)
	}
	return tok
}
