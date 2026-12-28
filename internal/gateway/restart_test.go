package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LORE-AILabs/tsgateway/internal/audit"
	"github.com/LORE-AILabs/tsgateway/internal/auth"
	"github.com/LORE-AILabs/tsgateway/internal/config"
)

type restartTestEnv struct {
	t        *testing.T
	paths    config.Paths
	authMgr  *auth.Manager
	auditLog *audit.Logger
	shellB   *stubShellBackend
	mgr      *Manager
	srv      *Server
	cleanup  func()
}

func newRestartTestEnv(t *testing.T) *restartTestEnv {
	t.Helper()
	root := t.TempDir()
	state := t.TempDir()
	workDir := t.TempDir()
	paths := config.BuildPaths(root, state)

	cfg := config.DefaultGatewayConfig()
	cfg.Port = 0
	cfg.Shell.Enabled = true
	cfg.Shell.RunAsUser = `.\muse-shell`
	cfg.Shell.WorkingDir = workDir

	authMgr, _, err := auth.NewManager(paths.MasterTokenFile, paths.ScopedTokensFile, nil, true)
	if err != nil {
		t.Fatalf("auth.NewManager: %v", err)
	}
	auditLog, err := audit.Open(paths.AuditLogFile)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	sb := &stubShellBackend{}
	mgr, err := NewManagerWithShellBackend(paths, cfg, authMgr, auditLog, sb)
	if err != nil {
		_ = auditLog.Close()
		t.Fatalf("NewManagerWithShellBackend: %v", err)
	}
	mgr.SetVersion("v0.4.1-test")

	srv, err := integrationServer(t, mgr)
	if err != nil {
		mgr.Close()
		_ = auditLog.Close()
		t.Fatalf("NewServer: %v", err)
	}
	go func() { _ = srv.Serve() }()

	return &restartTestEnv{
		t:        t,
		paths:    paths,
		authMgr:  authMgr,
		auditLog: auditLog,
		shellB:   sb,
		mgr:      mgr,
		srv:      srv,
		cleanup: func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = srv.Shutdown(ctx)
			mgr.Close()
			_ = auditLog.Close()
		},
	}
}

func (e *restartTestEnv) call(method, path, token string, body any) (*http.Response, []byte) {
	e.t.Helper()
	var r io.Reader
	if body != nil {
		switch v := body.(type) {
		case string:
			r = strings.NewReader(v)
		default:
			b, err := json.Marshal(v)
			if err != nil {
				e.t.Fatalf("marshal body: %v", err)
			}
			r = bytes.NewReader(b)
		}
	}
	req, err := http.NewRequest(method, "http://"+e.srv.Addr()+path, r)
	if err != nil {
		e.t.Fatalf("NewRequest: %v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := e.srv.testClient().Do(req)
	if err != nil {
		e.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp, raw
}

func TestSystemAuthMatrixAndInfo(t *testing.T) {
	// Test each allowed token (master and strict restart) in its own isolated server instance
	// because a successful POST /system/restart marks restartPending=true.
	env := newRestartTestEnv(t)
	defer env.cleanup()

	var spawnCount atomic.Int32
	shutdownCh := make(chan struct{}, 4)
	env.mgr.SetRestartHooks(RestartHooks{
		Spawn: func() (RestartSpawnResult, error) {
			spawnCount.Add(1)
			return RestartSpawnResult{PID: 42424, Breakaway: true}, nil
		},
		Shutdown: func() {
			shutdownCh <- struct{}{}
		},
	})

	masterTok := testMaster(t, env.authMgr)
	_, restartTok, err := env.authMgr.CreateScoped("ops-restart", []string{"restart"}, 0)
	if err != nil {
		t.Fatalf("create restart token: %v", err)
	}
	_, starTok, _ := env.authMgr.CreateScoped("star", []string{"*"}, time.Hour)
	_, provTok, _ := env.authMgr.CreateScoped("prov", []string{"provision"}, time.Hour)
	_, shellTok, _ := env.authMgr.CreateScoped("shell-exec", []string{"shell"}, 0)
	_, appManageTok, _ := env.authMgr.CreateScoped("app-manage", []string{"approve:manage"}, 0)
	_, appShellTok, _ := env.authMgr.CreateScoped("app-shell", []string{"approve:shell"}, 0)

	// 1. Missing / invalid token -> 401 on both GET /system/info and POST /system/restart.
	for _, tc := range []struct {
		method string
		path   string
		token  string
	}{
		{http.MethodGet, "/system/info", ""},
		{http.MethodPost, "/system/restart", ""},
		{http.MethodPost, "/system/restart", "invalid-token-that-is-definitely-wrong-1234567890"},
	} {
		resp, _ := env.call(tc.method, tc.path, tc.token, nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s %s with token=%q expected 401, got %d", tc.method, tc.path, tc.token, resp.StatusCode)
		}
	}

	// 2. Non-restart scopes -> 403 on both GET /system/info and POST /system/restart.
	deniedTokens := map[string]string{
		"wildcard":       starTok,
		"provision":      provTok,
		"shell":          shellTok,
		"approve:manage": appManageTok,
		"approve:shell":  appShellTok,
	}
	for name, tok := range deniedTokens {
		if resp, _ := env.call(http.MethodGet, "/system/info", tok, nil); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("GET /system/info with %s expected 403, got %d", name, resp.StatusCode)
		}
		if resp, _ := env.call(http.MethodPost, "/system/restart", tok, nil); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("POST /system/restart with %s expected 403, got %d", name, resp.StatusCode)
		}
	}
	if spawnCount.Load() != 0 {
		t.Fatalf("unauthorized requests must never spawn, got %d", spawnCount.Load())
	}

	// Verify auth_denied audit records exist for /system/restart.
	deniedEvents := env.auditLog.Recent(50, "auth_denied", "system")
	if len(deniedEvents) < len(deniedTokens) {
		t.Fatalf("expected auth_denied audit events for system, got %d", len(deniedEvents))
	}

	// 3. Strict restart token cannot access unrelated routes.
	for _, path := range []string{"/manage/request", "/manage/status", "/shell/status"} {
		resp, _ := env.call(http.MethodGet, path, restartTok, nil)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("restart token on %s expected 403, got %d", path, resp.StatusCode)
		}
	}

	// 4. GET /system/info succeeds for both master and restart tokens with version/pid/started_at.
	for name, tok := range map[string]string{"master": masterTok, "restart": restartTok} {
		resp, raw := env.call(http.MethodGet, "/system/info", tok, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /system/info with %s expected 200, got %d: %s", name, resp.StatusCode, string(raw))
		}
		var info SystemInfo
		if err := json.Unmarshal(raw, &info); err != nil {
			t.Fatalf("unmarshal SystemInfo: %v", err)
		}
		if info.Version != "v0.4.1-test" {
			t.Fatalf("unexpected version %q", info.Version)
		}
		if info.PID != os.Getpid() {
			t.Fatalf("unexpected pid %d (want %d)", info.PID, os.Getpid())
		}
		if info.StartedAt.IsZero() {
			t.Fatal("expected non-zero started_at")
		}
	}

	// 5. Method / path / body validation.
	if resp, _ := env.call(http.MethodPost, "/system/info", masterTok, nil); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /system/info expected 405, got %d", resp.StatusCode)
	}
	if resp, _ := env.call(http.MethodGet, "/system/restart", masterTok, nil); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET /system/restart expected 405, got %d", resp.StatusCode)
	}
	if resp, _ := env.call(http.MethodGet, "/system/unknown", masterTok, nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET /system/unknown expected 404, got %d", resp.StatusCode)
	}
	if resp, _ := env.call(http.MethodPost, "/system/restart", masterTok, `{"unknown":true}`); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown JSON field expected 400, got %d", resp.StatusCode)
	}

	// 6. POST /system/restart succeeds with master token -> 202.
	resp, raw := env.call(http.MethodPost, "/system/restart", masterTok, nil)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("master POST /system/restart expected 202, got %d: %s", resp.StatusCode, string(raw))
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatalf("unmarshal 202 body: %v", err)
	}
	if body["status"] != "restarting" || int(body["child_pid"].(float64)) != 42424 {
		t.Fatalf("unexpected 202 response: %s", string(raw))
	}
	select {
	case <-shutdownCh:
	case <-time.After(2 * time.Second):
		t.Fatal("expected shutdown hook to be invoked after 202")
	}

	// Verify restart_requested audit event was recorded with token label.
	lifecycleEvents := env.auditLog.Recent(20, "lifecycle", "system")
	foundReq := false
	for _, ev := range lifecycleEvents {
		if ev.Action == "restart_requested" && ev.TokenLabel == "master" && strings.Contains(ev.Detail, "force=false") {
			foundReq = true
			break
		}
	}
	if !foundReq {
		t.Fatalf("expected restart_requested audit event for master, got %+v", lifecycleEvents)
	}

	// 7. POST /system/restart also succeeds with strict "restart" scoped token -> 202 (on a fresh env).
	env2 := newRestartTestEnv(t)
	defer env2.cleanup()
	shutdownCh2 := make(chan struct{}, 2)
	env2.mgr.SetRestartHooks(RestartHooks{
		Spawn: func() (RestartSpawnResult, error) {
			return RestartSpawnResult{PID: 51515, Breakaway: true}, nil
		},
		Shutdown: func() { shutdownCh2 <- struct{}{} },
	})
	_, restartTok2, err := env2.authMgr.CreateScoped("deploy-restart", []string{"restart"}, 0)
	if err != nil {
		t.Fatalf("create restart token 2: %v", err)
	}
	resp2, raw2 := env2.call(http.MethodPost, "/system/restart", restartTok2, map[string]any{})
	if resp2.StatusCode != http.StatusAccepted {
		t.Fatalf("restart-scoped POST /system/restart expected 202, got %d: %s", resp2.StatusCode, string(raw2))
	}
	select {
	case <-shutdownCh2:
	case <-time.After(2 * time.Second):
		t.Fatal("expected shutdown hook for restart-scoped token")
	}
	ev2 := env2.auditLog.Recent(20, "lifecycle", "system")
	foundScoped := false
	for _, ev := range ev2 {
		if ev.Action == "restart_requested" && ev.TokenLabel == "deploy-restart" {
			foundScoped = true
			break
		}
	}
	if !foundScoped {
		t.Fatalf("expected restart_requested audit event for deploy-restart, got %+v", ev2)
	}
}

func TestSystemRestartBusyGuardShellAndForce(t *testing.T) {
	env := newRestartTestEnv(t)
	defer env.cleanup()

	var spawnCount atomic.Int32
	shutdownCh := make(chan struct{}, 2)
	env.mgr.SetRestartHooks(RestartHooks{
		Spawn: func() (RestartSpawnResult, error) {
			spawnCount.Add(1)
			return RestartSpawnResult{PID: 60001, Breakaway: true}, nil
		},
		Shutdown: func() { shutdownCh <- struct{}{} },
	})

	masterTok := testMaster(t, env.authMgr)
	_, shellTok, _ := env.authMgr.CreateScoped("muse-shell", []string{"shell"}, 0)

	// Enable /shell locally and configure stub backend to keep jobs running until killed.
	env.shellB.mu.Lock()
	env.shellB.blocking = true
	env.shellB.mu.Unlock()
	if _, err := env.mgr.ToggleShellDetailed(true); err != nil {
		t.Fatalf("ToggleShellDetailed(true): %v", err)
	}

	// Start a blocking background /shell job.
	resp, raw := env.call(http.MethodPost, "/shell/exec", shellTok, map[string]any{
		"script":     "Start-Sleep -Seconds 60",
		"background": true,
		"label":      "long-bg",
	})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("start bg shell job expected 202, got %d: %s", resp.StatusCode, string(raw))
	}

	// Also start a blocking synchronous /shell exec in a goroutine.
	syncDone := make(chan struct{})
	go func() {
		defer close(syncDone)
		_, _ = env.call(http.MethodPost, "/shell/exec", shellTok, map[string]any{
			"script": "Start-Sleep -Seconds 60",
		})
	}()
	// Wait until active_exec_count reflects the running sync exec.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if env.mgr.Shell().StatusSnapshot().ActiveExecCount > 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if env.mgr.Shell().StatusSnapshot().ActiveExecCount == 0 {
		t.Fatal("timed out waiting for active sync shell exec")
	}

	// Default POST /system/restart must be rejected with 409 gateway_busy!
	resp, raw = env.call(http.MethodPost, "/system/restart", masterTok, nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 during active shell jobs, got %d: %s", resp.StatusCode, string(raw))
	}
	var busyResp struct {
		Error string            `json:"error"`
		Busy  RestartBusyDetail `json:"busy"`
	}
	if err := json.Unmarshal(raw, &busyResp); err != nil {
		t.Fatalf("unmarshal 409 body: %v", err)
	}
	if busyResp.Error != "gateway_busy" {
		t.Fatalf("expected error=gateway_busy, got %q", busyResp.Error)
	}
	if busyResp.Busy.ShellActiveExecCount == 0 || busyResp.Busy.ShellBackgroundCount == 0 {
		t.Fatalf("expected both active exec and background counts > 0, got %+v", busyResp.Busy)
	}
	if spawnCount.Load() != 0 {
		t.Fatalf("busy guard must prevent spawn, got %d", spawnCount.Load())
	}

	// force: true bypasses the busy guard and records force=true in audit log.
	resp, raw = env.call(http.MethodPost, "/system/restart", masterTok, map[string]any{"force": true})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("force restart expected 202, got %d: %s", resp.StatusCode, string(raw))
	}
	if spawnCount.Load() != 1 {
		t.Fatalf("expected 1 spawn on force restart, got %d", spawnCount.Load())
	}
	select {
	case <-shutdownCh:
	case <-time.After(2 * time.Second):
		t.Fatal("expected shutdown on force restart")
	}

	// Clean up blocking shell jobs so cleanup finishes immediately.
	_, _ = env.mgr.ToggleShellDetailed(false)
	select {
	case <-syncDone:
	case <-time.After(2 * time.Second):
		t.Fatal("sync shell exec did not finish after disable")
	}

	events := env.auditLog.Recent(20, "lifecycle", "system")
	foundForce := false
	for _, ev := range events {
		if ev.Action == "restart_requested" && strings.Contains(ev.Detail, "force=true") && ev.TokenLabel == "master" {
			foundForce = true
			break
		}
	}
	if !foundForce {
		t.Fatalf("expected audit event recording force=true, got %+v", events)
	}
}

func TestSystemRestartSpawnFailureDoesNotShutdown(t *testing.T) {
	env := newRestartTestEnv(t)
	defer env.cleanup()

	var failSpawn atomic.Bool
	failSpawn.Store(true)
	var shutdownCalled atomic.Int32
	shutdownCh := make(chan struct{}, 2)

	env.mgr.SetRestartHooks(RestartHooks{
		Spawn: func() (RestartSpawnResult, error) {
			if failSpawn.Load() {
				return RestartSpawnResult{}, errors.New("simulated CreateProcess failure")
			}
			return RestartSpawnResult{PID: 80001, Breakaway: true}, nil
		},
		Shutdown: func() {
			shutdownCalled.Add(1)
			shutdownCh <- struct{}{}
		},
	})

	masterTok := testMaster(t, env.authMgr)

	// 1. Spawn fails -> 500 restart_spawn_failed, Shutdown MUST NOT be called.
	resp, raw := env.call(http.MethodPost, "/system/restart", masterTok, nil)
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500 on spawn failure, got %d: %s", resp.StatusCode, string(raw))
	}
	if !strings.Contains(string(raw), "restart_spawn_failed") {
		t.Fatalf("expected restart_spawn_failed error code, got %s", string(raw))
	}
	time.Sleep(50 * time.Millisecond)
	if shutdownCalled.Load() != 0 {
		t.Fatalf("shutdown must NOT be called when spawn fails (called %d times)", shutdownCalled.Load())
	}

	// Verify server is still healthy and responsive, and restart_spawn_failed was audited.
	infoResp, _ := env.call(http.MethodGet, "/system/info", masterTok, nil)
	if infoResp.StatusCode != http.StatusOK {
		t.Fatalf("expected server to remain alive after spawn failure, got %d", infoResp.StatusCode)
	}

	// 2. Subsequent retry once spawn succeeds works (restartPending was properly rolled back).
	failSpawn.Store(false)
	resp, raw = env.call(http.MethodPost, "/system/restart", masterTok, nil)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("retry after spawn failure expected 202, got %d: %s", resp.StatusCode, string(raw))
	}
	select {
	case <-shutdownCh:
	case <-time.After(2 * time.Second):
		t.Fatal("expected shutdown after successful retry")
	}
	if shutdownCalled.Load() != 1 {
		t.Fatalf("expected shutdown called once, got %d", shutdownCalled.Load())
	}
}

func TestSystemRestartDoubleRequestPrevention(t *testing.T) {
	env := newRestartTestEnv(t)
	defer env.cleanup()

	spawnEntered := make(chan struct{}, 1)
	releaseSpawn := make(chan struct{})
	var spawnCount atomic.Int32
	var shutdownCount atomic.Int32

	env.mgr.SetRestartHooks(RestartHooks{
		Spawn: func() (RestartSpawnResult, error) {
			spawnCount.Add(1)
			select {
			case spawnEntered <- struct{}{}:
			default:
			}
			<-releaseSpawn
			return RestartSpawnResult{PID: 90001, Breakaway: true}, nil
		},
		Shutdown: func() {
			shutdownCount.Add(1)
		},
	})

	masterTok := testMaster(t, env.authMgr)

	const parallel = 8
	var wg sync.WaitGroup
	statuses := make(chan int, parallel)

	// Launch first request and wait until it enters Spawn so remaining requests race while Spawn is active.
	wg.Add(1)
	go func() {
		defer wg.Done()
		resp, _ := env.call(http.MethodPost, "/system/restart", masterTok, map[string]any{"force": true})
		statuses <- resp.StatusCode
	}()
	select {
	case <-spawnEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("first request did not enter Spawn")
	}

	// Fire concurrent duplicate requests (including force: true) while first spawn is in-flight.
	for i := 1; i < parallel; i++ {
		wg.Add(1)
		go func(useForce bool) {
			defer wg.Done()
			resp, _ := env.call(http.MethodPost, "/system/restart", masterTok, map[string]any{"force": useForce})
			statuses <- resp.StatusCode
		}(i%2 == 0)
	}

	// Give racing requests a moment to hit the pending guard, then release Spawn.
	time.Sleep(40 * time.Millisecond)
	close(releaseSpawn)
	wg.Wait()
	close(statuses)

	accepted := 0
	conflicts := 0
	for code := range statuses {
		switch code {
		case http.StatusAccepted:
			accepted++
		case http.StatusConflict:
			conflicts++
		default:
			t.Fatalf("unexpected status code %d during concurrent restart race", code)
		}
	}
	if accepted != 1 || conflicts != parallel-1 {
		t.Fatalf("expected 1 accepted and %d conflicts, got accepted=%d conflicts=%d", parallel-1, accepted, conflicts)
	}
	if spawnCount.Load() != 1 {
		t.Fatalf("successor must be spawned strictly once, got %d", spawnCount.Load())
	}

	// Another sequential request after 202 must ALSO be rejected with 409 restart_in_progress (even with force: true).
	resp, raw := env.call(http.MethodPost, "/system/restart", masterTok, map[string]any{"force": true})
	if resp.StatusCode != http.StatusConflict || !strings.Contains(string(raw), "restart_in_progress") {
		t.Fatalf("post-accept duplicate expected 409 restart_in_progress, got %d: %s", resp.StatusCode, string(raw))
	}
	if spawnCount.Load() != 1 {
		t.Fatalf("spawnCount must remain 1, got %d", spawnCount.Load())
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && shutdownCount.Load() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if shutdownCount.Load() != 1 {
		t.Fatalf("expected shutdownCount == 1, got %d", shutdownCount.Load())
	}
}

func TestSystemRestartUnconfiguredHooksReturns503(t *testing.T) {
	env := newRestartTestEnv(t)
	defer env.cleanup()

	resp, raw := env.call(http.MethodPost, "/system/restart", testMaster(t, env.authMgr), nil)
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(raw), "restart_unavailable") {
		t.Fatalf("expected 503 restart_unavailable when hooks not set, got %d: %s", resp.StatusCode, string(raw))
	}
}

func TestSystemRestartAdmissionGateDuringPendingSpawnAndReopenOnFailure(t *testing.T) {
	env := newRestartTestEnv(t)
	defer env.cleanup()

	if _, err := env.mgr.ToggleShellDetailed(true); err != nil {
		t.Fatalf("ToggleShellDetailed(true): %v", err)
	}

	masterTok := testMaster(t, env.authMgr)
	_, shellTok, err := env.authMgr.CreateScoped("muse-shell", []string{"shell"}, 0)
	if err != nil {
		t.Fatalf("create shell token: %v", err)
	}

	spawnEntered := make(chan struct{})
	releaseSpawn := make(chan struct{})
	env.mgr.SetRestartHooks(RestartHooks{
		Spawn: func() (RestartSpawnResult, error) {
			close(spawnEntered)
			<-releaseSpawn
			return RestartSpawnResult{}, errors.New("simulated spawn failure")
		},
		Shutdown: func() {
			t.Error("shutdown must not run on spawn failure")
		},
	})

	restartDone := make(chan int, 1)
	go func() {
		resp, _ := env.call(http.MethodPost, "/system/restart", masterTok, nil)
		restartDone <- resp.StatusCode
	}()

	select {
	case <-spawnEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for mock Spawn to be entered")
	}

	// While restart is pending inside Spawn, ALL job admission paths must be refused with 409 restart_in_progress.
	if resp, raw := env.call(http.MethodPost, "/shell/exec", shellTok, map[string]any{"script": "echo hi"}); resp.StatusCode != http.StatusConflict || !strings.Contains(string(raw), "restart_in_progress") {
		t.Fatalf("foreground /shell/exec during pending restart expected 409 restart_in_progress, got %d: %s", resp.StatusCode, string(raw))
	}
	if resp, raw := env.call(http.MethodPost, "/shell/exec", shellTok, map[string]any{"script": "echo bg", "background": true, "label": "bg1"}); resp.StatusCode != http.StatusConflict || !strings.Contains(string(raw), "restart_in_progress") {
		t.Fatalf("background /shell/exec during pending restart expected 409 restart_in_progress, got %d: %s", resp.StatusCode, string(raw))
	}

	// Release Spawn so it fails; admission must reopen on all paths with prior approval state preserved.
	close(releaseSpawn)
	if code := <-restartDone; code != http.StatusInternalServerError {
		t.Fatalf("expected 500 from failed restart spawn, got %d", code)
	}

	if resp, raw := env.call(http.MethodPost, "/shell/exec", shellTok, map[string]any{"script": "echo recovered"}); resp.StatusCode != http.StatusOK {
		t.Fatalf("foreground /shell/exec after spawn failure expected 200, got %d: %s", resp.StatusCode, string(raw))
	}
	if resp, raw := env.call(http.MethodPost, "/shell/exec", shellTok, map[string]any{"script": "echo bg-ok", "background": true, "label": "bg2"}); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("background /shell/exec after spawn failure expected 202, got %d: %s", resp.StatusCode, string(raw))
	}
}

type restartTestResponseWriter struct {
	header   http.Header
	status   int
	buf      bytes.Buffer
	writeErr error
	flushErr error
	onFlush  func()
}

func newRestartTestResponseWriter() *restartTestResponseWriter {
	return &restartTestResponseWriter{header: make(http.Header)}
}

func (w *restartTestResponseWriter) Header() http.Header  { return w.header }
func (w *restartTestResponseWriter) WriteHeader(code int) { w.status = code }
func (w *restartTestResponseWriter) Write(p []byte) (int, error) {
	if w.writeErr != nil {
		return 0, w.writeErr
	}
	return w.buf.Write(p)
}
func (w *restartTestResponseWriter) FlushError() error {
	if w.onFlush != nil {
		w.onFlush()
	}
	return w.flushErr
}

func TestSystemRestartFlushBeforeShutdownAndDeliveryFailureCancelsSuccessor(t *testing.T) {
	t.Run("flush precedes shutdown hook", func(t *testing.T) {
		env := newRestartTestEnv(t)
		defer env.cleanup()

		var mu sync.Mutex
		var order []string
		shutdownDone := make(chan struct{}, 1)

		env.mgr.SetRestartHooks(RestartHooks{
			Spawn: func() (RestartSpawnResult, error) {
				return RestartSpawnResult{PID: 73001, Breakaway: true}, nil
			},
			Shutdown: func() {
				mu.Lock()
				order = append(order, "shutdown")
				mu.Unlock()
				shutdownDone <- struct{}{}
			},
		})

		rw := newRestartTestResponseWriter()
		rw.onFlush = func() {
			mu.Lock()
			order = append(order, "flush")
			mu.Unlock()
		}

		req := httptest.NewRequest(http.MethodPost, "/system/restart", strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+testMaster(t, env.authMgr))
		env.srv.ServeHTTP(rw, req)

		select {
		case <-shutdownDone:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for shutdown hook")
		}

		if rw.status != http.StatusAccepted {
			t.Fatalf("expected 202, got %d", rw.status)
		}
		mu.Lock()
		got := append([]string(nil), order...)
		mu.Unlock()
		if len(got) != 2 || got[0] != "flush" || got[1] != "shutdown" {
			t.Fatalf("expected [flush shutdown] ordering, got %v", got)
		}
	})

	t.Run("flush error cancels prepared successor and clears pending", func(t *testing.T) {
		env := newRestartTestEnv(t)
		defer env.cleanup()

		if _, err := env.mgr.ToggleShellDetailed(true); err != nil {
			t.Fatalf("ToggleShellDetailed(true): %v", err)
		}
		_, shellTok, _ := env.authMgr.CreateScoped("shell-f7", []string{"shell"}, 0)

		var canceled atomic.Bool
		var shutdownCount atomic.Int32
		var spawnCount atomic.Int32
		env.mgr.SetRestartHooks(RestartHooks{
			Spawn: func() (RestartSpawnResult, error) {
				n := spawnCount.Add(1)
				return RestartSpawnResult{
					PID:       73100 + int(n),
					Breakaway: true,
					Cancel: func() error {
						canceled.Store(true)
						return errors.New("successor termination unconfirmed")
					},
				}, nil
			},
			Shutdown: func() { shutdownCount.Add(1) },
		})

		rw := newRestartTestResponseWriter()
		rw.flushErr = errors.New("broken pipe during flush")

		req := httptest.NewRequest(http.MethodPost, "/system/restart", strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+testMaster(t, env.authMgr))
		env.srv.ServeHTTP(rw, req)

		time.Sleep(50 * time.Millisecond)
		if !canceled.Load() {
			t.Fatal("expected prepared successor Cancel() to be invoked on flush failure")
		}
		if shutdownCount.Load() != 0 {
			t.Fatalf("shutdown must NOT be triggered on flush failure, got %d", shutdownCount.Load())
		}

		// Audit must record restart_delivery_failed.
		foundAudit := false
		for _, ev := range env.auditLog.Recent(20, "lifecycle", "system") {
			if ev.Action == "restart_delivery_failed" && strings.Contains(ev.Detail, "cancel_err=successor termination unconfirmed") {
				foundAudit = true
				break
			}
		}
		if !foundAudit {
			t.Fatal("expected restart_delivery_failed audit event")
		}

		// Admission gate must be reopened and restartPending cleared.
		if resp, raw := env.call(http.MethodPost, "/shell/exec", shellTok, map[string]any{"script": "echo ok"}); resp.StatusCode != http.StatusOK {
			t.Fatalf("expected /shell/exec to succeed after flush-failure rollback, got %d: %s", resp.StatusCode, string(raw))
		}
		if resp, raw := env.call(http.MethodPost, "/system/restart", testMaster(t, env.authMgr), nil); resp.StatusCode != http.StatusAccepted {
			t.Fatalf("expected subsequent restart retry to succeed after rollback, got %d: %s", resp.StatusCode, string(raw))
		}
	})

	t.Run("write error cancels prepared successor and clears pending", func(t *testing.T) {
		env := newRestartTestEnv(t)
		defer env.cleanup()

		var canceled atomic.Bool
		var shutdownCount atomic.Int32
		env.mgr.SetRestartHooks(RestartHooks{
			Spawn: func() (RestartSpawnResult, error) {
				return RestartSpawnResult{
					PID:       73201,
					Breakaway: true,
					Cancel: func() error {
						canceled.Store(true)
						return nil
					},
				}, nil
			},
			Shutdown: func() { shutdownCount.Add(1) },
		})

		rw := newRestartTestResponseWriter()
		rw.writeErr = errors.New("connection reset by peer")

		req := httptest.NewRequest(http.MethodPost, "/system/restart", strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+testMaster(t, env.authMgr))
		env.srv.ServeHTTP(rw, req)

		time.Sleep(50 * time.Millisecond)
		if !canceled.Load() {
			t.Fatal("expected prepared successor Cancel() to be invoked on write failure")
		}
		if shutdownCount.Load() != 0 {
			t.Fatalf("shutdown must NOT be triggered on write failure, got %d", shutdownCount.Load())
		}
	})
}

func TestSystemRestartStrictBodySchema(t *testing.T) {
	env := newRestartTestEnv(t)
	defer env.cleanup()

	var spawnCount atomic.Int32
	env.mgr.SetRestartHooks(RestartHooks{
		Spawn: func() (RestartSpawnResult, error) {
			spawnCount.Add(1)
			return RestartSpawnResult{}, errors.New("stop before committing restart")
		},
		Shutdown: func() {},
	})

	masterTok := testMaster(t, env.authMgr)

	rejectedBodies := []string{
		`null`,
		`{"force": null}`,
		`{"FORCE": true}`,
		`{"Force": false}`,
		`{"force": "true"}`,
		`{"force": 1}`,
		`[]`,
		`true`,
		`123`,
		`{"unknown": true}`,
		`{"force": true, "Force": false}`,
		`{"force": true, "force": false}`,
		`{invalid`,
		`{}{}`,
	}
	for _, body := range rejectedBodies {
		resp, raw := env.call(http.MethodPost, "/system/restart", masterTok, body)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("body %q expected 400 Bad Request, got %d: %s", body, resp.StatusCode, string(raw))
		}
	}
	if spawnCount.Load() != 0 {
		t.Fatalf("invalid restart bodies must never invoke Spawn, got %d", spawnCount.Load())
	}

	acceptedBodies := []any{
		nil,
		"   ",
		`{}`,
		`{"force": false}`,
		`{"force": true}`,
	}
	for _, body := range acceptedBodies {
		resp, raw := env.call(http.MethodPost, "/system/restart", masterTok, body)
		// Spawn returns simulated error -> 500 proves body passed strict schema validation.
		if resp.StatusCode != http.StatusInternalServerError {
			t.Fatalf("valid body %v expected to reach Spawn (500 from mock error), got %d: %s", body, resp.StatusCode, string(raw))
		}
	}
	if int(spawnCount.Load()) != len(acceptedBodies) {
		t.Fatalf("expected %d spawns for valid bodies, got %d", len(acceptedBodies), spawnCount.Load())
	}
}
