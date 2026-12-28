package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LORE-AILabs/tsgateway/internal/audit"
	"github.com/LORE-AILabs/tsgateway/internal/auth"
	"github.com/LORE-AILabs/tsgateway/internal/config"
	"github.com/LORE-AILabs/tsgateway/internal/shell"
)

type stubShellBackend struct {
	mu       sync.Mutex
	blocking bool
}

func (b *stubShellBackend) VerifyStandardUser(cfg config.ShellConfig) shell.UserCheckResult {
	return shell.UserCheckResult{OK: true, RunAsUser: cfg.RunAsUser, SID: "S-1-5-21-9999", HasCredentials: true, Detail: "ok"}
}
func (b *stubShellBackend) SaveCredentials(target, username, password string) error { return nil }
func (b *stubShellBackend) DeleteCredentials(target string) error                   { return nil }
func (b *stubShellBackend) HasCredentials(target string) (bool, string)             { return true, `.\muse-shell` }

func (b *stubShellBackend) StartPowerShell(ctx context.Context, cfg config.ShellConfig, workDir shell.LaunchDirectory, script string) (*shell.StartedProcess, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	b.mu.Lock()
	block := b.blocking
	b.mu.Unlock()
	if !block {
		return &shell.StartedProcess{
			PID:    5555,
			Stdout: io.NopCloser(strings.NewReader("muse-shell\n")),
			Stderr: io.NopCloser(strings.NewReader("")),
			Wait:   func() (int, error) { return 0, nil },
			Kill:   func() error { return nil },
			Close:  func() error { return nil },
		}, nil
	}
	outR, outW := io.Pipe()
	errR, errW := io.Pipe()
	done := make(chan struct{})
	var once sync.Once
	stop := func() {
		once.Do(func() {
			_ = outW.Close()
			_ = errW.Close()
			close(done)
		})
	}
	return &shell.StartedProcess{
		PID:    7777,
		Stdout: outR,
		Stderr: errR,
		Wait:   func() (int, error) { <-done; return 1, nil },
		Kill:   func() error { stop(); return nil },
		Close:  func() error { stop(); return nil },
	}, nil
}

func TestShellApprovalIsolationEmergencyStopAndBoundarySeparation(t *testing.T) {
	workDir := t.TempDir()
	paths := config.BuildPaths(t.TempDir(), t.TempDir())
	cfg := config.DefaultGatewayConfig()
	cfg.Port = 0
	// Starts disabled by default (opt-in)!
	cfg.Shell.Enabled = false
	cfg.Shell.RunAsUser = `.\muse-shell`
	cfg.Shell.WorkingDir = workDir

	authMgr, _, err := auth.NewManager(paths.MasterTokenFile, paths.ScopedTokensFile, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	auditLog, err := audit.Open(paths.AuditLogFile)
	if err != nil {
		t.Fatal(err)
	}
	defer auditLog.Close()

	sb := &stubShellBackend{}
	mgr, err := NewManagerWithShellBackend(paths, cfg, authMgr, auditLog, sb)
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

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
	_, provTok, _ := authMgr.CreateScoped("muse-prov", []string{"provision"}, time.Hour)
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

	// 1. Default fail-closed when shell.enabled=false (503 shell_not_configured).
	if resp, _ := call(http.MethodPost, "/shell/request", shellTok, "", map[string]any{"reason": "test"}); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("disabled shell config expected 503, got %d", resp.StatusCode)
	}

	// Opt in from local Admin configuration.
	enabledCfg := cfg.Shell
	enabledCfg.Enabled = true
	if err := mgr.SaveShellConfig(enabledCfg); err != nil {
		t.Fatalf("SaveShellConfig: %v", err)
	}

	// 2. Strict token separation matrix:
	//    master, "*", provision, and approve:manage MUST receive 403 on ALL /shell/* endpoints!
	for _, tc := range []struct{ name, tok string }{
		{"master", masterTok},
		{"wildcard", starTok},
		{"provision", provTok},
		{"approve:manage", appManageTok},
	} {
		for _, ep := range []struct {
			m, p string
			body any
		}{
			{http.MethodPost, "/shell/request", map[string]any{"reason": "forged"}},
			{http.MethodGet, "/shell/requests", nil},
			{http.MethodPost, "/shell/enable", map[string]any{"request_id": "11111111-1111-4111-8111-111111111111"}},
			{http.MethodPost, "/shell/reject", map[string]any{"request_id": "11111111-1111-4111-8111-111111111111"}},
			{http.MethodPost, "/shell/disable", map[string]any{}},
			{http.MethodGet, "/shell/status", nil},
			{http.MethodPost, "/shell/exec", map[string]any{"script": "whoami"}},
			{http.MethodGet, "/shell/jobs", nil},
			{http.MethodPost, "/shell/jobs/11111111-1111-4111-8111-111111111111/stop", nil},
			{http.MethodDelete, "/shell/jobs/11111111-1111-4111-8111-111111111111", nil},
			{http.MethodGet, "/shell/processes", nil},
			{http.MethodPost, "/shell/processes/11111111-1111-4111-8111-111111111111/stop", nil},
			{http.MethodDelete, "/shell/processes/11111111-1111-4111-8111-111111111111", nil},
		} {
			resp, _ := call(ep.m, ep.p, tc.tok, "", ep.body)
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("%s on %s %s expected 403, got %d", tc.name, ep.m, ep.p, resp.StatusCode)
			}
		}
	}

	// approve:shell cannot execute, stop, list jobs, or create requests; shell cannot approve/disable/access system or manage!
	if resp, _ := call(http.MethodPost, "/shell/exec", appShellTok, "", map[string]any{"script": "whoami"}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("approve:shell on /shell/exec expected 403, got %d", resp.StatusCode)
	}
	if resp, _ := call(http.MethodPost, "/shell/jobs/11111111-1111-4111-8111-111111111111/stop", appShellTok, "", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("approve:shell on /shell/jobs/{id}/stop expected 403, got %d", resp.StatusCode)
	}
	if resp, _ := call(http.MethodDelete, "/shell/jobs/11111111-1111-4111-8111-111111111111", appShellTok, "", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("approve:shell on DELETE /shell/jobs/{id} expected 403, got %d", resp.StatusCode)
	}
	if resp, _ := call(http.MethodPost, "/shell/request", appShellTok, "", map[string]any{"reason": "x"}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("approve:shell on /shell/request expected 403, got %d", resp.StatusCode)
	}
	if resp, _ := call(http.MethodPost, "/shell/enable", shellTok, "", map[string]any{"request_id": "11111111-1111-4111-8111-111111111111"}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("shell on /shell/enable expected 403, got %d", resp.StatusCode)
	}
	if resp, _ := call(http.MethodPost, "/shell/disable", shellTok, "", map[string]any{}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("shell on /shell/disable expected 403, got %d", resp.StatusCode)
	}
	if resp, _ := call(http.MethodGet, "/manage/status", shellTok, "", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("shell on /manage/status expected 403, got %d", resp.StatusCode)
	}
	if resp, _ := call(http.MethodGet, "/system/info", shellTok, "", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("shell on /system/info expected 403, got %d", resp.StatusCode)
	}

	// /manage/status must NEVER leak /shell configuration or state!
	_ = mgr.ToggleRemoteConfig(true)
	resp, raw := call(http.MethodGet, "/manage/status", provTok, "", nil)
	if resp.StatusCode != http.StatusOK || strings.Contains(string(raw), "muse-shell") || strings.Contains(string(raw), `"shell"`) {
		t.Fatalf("/manage/status leaked shell info: %d %s", resp.StatusCode, string(raw))
	}
	_ = mgr.ToggleRemoteConfig(false)

	// 3. Full /shell approval flow (request_id only, NO 4-digit confirm_code, NO active TTL).
	if resp, _ := call(http.MethodPost, "/shell/exec", shellTok, "", map[string]any{"script": "whoami"}); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("exec while /shell OFF expected 503, got %d", resp.StatusCode)
	}
	resp, raw = call(http.MethodPost, "/shell/request", shellTok, "", map[string]any{
		"reason":          "新しい推論エンジンを起動するため",
		"planned_summary": "llama-server --host 127.0.0.1 --port 8000",
		"requester":       "muse",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /shell/request expected 201, got %d %s", resp.StatusCode, string(raw))
	}
	var createRes struct {
		Status  string          `json:"status"`
		Request ApprovalRequest `json:"request"`
	}
	_ = json.Unmarshal(raw, &createRes)
	reqID := createRes.Request.ID
	if reqID == "" || createRes.Request.PlannedSummary == "" {
		t.Fatalf("unexpected /shell/request response: %+v", createRes)
	}

	// iPhone lists pending /shell request and approves with ONLY request_id.
	resp, raw = call(http.MethodGet, "/shell/requests", appShellTok, "", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), reqID) {
		t.Fatalf("GET /shell/requests failed: %d %s", resp.StatusCode, string(raw))
	}
	resp, raw = call(http.MethodPost, "/shell/enable", appShellTok, "", map[string]any{"request_id": reqID})
	if resp.StatusCode != http.StatusOK || !mgr.ShellEnabled() {
		t.Fatalf("POST /shell/enable failed: %d %s", resp.StatusCode, string(raw))
	}
	// Remains ON across monitor sweeps (no active TTL).
	mgr.RunMonitorTick(context.Background())
	if !mgr.ShellEnabled() {
		t.Fatal("/shell must stay ON without active TTL until explicitly disabled")
	}

	// 4. Gate approval also admits a different execution token.
	_, otherTok, err := authMgr.CreateScoped("other-shell", []string{"shell"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	resp, raw = call(http.MethodPost, "/shell/exec", otherTok, "", map[string]any{"script": "whoami"})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "muse-shell") {
		t.Fatalf("POST /shell/exec sync failed: %d %s", resp.StatusCode, string(raw))
	}
	var otherJob shell.JobRecord
	if err := json.Unmarshal(raw, &otherJob); err != nil || otherJob.ID == "" {
		t.Fatalf("missing job: %s", raw)
	}
	recs := mgr.Shell().Transcripts().Recent(10)
	if len(recs) == 0 || recs[0].Script != "whoami" || recs[0].ApproverLabel != "iphone-shell" {
		t.Fatalf("expected full transcript recorded, got %+v", recs)
	}

	// 5. Layer 1 Emergency Stop: launch background engine + async command, then iPhone POST /shell/disable kills ALL!
	sb.mu.Lock()
	sb.blocking = true
	sb.mu.Unlock()
	resp, raw = call(http.MethodPost, "/shell/exec", shellTok, "", map[string]any{
		"script":     "Start-Engine",
		"background": true,
		"label":      "vllm-exp",
	})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("background launch expected 202, got %d %s", resp.StatusCode, string(raw))
	}
	resp, raw = call(http.MethodPost, "/shell/exec", shellTok, "", map[string]any{
		"script": "Start-Sleep 300",
		"async":  true,
	})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("async launch expected 202, got %d %s", resp.StatusCode, string(raw))
	}
	// Wait briefly for async process registration.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		ex, bg := mgr.Shell().ActiveCounts()
		if ex == 1 && bg == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	resp, raw = call(http.MethodPost, "/shell/disable", appShellTok, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /shell/disable failed: %d %s", resp.StatusCode, string(raw))
	}
	var disRes struct {
		OK          bool `json:"ok"`
		Enabled     bool `json:"enabled"`
		WasEnabled  bool `json:"was_enabled"`
		KilledExecs int  `json:"killed_execs"`
		KilledBg    int  `json:"killed_bg"`
	}
	_ = json.Unmarshal(raw, &disRes)
	if !disRes.OK || disRes.Enabled || !disRes.WasEnabled || disRes.KilledExecs != 1 || disRes.KilledBg != 1 {
		t.Fatalf("Layer 1 /shell/disable must kill both active exec and background engine: %+v", disRes)
	}
	if resp, _ := call(http.MethodPost, "/shell/exec", shellTok, "", map[string]any{"script": "whoami"}); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("exec after /shell/disable expected 503, got %d", resp.StatusCode)
	}

	// Gate closure does not revoke cross-token access to recorded results.
	for _, suffix := range []string{"", "/output"} {
		resp, raw = call(http.MethodGet, "/shell/jobs/"+otherJob.ID+suffix, shellTok, "", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("read after disable %q: %d %s", suffix, resp.StatusCode, raw)
		}
	}

	// 6. Layer 2 Emergency Stop (Panic OFF): kills running background engine + closes /shell + cancels pending!
	resp, raw = call(http.MethodPost, "/shell/request", shellTok, "", map[string]any{"reason": "panic test"})
	_ = json.Unmarshal(raw, &createRes)
	_, _ = call(http.MethodPost, "/shell/enable", appShellTok, "", map[string]any{"request_id": createRes.Request.ID})
	_, _ = call(http.MethodPost, "/shell/exec", shellTok, "", map[string]any{"script": "Start-Engine-2", "background": true, "label": "eng-2"})
	mgr.PanicOffExperimental()
	if mgr.ShellEnabled() {
		t.Fatal("Panic OFF must disable /shell")
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		ex, bg := mgr.Shell().ActiveCounts()
		if ex == 0 && bg == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if ex, bg := mgr.Shell().ActiveCounts(); ex != 0 || bg != 0 {
		t.Fatalf("Panic OFF must kill all shell processes, got active=%d bg=%d", ex, bg)
	}

	// 7. Audit hygiene: no plaintext tokens leaked.
	blob, _ := json.Marshal(auditLog.Recent(200, "", ""))
	auditStr := string(blob)
	for _, secret := range []string{masterTok, starTok, provTok, appManageTok, appShellTok, shellTok, otherTok} {
		if strings.Contains(auditStr, secret) {
			t.Fatal("audit log leaked plaintext token!")
		}
	}
}

type selectiveShellBackend struct {
	stubShellBackend
}

func (b *selectiveShellBackend) StartPowerShell(ctx context.Context, cfg config.ShellConfig, workDir shell.LaunchDirectory, script string) (*shell.StartedProcess, error) {
	if strings.Contains(script, "Start-Bg") {
		b.mu.Lock()
		b.blocking = true
		b.mu.Unlock()
		return b.stubShellBackend.StartPowerShell(ctx, cfg, workDir, script)
	}
	b.mu.Lock()
	b.blocking = false
	b.mu.Unlock()
	return b.stubShellBackend.StartPowerShell(ctx, cfg, workDir, script)
}

func TestShellBackgroundStopAndConcurrentExecFlow(t *testing.T) {
	workDir := t.TempDir()
	paths := config.BuildPaths(t.TempDir(), t.TempDir())
	cfg := config.DefaultGatewayConfig()
	cfg.Port = 0
	cfg.Shell.Enabled = true
	cfg.Shell.RunAsUser = `.\muse-shell`
	cfg.Shell.WorkingDir = workDir

	authMgr, _, err := auth.NewManager(paths.MasterTokenFile, paths.ScopedTokensFile, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	auditLog, err := audit.Open(paths.AuditLogFile)
	if err != nil {
		t.Fatal(err)
	}
	defer auditLog.Close()

	mgr, err := NewManagerWithShellBackend(paths, cfg, authMgr, auditLog, &selectiveShellBackend{})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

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

	_, appShellTok, _ := authMgr.CreateScoped("iphone-shell", []string{"approve:shell"}, 0)
	_, shellTok, _ := authMgr.CreateScoped("muse-shell", []string{"shell"}, 0)

	call := func(method, path, token string, body any) (*http.Response, []byte) {
		var r io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			r = bytes.NewReader(b)
		}
		httpReq, _ := http.NewRequest(method, "http://"+srv.Addr()+path, r)
		httpReq.Header.Set("Authorization", "Bearer "+token)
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

	// Enable /shell via local toggle (already opted-in).
	if _, _, err := mgr.ToggleShell(true); err != nil {
		t.Fatalf("ToggleShell(true): %v", err)
	}

	// 1. Launch background job.
	resp, raw := call(http.MethodPost, "/shell/exec", shellTok, map[string]any{
		"script":     "Start-Bg ComfyUI",
		"background": true,
		"label":      "comfyui-bg",
	})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("launch bg expected 202, got %d %s", resp.StatusCode, string(raw))
	}
	var bgJob shell.JobRecord
	if err := json.Unmarshal(raw, &bgJob); err != nil || bgJob.ID == "" {
		t.Fatalf("unmarshal bg job: %v %s", err, string(raw))
	}

	// 2. GET /shell/status reports background_count=1 and 1 running process.
	resp, raw = call(http.MethodGet, "/shell/status", shellTok, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /shell/status failed: %d %s", resp.StatusCode, string(raw))
	}
	var statusResp struct {
		BackgroundCount int                 `json:"background_count"`
		ActiveExecCount int                 `json:"active_exec_count"`
		Processes       []shell.ProcessInfo `json:"processes"`
	}
	_ = json.Unmarshal(raw, &statusResp)
	if statusResp.BackgroundCount != 1 || len(statusResp.Processes) != 1 || statusResp.Processes[0].ID != bgJob.ID || !statusResp.Processes[0].Running {
		t.Fatalf("unexpected /shell/status while bg running: %+v", statusResp)
	}

	// 3. Concurrent normal POST /shell/exec succeeds while background job is alive.
	resp, raw = call(http.MethodPost, "/shell/exec", shellTok, map[string]any{"script": "whoami"})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "muse-shell") {
		t.Fatalf("sync exec while bg running failed: %d %s", resp.StatusCode, string(raw))
	}
	var fgJob shell.JobRecord
	if err := json.Unmarshal(raw, &fgJob); err != nil || fgJob.ID == "" {
		t.Fatalf("unmarshal foreground job: %v %s", err, raw)
	}
	for _, alias := range []struct{ method, suffix string }{
		{http.MethodDelete, ""}, {http.MethodPost, "/stop"}, {http.MethodPost, "/kill"},
	} {
		resp, raw = call(alias.method, "/shell/processes/"+fgJob.ID+alias.suffix, shellTok, nil)
		if resp.StatusCode != http.StatusNotFound || !strings.Contains(string(raw), "process_not_found") {
			t.Fatalf("process alias %s %s matched foreground job: %d %s", alias.method, alias.suffix, resp.StatusCode, raw)
		}
	}

	// 4. GET /shell/jobs?running=true returns only the running background job.
	resp, raw = call(http.MethodGet, "/shell/jobs?running=true", shellTok, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /shell/jobs?running=true failed: %d %s", resp.StatusCode, string(raw))
	}
	var jobsResp struct {
		Jobs            []shell.JobRecord `json:"jobs"`
		BackgroundCount int               `json:"background_count"`
	}
	_ = json.Unmarshal(raw, &jobsResp)
	if jobsResp.BackgroundCount != 1 || len(jobsResp.Jobs) != 1 || jobsResp.Jobs[0].ID != bgJob.ID {
		t.Fatalf("unexpected running jobs list: %+v", jobsResp)
	}

	// 5. Stop via POST /shell/jobs/{id}/stop (no body, no Content-Type) and confirm immediate termination.
	resp, raw = call(http.MethodPost, "/shell/jobs/"+bgJob.ID+"/stop", shellTok, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /shell/jobs/{id}/stop failed: %d %s", resp.StatusCode, string(raw))
	}
	var stopResp struct {
		OK              bool               `json:"ok"`
		ID              string             `json:"id"`
		Killed          bool               `json:"killed"`
		Terminated      bool               `json:"terminated"`
		AlreadyStopped  bool               `json:"already_stopped"`
		Status          string             `json:"status"`
		BackgroundCount int                `json:"background_count"`
		Job             *shell.JobRecord   `json:"job"`
		Process         *shell.ProcessInfo `json:"process"`
	}
	_ = json.Unmarshal(raw, &stopResp)
	if !stopResp.OK || stopResp.ID != bgJob.ID || !stopResp.Killed || !stopResp.Terminated || stopResp.AlreadyStopped || stopResp.Status != "killed" || stopResp.BackgroundCount != 0 {
		t.Fatalf("unexpected stop response: %+v raw=%s", stopResp, string(raw))
	}
	if stopResp.Job == nil || stopResp.Job.Status != "killed" || stopResp.Process == nil || stopResp.Process.Running {
		t.Fatalf("expected stopped job/process details in stop response: %+v", stopResp)
	}

	// 6. Stopped job must IMMEDIATELY disappear from GET /shell/status and ?running=true queries.
	resp, raw = call(http.MethodGet, "/shell/status", shellTok, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /shell/status after stop failed: %d %s", resp.StatusCode, string(raw))
	}
	statusResp = struct {
		BackgroundCount int                 `json:"background_count"`
		ActiveExecCount int                 `json:"active_exec_count"`
		Processes       []shell.ProcessInfo `json:"processes"`
	}{}
	_ = json.Unmarshal(raw, &statusResp)
	if statusResp.BackgroundCount != 0 || len(statusResp.Processes) != 0 {
		t.Fatalf("stopped job must not remain in GET /shell/status: %+v", statusResp)
	}
	resp, raw = call(http.MethodGet, "/shell/jobs?running=true", shellTok, nil)
	_ = json.Unmarshal(raw, &jobsResp)
	if len(jobsResp.Jobs) != 0 || jobsResp.BackgroundCount != 0 {
		t.Fatalf("expected 0 running jobs after stop, got %+v", jobsResp)
	}
	resp, raw = call(http.MethodGet, "/shell/processes?running=true", shellTok, nil)
	var procsResp struct {
		Processes    []shell.ProcessInfo `json:"processes"`
		RunningCount int                 `json:"running_count"`
	}
	_ = json.Unmarshal(raw, &procsResp)
	if len(procsResp.Processes) != 0 || procsResp.RunningCount != 0 {
		t.Fatalf("expected 0 running processes after stop, got %+v", procsResp)
	}
	// Historical GET /shell/jobs/{id} still reports killed status.
	resp, raw = call(http.MethodGet, "/shell/jobs/"+bgJob.ID, shellTok, nil)
	var polled shell.JobRecord
	_ = json.Unmarshal(raw, &polled)
	if resp.StatusCode != http.StatusOK || polled.Status != "killed" {
		t.Fatalf("GET /shell/jobs/{id} expected killed, got %d %+v", resp.StatusCode, polled)
	}

	// 7. Second stop call is idempotent (200 OK, already_stopped=true, killed=false, terminated=true).
	resp, raw = call(http.MethodPost, "/shell/jobs/"+bgJob.ID+"/stop", shellTok, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("second stop expected 200, got %d %s", resp.StatusCode, string(raw))
	}
	stopResp = struct {
		OK              bool               `json:"ok"`
		ID              string             `json:"id"`
		Killed          bool               `json:"killed"`
		Terminated      bool               `json:"terminated"`
		AlreadyStopped  bool               `json:"already_stopped"`
		Status          string             `json:"status"`
		BackgroundCount int                `json:"background_count"`
		Job             *shell.JobRecord   `json:"job"`
		Process         *shell.ProcessInfo `json:"process"`
	}{}
	_ = json.Unmarshal(raw, &stopResp)
	if stopResp.Killed || !stopResp.AlreadyStopped || !stopResp.Terminated {
		t.Fatalf("expected idempotent already_stopped=true, got %+v", stopResp)
	}

	// 8. Stop variants: DELETE /shell/jobs/{id}, POST /shell/processes/{id}/stop, DELETE /shell/processes/{id}.
	for _, tc := range []struct {
		name   string
		method string
		pathFn func(id string) string
		body   any
	}{
		{"DELETE /shell/jobs/{id}", http.MethodDelete, func(id string) string { return "/shell/jobs/" + id }, map[string]any{"timeout_seconds": 5}},
		{"POST /shell/processes/{id}/stop", http.MethodPost, func(id string) string { return "/shell/processes/" + id + "/stop" }, nil},
		{"DELETE /shell/processes/{id}", http.MethodDelete, func(id string) string { return "/shell/processes/" + id }, nil},
	} {
		resp, raw = call(http.MethodPost, "/shell/exec", shellTok, map[string]any{
			"script":     "Start-Bg " + tc.name,
			"background": true,
			"label":      tc.name,
		})
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("%s launch failed: %d %s", tc.name, resp.StatusCode, string(raw))
		}
		var j shell.JobRecord
		_ = json.Unmarshal(raw, &j)

		resp, raw = call(tc.method, tc.pathFn(j.ID), shellTok, tc.body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s stop failed: %d %s", tc.name, resp.StatusCode, string(raw))
		}
		if !strings.Contains(string(raw), `"terminated":true`) || !strings.Contains(string(raw), `"background_count":0`) {
			t.Fatalf("%s unexpected response: %s", tc.name, string(raw))
		}
	}

	// 9. Unknown UUIDs return 404; invalid timeout_seconds returns 400.
	unknownID := "99999999-9999-4999-8999-999999999999"
	for _, tc := range []struct {
		m, p     string
		wantCode string
	}{
		{http.MethodPost, "/shell/jobs/" + unknownID + "/stop", "job_not_found"},
		{http.MethodDelete, "/shell/jobs/" + unknownID, "job_not_found"},
		{http.MethodPost, "/shell/processes/" + unknownID + "/stop", "process_not_found"},
		{http.MethodDelete, "/shell/processes/" + unknownID, "process_not_found"},
	} {
		resp, raw = call(tc.m, tc.p, shellTok, nil)
		if resp.StatusCode != http.StatusNotFound || !strings.Contains(string(raw), tc.wantCode) {
			t.Fatalf("%s %s expected 404 %s, got %d %s", tc.m, tc.p, tc.wantCode, resp.StatusCode, string(raw))
		}
	}
	if resp, _ := call(http.MethodPost, "/shell/jobs/"+bgJob.ID+"/stop", shellTok, map[string]any{"timeout_seconds": 99}); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("out-of-range timeout_seconds expected 400, got %d", resp.StatusCode)
	}

	// 10. After /shell/disable, GET /shell/jobs/{id} still works while stop routes return 503 shell_disabled.
	if resp, _ := call(http.MethodPost, "/shell/disable", appShellTok, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /shell/disable failed: %d", resp.StatusCode)
	}
	if resp, _ := call(http.MethodGet, "/shell/jobs/"+bgJob.ID, shellTok, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /shell/jobs/{id} after disable expected 200, got %d", resp.StatusCode)
	}
	if resp, _ := call(http.MethodPost, "/shell/jobs/"+bgJob.ID+"/stop", shellTok, nil); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("POST /shell/jobs/{id}/stop while disabled expected 503, got %d", resp.StatusCode)
	}
}

type flakyStopShellBackend struct {
	stubShellBackend
	allowKill atomic.Bool
	killCalls atomic.Int32
}

func (b *flakyStopShellBackend) StartPowerShell(ctx context.Context, cfg config.ShellConfig, workDir shell.LaunchDirectory, script string) (*shell.StartedProcess, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	outR, outW := io.Pipe()
	errR, errW := io.Pipe()
	done := make(chan struct{})
	var once sync.Once
	finish := func() {
		once.Do(func() {
			_ = outW.Close()
			_ = errW.Close()
			close(done)
		})
	}
	return &shell.StartedProcess{
		PID:    9191,
		Stdout: outR,
		Stderr: errR,
		Wait:   func() (int, error) { <-done; return 1, nil },
		Kill: func() error {
			b.killCalls.Add(1)
			if !b.allowKill.Load() {
				return errors.New("TerminateJobObject failed (win32=5 / 0x5): Access is denied.")
			}
			finish()
			return nil
		},
		Close: func() error {
			finish()
			return nil
		},
	}, nil
}

func TestShellDisableHTTP200IncompleteStopRetryAndStatusVisibility(t *testing.T) {
	workDir := t.TempDir()
	paths := config.BuildPaths(t.TempDir(), t.TempDir())
	cfg := config.DefaultGatewayConfig()
	cfg.Port = 0
	cfg.Shell.Enabled = true
	cfg.Shell.RunAsUser = `.\muse-shell`
	cfg.Shell.WorkingDir = workDir

	authMgr, _, err := auth.NewManager(paths.MasterTokenFile, paths.ScopedTokensFile, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	auditLog, err := audit.Open(paths.AuditLogFile)
	if err != nil {
		t.Fatal(err)
	}
	defer auditLog.Close()

	fb := &flakyStopShellBackend{}
	mgr, err := NewManagerWithShellBackend(paths, cfg, authMgr, auditLog, fb)
	if err != nil {
		t.Fatal(err)
	}
	mgr.Shell().SetRetryInterval(25 * time.Millisecond)
	mgr.Shell().SetKillAllTimeout(150 * time.Millisecond)
	defer func() {
		fb.allowKill.Store(true)
		mgr.Close()
	}()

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
	_, appShellTok, _ := authMgr.CreateScoped("iphone-shell", []string{"approve:shell"}, 0)
	_, shellTok, _ := authMgr.CreateScoped("muse-shell", []string{"shell"}, 0)

	call := func(method, path, token string, body any) (*http.Response, []byte) {
		var r io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			r = bytes.NewReader(b)
		}
		httpReq, _ := http.NewRequest(method, "http://"+srv.Addr()+path, r)
		httpReq.Header.Set("Authorization", "Bearer "+token)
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

	// Enable /shell through standard approval flow.
	resp, raw := call(http.MethodPost, "/shell/request", shellTok, map[string]any{"reason": "e2e issue 4"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /shell/request expected 201, got %d %s", resp.StatusCode, string(raw))
	}
	var reqWrap struct {
		Request ApprovalRequest `json:"request"`
	}
	_ = json.Unmarshal(raw, &reqWrap)
	if resp, raw := call(http.MethodPost, "/shell/enable", appShellTok, map[string]any{"request_id": reqWrap.Request.ID}); resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /shell/enable failed: %d %s", resp.StatusCode, string(raw))
	}

	// Launch a background job.
	resp, raw = call(http.MethodPost, "/shell/exec", shellTok, map[string]any{
		"script":     "Start-StubEngine",
		"background": true,
		"label":      "flaky-bg",
	})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST /shell/exec background expected 202, got %d %s", resp.StatusCode, string(raw))
	}
	var bgJob shell.JobRecord
	_ = json.Unmarshal(raw, &bgJob)

	// While running normally (not stopping), GET /shell/status must report 0 unconfirmed and empty remaining_job_ids.
	resp, raw = call(http.MethodGet, "/shell/status", shellTok, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /shell/status while ON failed: %d %s", resp.StatusCode, string(raw))
	}
	var statusBody struct {
		Enabled              bool                `json:"enabled"`
		BackgroundCount      int                 `json:"background_count"`
		ActiveExecCount      int                 `json:"active_exec_count"`
		UnconfirmedStopCount int                 `json:"unconfirmed_stop_count"`
		RemainingJobIDs      []string            `json:"remaining_job_ids"`
		TerminationRetrying  bool                `json:"termination_retrying"`
		LastStopError        string              `json:"last_stop_error"`
		Processes            []shell.ProcessInfo `json:"processes"`
	}
	_ = json.Unmarshal(raw, &statusBody)
	if !statusBody.Enabled || statusBody.BackgroundCount != 1 || statusBody.UnconfirmedStopCount != 0 || len(statusBody.RemainingJobIDs) != 0 || statusBody.TerminationRetrying {
		t.Fatalf("unexpected healthy /shell/status: %+v", statusBody)
	}

	// 1. POST /shell/disable while TerminateJobObject fails MUST still return HTTP 200 (gate closed),
	//    with ok=false, gate_closed=true, enabled=false, all_terminated=false, and remaining job IDs + error.
	resp, raw = call(http.MethodPost, "/shell/disable", appShellTok, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /shell/disable must return HTTP 200 even on incomplete termination, got %d %s", resp.StatusCode, string(raw))
	}
	var disRes struct {
		OK               bool     `json:"ok"`
		GateClosed       bool     `json:"gate_closed"`
		Enabled          bool     `json:"enabled"`
		WasEnabled       bool     `json:"was_enabled"`
		AllTerminated    bool     `json:"all_terminated"`
		KilledBg         int      `json:"killed_bg"`
		RequestedBg      int      `json:"requested_bg"`
		RemainingBgCount int      `json:"remaining_bg_count"`
		RemainingJobIDs  []string `json:"remaining_job_ids"`
		Errors           []string `json:"errors"`
	}
	_ = json.Unmarshal(raw, &disRes)
	if disRes.OK || !disRes.GateClosed || disRes.Enabled || !disRes.WasEnabled || disRes.AllTerminated ||
		disRes.KilledBg != 0 || disRes.RequestedBg != 1 || disRes.RemainingBgCount != 1 ||
		len(disRes.RemainingJobIDs) != 1 || disRes.RemainingJobIDs[0] != bgJob.ID ||
		len(disRes.Errors) == 0 || !strings.Contains(disRes.Errors[0], "win32=5") {
		t.Fatalf("unexpected incomplete /shell/disable payload: %+v raw=%s", disRes, string(raw))
	}

	// 2. Condition ②: Status visibility while /shell gate is OFF!
	//    GET /shell/status (shell token) MUST remain readable and report remaining job + retrying state.
	resp, raw = call(http.MethodGet, "/shell/status", shellTok, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /shell/status while OFF expected 200, got %d %s", resp.StatusCode, string(raw))
	}
	statusBody = struct {
		Enabled              bool                `json:"enabled"`
		BackgroundCount      int                 `json:"background_count"`
		ActiveExecCount      int                 `json:"active_exec_count"`
		UnconfirmedStopCount int                 `json:"unconfirmed_stop_count"`
		RemainingJobIDs      []string            `json:"remaining_job_ids"`
		TerminationRetrying  bool                `json:"termination_retrying"`
		LastStopError        string              `json:"last_stop_error"`
		Processes            []shell.ProcessInfo `json:"processes"`
	}{}
	_ = json.Unmarshal(raw, &statusBody)
	if statusBody.Enabled || statusBody.BackgroundCount != 1 || statusBody.UnconfirmedStopCount != 1 ||
		len(statusBody.RemainingJobIDs) != 1 || statusBody.RemainingJobIDs[0] != bgJob.ID ||
		!statusBody.TerminationRetrying || !strings.Contains(statusBody.LastStopError, "win32=5") ||
		len(statusBody.Processes) != 1 || !statusBody.Processes[0].Stopping {
		t.Fatalf("GET /shell/status while OFF must expose unconfirmed stop details: %+v raw=%s", statusBody, string(raw))
	}
	// Token isolation still holds on GET /shell/status while OFF.
	for _, tok := range []string{masterTok, appShellTok} {
		if resp, _ := call(http.MethodGet, "/shell/status", tok, nil); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("non-shell token on GET /shell/status expected 403, got %d", resp.StatusCode)
		}
	}

	// GET /shell/requests (approve:shell token) and Manager Snapshot also expose remaining unconfirmed jobs.
	resp, raw = call(http.MethodGet, "/shell/requests", appShellTok, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /shell/requests failed: %d %s", resp.StatusCode, string(raw))
	}
	var reqsBody struct {
		ActiveEnabled        bool     `json:"active_enabled"`
		UnconfirmedStopCount int      `json:"unconfirmed_stop_count"`
		RemainingJobIDs      []string `json:"remaining_job_ids"`
		TerminationRetrying  bool     `json:"termination_retrying"`
		LastStopError        string   `json:"last_stop_error"`
	}
	_ = json.Unmarshal(raw, &reqsBody)
	if reqsBody.ActiveEnabled || reqsBody.UnconfirmedStopCount != 1 || len(reqsBody.RemainingJobIDs) != 1 || reqsBody.RemainingJobIDs[0] != bgJob.ID || !reqsBody.TerminationRetrying {
		t.Fatalf("GET /shell/requests must expose unconfirmed stop state: %+v raw=%s", reqsBody, string(raw))
	}
	snap := mgr.Snapshot()
	if snap.Shell.Enabled || snap.Shell.UnconfirmedStopCount != 1 || len(snap.Shell.RemainingJobIDs) != 1 || snap.Shell.RemainingJobIDs[0] != bgJob.ID || !snap.Shell.TerminationRetrying {
		t.Fatalf("Snapshot().Shell must expose unconfirmed stop state for tray/UI: %+v", snap.Shell)
	}

	// 3. Gate remains locked against re-enabling while recovery is in progress (409 shell_recovery_in_progress).
	resp, raw = call(http.MethodPost, "/shell/request", shellTok, map[string]any{"reason": "re-enable during recovery"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /shell/request expected 201, got %d %s", resp.StatusCode, string(raw))
	}
	var req2 struct {
		Request ApprovalRequest `json:"request"`
	}
	_ = json.Unmarshal(raw, &req2)
	resp, raw = call(http.MethodPost, "/shell/enable", appShellTok, map[string]any{"request_id": req2.Request.ID})
	if resp.StatusCode != http.StatusConflict || !strings.Contains(string(raw), "shell_recovery_in_progress") || mgr.ShellEnabled() {
		t.Fatalf("POST /shell/enable during recovery expected 409 shell_recovery_in_progress, got %d %s (enabled=%v)", resp.StatusCode, string(raw), mgr.ShellEnabled())
	}
	if _, _, err := mgr.ToggleShell(true); err == nil || mgr.ShellEnabled() {
		t.Fatalf("local ToggleShell(true) must be refused while unconfirmed stops exist: err=%v enabled=%v", err, mgr.ShellEnabled())
	}
	if resp, _ := call(http.MethodPost, "/shell/exec", shellTok, map[string]any{"script": "whoami"}); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("POST /shell/exec while OFF expected 503, got %d", resp.StatusCode)
	}

	// 4. Condition ①: Server-side background retry confirms termination once OS kill succeeds.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && fb.killCalls.Load() < 2 {
		time.Sleep(10 * time.Millisecond)
	}
	if fb.killCalls.Load() < 2 {
		t.Fatalf("expected server-side background retry to re-attempt Kill(), got %d call(s)", fb.killCalls.Load())
	}
	fb.allowKill.Store(true)

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		resp, raw = call(http.MethodGet, "/shell/status", shellTok, nil)
		_ = json.Unmarshal(raw, &statusBody)
		if resp.StatusCode == http.StatusOK && statusBody.UnconfirmedStopCount == 0 && statusBody.BackgroundCount == 0 && !statusBody.TerminationRetrying {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if statusBody.UnconfirmedStopCount != 0 || statusBody.BackgroundCount != 0 || len(statusBody.RemainingJobIDs) != 0 || statusBody.TerminationRetrying || len(statusBody.Processes) != 0 {
		t.Fatalf("expected clean /shell/status after background recovery, got %+v", statusBody)
	}

	// Job status is finalized as "killed" and audit log records both incomplete stop and recovery.
	resp, raw = call(http.MethodGet, "/shell/jobs/"+bgJob.ID, shellTok, nil)
	var finalJob shell.JobRecord
	_ = json.Unmarshal(raw, &finalJob)
	if resp.StatusCode != http.StatusOK || finalJob.Status != "killed" {
		t.Fatalf("expected recovered job status=killed, got %d %+v", resp.StatusCode, finalJob)
	}
	var auditStr string
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		auditBlob, _ := json.Marshal(auditLog.Recent(100, "", ""))
		auditStr = string(auditBlob)
		if strings.Contains(auditStr, "shell_stop_incomplete") && strings.Contains(auditStr, "shell_stop_recovered") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.Contains(auditStr, "shell_stop_incomplete") || !strings.Contains(auditStr, "shell_stop_recovered") {
		t.Fatalf("expected both shell_stop_incomplete and shell_stop_recovered in audit log: %s", auditStr)
	}

	// 5. Once recovery completes, re-enabling /shell succeeds and clean /shell/disable reports all_terminated=true.
	resp, raw = call(http.MethodPost, "/shell/enable", appShellTok, map[string]any{"request_id": req2.Request.ID})
	if resp.StatusCode != http.StatusOK || !mgr.ShellEnabled() {
		t.Fatalf("POST /shell/enable after recovery expected 200, got %d %s", resp.StatusCode, string(raw))
	}
	resp, raw = call(http.MethodPost, "/shell/disable", appShellTok, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("clean POST /shell/disable expected 200, got %d %s", resp.StatusCode, string(raw))
	}
	disRes = struct {
		OK               bool     `json:"ok"`
		GateClosed       bool     `json:"gate_closed"`
		Enabled          bool     `json:"enabled"`
		WasEnabled       bool     `json:"was_enabled"`
		AllTerminated    bool     `json:"all_terminated"`
		KilledBg         int      `json:"killed_bg"`
		RequestedBg      int      `json:"requested_bg"`
		RemainingBgCount int      `json:"remaining_bg_count"`
		RemainingJobIDs  []string `json:"remaining_job_ids"`
		Errors           []string `json:"errors"`
	}{}
	_ = json.Unmarshal(raw, &disRes)
	if !disRes.OK || !disRes.GateClosed || disRes.Enabled || !disRes.AllTerminated || len(disRes.RemainingJobIDs) != 0 || len(disRes.Errors) != 0 {
		t.Fatalf("unexpected clean /shell/disable payload: %+v raw=%s", disRes, string(raw))
	}
}
