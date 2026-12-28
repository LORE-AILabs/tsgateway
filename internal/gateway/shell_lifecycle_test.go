package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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

type gatedShellBackend struct {
	stubShellBackend
	starts  atomic.Int32
	entered chan struct{}
	release chan struct{}
}

type gatedShellKillBackend struct {
	stubShellBackend
	entered func()
	release <-chan struct{}
}

func (b *gatedShellKillBackend) StartPowerShell(ctx context.Context, cfg config.ShellConfig, workDir shell.LaunchDirectory, script string) (*shell.StartedProcess, error) {
	proc, err := b.stubShellBackend.StartPowerShell(ctx, cfg, workDir, script)
	if err != nil {
		return nil, err
	}
	kill := proc.Kill
	proc.Kill = func() error {
		b.entered()
		<-b.release
		return kill()
	}
	return proc, nil
}

func TestShellDisableKeepsStatusAndAdmissionInSync(t *testing.T) {
	paths := config.BuildPaths(t.TempDir(), t.TempDir())
	cfg := config.DefaultGatewayConfig()
	cfg.Shell.Enabled = true
	cfg.Shell.RunAsUser = `.muse-shell`
	cfg.Shell.WorkingDir = t.TempDir()
	authMgr, _, err := auth.NewManager(paths.MasterTokenFile, paths.ScopedTokensFile, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	auditLog, err := audit.Open(paths.AuditLogFile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = auditLog.Close() })
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	backend := &gatedShellKillBackend{
		stubShellBackend: stubShellBackend{blocking: true},
		entered:          sync.OnceFunc(func() { close(entered) }),
		release:          release,
	}
	mgr, err := NewManagerWithShellBackend(paths, cfg, authMgr, auditLog, backend)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mgr.Close)
	defer unblock()
	if _, err := mgr.ToggleShellDetailed(true); err != nil {
		t.Fatal(err)
	}
	req := shell.ExecRequest{Script: "test", Background: true}
	if _, err := mgr.ExecShell(context.Background(), req, shell.ExecMeta{}); err != nil {
		t.Fatal(err)
	}
	stopped := make(chan shell.KillAllResult, 1)
	go func() {
		_, _, res := mgr.DisableShellAccessDetailed("iphone", "alice@example.test")
		stopped <- res
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("disable did not request termination")
	}
	if mgr.ShellEnabled() || mgr.Snapshot().Shell.Enabled {
		t.Fatal("shell status must be off while disable is stopping processes")
	}
	if _, err := mgr.ToggleShellDetailed(true); err == nil {
		t.Fatal("enable overtook disable before termination confirmation")
	}
	if _, err := mgr.ExecShell(context.Background(), req, shell.ExecMeta{}); err == nil {
		t.Fatal("runner admitted a launch while disabled")
	}
	unblock()
	if res := <-stopped; !res.AllTerminated || res.ConfirmedBg != 1 {
		t.Fatalf("unexpected disable result: %+v", res)
	}
	if _, err := mgr.ToggleShellDetailed(true); err != nil || !mgr.ShellEnabled() {
		t.Fatalf("re-enable following confirmed stop: %v", err)
	}
	if _, err := mgr.ExecShell(context.Background(), req, shell.ExecMeta{}); err != nil {
		t.Fatalf("shell status was on with admission closed: %v", err)
	}
}

func (b *gatedShellBackend) StartPowerShell(ctx context.Context, cfg config.ShellConfig, workDir shell.LaunchDirectory, script string) (*shell.StartedProcess, error) {
	start := b.starts.Add(1)
	b.entered <- struct{}{}
	select {
	case <-b.release:
		proc, err := b.stubShellBackend.StartPowerShell(ctx, cfg, workDir, script)
		if err == nil {
			proc.PID += int(start)
		}
		return proc, err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestShellConcurrentBackgroundSubmissions(t *testing.T) {
	paths := config.BuildPaths(t.TempDir(), t.TempDir())
	cfg := config.DefaultGatewayConfig()
	cfg.Shell.Enabled = true
	cfg.Shell.RunAsUser = `.\muse-shell`
	cfg.Shell.WorkingDir = t.TempDir()
	cfg.Shell.MaxBackgroundProcesses = 2

	authMgr, _, err := auth.NewManager(paths.MasterTokenFile, paths.ScopedTokensFile, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	auditLog, err := audit.Open(paths.AuditLogFile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = auditLog.Close() })
	backend := &gatedShellBackend{
		stubShellBackend: stubShellBackend{blocking: true},
		entered:          make(chan struct{}, 8),
		release:          make(chan struct{}),
	}
	mgr, err := NewManagerWithShellBackend(paths, cfg, authMgr, auditLog, backend)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mgr.Close() })
	release := sync.OnceFunc(func() { close(backend.release) })
	t.Cleanup(release)
	if _, _, err := mgr.ToggleShell(true); err != nil {
		t.Fatal(err)
	}

	newToken := func(label, scope string) string {
		t.Helper()
		_, token, err := authMgr.CreateScoped(label, []string{scope}, 0)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	token := newToken("shell", "shell")
	otherToken := newToken("shell", "shell")
	approver := newToken("iphone", "approve:shell")
	srv := &Server{mgr: mgr, slots: make(chan struct{}, 16)}
	call := func(method, path, token, user, key, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if key != "" {
			req.Header.Set("Idempotency-Key", key)
		}
		req.Header.Set("Tailscale-User-Login", user)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}
	requireResponse := func(rec *httptest.ResponseRecorder, status int, contents string) {
		t.Helper()
		if rec.Code != status || !strings.Contains(rec.Body.String(), contents) {
			t.Fatalf("expected %d and %q, got %d %s", status, contents, rec.Code, rec.Body)
		}
	}

	const (
		key    = "11111111-1111-4111-8111-111111111111"
		user   = "alice@example.test"
		script = `{"script":"Start-Engine","background":true}`
	)
	submit := func(token, user, key, body string) *httptest.ResponseRecorder {
		return call(http.MethodPost, "/shell/exec", token, user, key, body)
	}
	type response struct {
		key string
		rec *httptest.ResponseRecorder
	}
	raceRequests := func(keys ...string) <-chan response {
		responses := make(chan response, len(keys))
		start := make(chan struct{})
		for _, key := range keys {
			go func() {
				<-start
				responses <- response{key, submit(token, user, key, script)}
			}()
		}
		close(start)
		return responses
	}
	receive := func(responses <-chan response) response {
		t.Helper()
		select {
		case result := <-responses:
			return result
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for a response")
			return response{}
		}
	}
	awaitLaunch := func() {
		t.Helper()
		select {
		case <-backend.entered:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for a launch")
		}
	}

	duplicates := raceRequests(key, key)
	awaitLaunch()
	requireResponse(receive(duplicates).rec, http.StatusConflict, "idempotency_in_progress")
	requireResponse(submit(token, user, key, `{"script":"Other","background":true}`), http.StatusConflict, "idempotency_conflict")
	requireResponse(submit(otherToken, user, key, script), http.StatusConflict, "idempotency_conflict")
	requireResponse(submit(token, "bob@example.test", key, script), http.StatusConflict, "idempotency_conflict")

	distinct := raceRequests(
		"22222222-2222-4222-8222-222222222222",
		"33333333-3333-4333-8333-333333333333",
		"44444444-4444-4444-8444-444444444444",
	)
	awaitLaunch()
	for i := 0; i < 2; i++ {
		requireResponse(receive(distinct).rec, http.StatusTooManyRequests, "max_background_processes")
	}
	if st := mgr.Shell().StatusSnapshot(); st.StartingCount != 2 || backend.starts.Load() != 2 {
		t.Fatalf("expected exactly two reserved launches, got %+v and %d starts", st, backend.starts.Load())
	}

	decodeJob := func(result response, status int) shell.JobRecord {
		t.Helper()
		requireResponse(result.rec, status, "")
		var job shell.JobRecord
		if err := json.Unmarshal(result.rec.Body.Bytes(), &job); err != nil {
			t.Fatal(err)
		}
		if job.ID == "" || job.ID == result.key {
			t.Fatalf("expected a gateway-generated job ID, got %+v", job)
		}
		return job
	}
	release()
	first := decodeJob(receive(duplicates), http.StatusAccepted)
	second := decodeJob(receive(distinct), http.StatusAccepted)
	if first.ID == second.ID || first.PID == second.PID {
		t.Fatalf("expected distinct jobs and processes, got %+v and %+v", first, second)
	}

	replay := decodeJob(response{key, submit(token, user, key, script)}, http.StatusAccepted)
	if replay.ID != first.ID || backend.starts.Load() != 2 {
		t.Fatalf("retry did not replay the original launch: %+v, %d starts", replay, backend.starts.Load())
	}
	running := call(http.MethodGet, "/shell/jobs?running=true", token, user, "", "")
	var jobs struct {
		Jobs            []shell.JobRecord `json:"jobs"`
		BackgroundCount int               `json:"background_count"`
	}
	requireResponse(running, http.StatusOK, "")
	if err := json.Unmarshal(running.Body.Bytes(), &jobs); err != nil {
		t.Fatal(err)
	}
	if jobs.BackgroundCount != 2 || len(jobs.Jobs) != 2 {
		t.Fatalf("expected both active jobs to be visible: %+v", jobs)
	}
	for _, id := range []string{first.ID, second.ID} {
		requireResponse(call(http.MethodGet, "/shell/processes/"+id, token, user, "", ""), http.StatusOK, `"running":true`)
	}

	requireResponse(call(http.MethodPost, "/shell/jobs/"+first.ID+"/stop", token, user, "", ""), http.StatusOK, `"terminated":true`)
	replay = decodeJob(response{key, submit(token, user, key, script)}, http.StatusOK)
	if replay.ID != first.ID || replay.Status != "killed" || backend.starts.Load() != 2 {
		t.Fatalf("stopped job was not replayed: %+v, %d starts", replay, backend.starts.Load())
	}
	requireResponse(call(http.MethodPost, "/shell/disable", approver, user, "", ""), http.StatusOK, `"all_terminated":true`)
	requireResponse(call(http.MethodGet, "/shell/jobs/"+second.ID, token, user, "", ""), http.StatusOK, `"status":"killed"`)
	if _, bg := mgr.Shell().ActiveCounts(); bg != 0 {
		t.Fatalf("expected no active background jobs, got %d", bg)
	}
	transcripts := mgr.Shell().Transcripts().Recent(10)
	if len(transcripts) != 2 {
		t.Fatalf("expected two transcripts, got %+v", transcripts)
	}
	for _, tr := range transcripts {
		if !tr.Completed || (tr.ExecID != first.ID && tr.ExecID != second.ID) {
			t.Fatalf("unexpected transcript: %+v", tr)
		}
	}
}

type finishWriteFailureBackend struct {
	stubShellBackend
	blockFinish func()
}

func (b *finishWriteFailureBackend) StartPowerShell(ctx context.Context, cfg config.ShellConfig, workDir shell.LaunchDirectory, script string) (*shell.StartedProcess, error) {
	b.blockFinish()
	return b.stubShellBackend.StartPowerShell(ctx, cfg, workDir, script)
}

func TestShellExecAuditFailureReturnsJob(t *testing.T) {
	paths := config.BuildPaths(t.TempDir(), t.TempDir())
	cfg := config.DefaultGatewayConfig()
	cfg.Shell.Enabled, cfg.Shell.RunAsUser, cfg.Shell.WorkingDir = true, `.\test-user`, t.TempDir()
	authMgr, _, err := auth.NewManager(paths.MasterTokenFile, paths.ScopedTokensFile, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	auditLog, err := audit.Open(paths.AuditLogFile)
	if err != nil {
		t.Fatal(err)
	}
	defer auditLog.Close()

	backend := &finishWriteFailureBackend{}
	mgr, err := NewManagerWithShellBackend(paths, cfg, authMgr, auditLog, backend)
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	backend.blockFinish = func() {
		store := mgr.Shell().Transcripts()
		records := store.Recent(1)
		if len(records) != 1 {
			t.Fatal("missing start record")
		}
		log := filepath.Join(store.Dir(), records[0].File)
		if err := os.Rename(log, log+".saved"); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(log, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := mgr.ToggleShell(true); err != nil {
		t.Fatal(err)
	}
	_, token, err := authMgr.CreateScoped("shell", []string{"shell"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{mgr: mgr, slots: make(chan struct{}, 1)}
	req := httptest.NewRequest(http.MethodPost, "/shell/exec", strings.NewReader(`{"script":"test"}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", "00000000-0000-4000-8000-000000000001")
	resp := httptest.NewRecorder()
	srv.ServeHTTP(resp, req)

	var body struct {
		Error string          `json:"error"`
		Job   shell.JobRecord `json:"job"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if resp.Code != http.StatusInternalServerError || body.Error != "transcript_unavailable" ||
		body.Job.ID == "" || body.Job.Status != "failed" || !body.Job.TranscriptIncomplete {
		t.Fatalf("status=%d body=%s", resp.Code, resp.Body)
	}
}
