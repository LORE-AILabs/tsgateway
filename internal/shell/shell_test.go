package shell

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/LORE-AILabs/tsgateway/internal/config"
	"github.com/LORE-AILabs/tsgateway/internal/httputil"
)

type fakeBackend struct {
	mu         sync.Mutex
	startCount int32
	killCount  int32
	creds      map[string][2]string
	startFn    func(cfg config.ShellConfig, workDir LaunchDirectory, script string) (*StartedProcess, error)
	startCtxFn func(ctx context.Context, cfg config.ShellConfig, workDir LaunchDirectory, script string) (*StartedProcess, error)
}

func newFakeBackend() *fakeBackend {
	return &fakeBackend{creds: make(map[string][2]string)}
}

func (f *fakeBackend) VerifyStandardUser(cfg config.ShellConfig) UserCheckResult {
	has, _ := f.HasCredentials(cfg.EffectiveCredentialTarget())
	if cfg.RunAsUser == "" || !has {
		return UserCheckResult{OK: false, RunAsUser: cfg.RunAsUser, HasCredentials: has, Detail: "missing user or cred"}
	}
	return UserCheckResult{OK: true, RunAsUser: cfg.RunAsUser, SID: "S-1-5-21-1001", HasCredentials: true, Detail: "ok"}
}

func (f *fakeBackend) SaveCredentials(target, username, password string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.creds[target] = [2]string{username, password}
	return nil
}

func (f *fakeBackend) DeleteCredentials(target string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.creds, target)
	return nil
}

func (f *fakeBackend) HasCredentials(target string) (bool, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.creds[target]
	return ok, v[0]
}

func (f *fakeBackend) StartPowerShell(ctx context.Context, cfg config.ShellConfig, workDir LaunchDirectory, script string) (*StartedProcess, error) {
	atomic.AddInt32(&f.startCount, 1)
	f.mu.Lock()
	ctxFn := f.startCtxFn
	fn := f.startFn
	f.mu.Unlock()
	if ctxFn != nil {
		return ctxFn(ctx, cfg, workDir, script)
	}
	if fn != nil {
		return fn(cfg, workDir, script)
	}
	return f.makeSimpleProc(1234, "hello\n", "", 0), nil
}

func (f *fakeBackend) makeSimpleProc(pid int, stdout, stderr string, exitCode int) *StartedProcess {
	return &StartedProcess{
		PID:    pid,
		Stdout: io.NopCloser(strings.NewReader(stdout)),
		Stderr: io.NopCloser(strings.NewReader(stderr)),
		Wait:   func() (int, error) { return exitCode, nil },
		Kill:   func() error { atomic.AddInt32(&f.killCount, 1); return nil },
		Close:  func() error { return nil },
	}
}

func (f *fakeBackend) makeBlockingProc(pid int) (*StartedProcess, chan struct{}) {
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
	go func() {
		_, _ = outW.Write([]byte("engine starting...\n"))
	}()
	return &StartedProcess{
		PID:    pid,
		Stdout: outR,
		Stderr: errR,
		Wait: func() (int, error) {
			<-done
			return 1, nil
		},
		Kill: func() error {
			atomic.AddInt32(&f.killCount, 1)
			finish()
			return nil
		},
		Close: func() error {
			finish()
			return nil
		},
	}, done
}

func TestShellRunnerTranscriptFailClosedOutputCapWorkDirAndKillAll(t *testing.T) {
	workDir := t.TempDir()
	subDir := filepath.Join(workDir, "sub")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	transcriptDir := filepath.Join(t.TempDir(), "transcripts")

	cfg := config.DefaultShellConfig()
	cfg.Enabled = true
	cfg.RunAsUser = `.\muse-shell`
	cfg.WorkingDir = workDir
	cfg.MaxOutputBytes = 4096

	fb := newFakeBackend()
	r, err := NewRunner(cfg, transcriptDir, fb)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	// 1. Synchronous execution persists full output alongside its JSONL records.
	bigOut := strings.Repeat("A", 5000)
	fb.startFn = func(c config.ShellConfig, wd LaunchDirectory, script string) (*StartedProcess, error) {
		return fb.makeSimpleProc(4242, bigOut, "warn\n", 0), nil
	}
	job, err := r.Exec(context.Background(), ExecRequest{
		Script:     "Write-Output 'secret-check-script'",
		WorkingDir: "sub",
	}, ExecMeta{
		ApprovalRequestID: "req-1",
		ApproverLabel:     "iphone-shell",
		CallerLabel:       "muse-shell",
	})
	if err != nil {
		t.Fatalf("Exec failed: %v", err)
	}
	if job.Status != "completed" || job.ExitCode == nil || *job.ExitCode != 0 {
		t.Fatalf("unexpected job result: %+v", job)
	}
	if !job.StdoutTruncated || len(job.Stdout) != 4096 || job.StdoutSHA256 == "" {
		t.Fatalf("expected truncated 4096-byte stdout with sha256: len=%d trunc=%v sha=%s", len(job.Stdout), job.StdoutTruncated, job.StdoutSHA256)
	}
	if job.WorkingDir != subDir {
		t.Fatalf("expected workDir=%s, got %s", subDir, job.WorkingDir)
	}

	// Reload transcript store from disk to verify persistence of start + finish phases.
	reloaded, err := OpenTranscriptStore(transcriptDir)
	if err != nil {
		t.Fatalf("reload TranscriptStore: %v", err)
	}
	rec, ok := reloaded.Get(job.ID)
	if !ok || !rec.Completed || rec.Script != "Write-Output 'secret-check-script'" || rec.ApproverLabel != "iphone-shell" || rec.Stderr != "warn\n" {
		t.Fatalf("reloaded transcript mismatch: ok=%v rec=%+v", ok, rec)
	}
	if raw, err := os.ReadFile(filepath.Join(transcriptDir, rec.StdoutFile)); err != nil || string(raw) != bigOut {
		t.Fatalf("full stdout persisted %d bytes, error = %v", len(raw), err)
	}

	// 2. Working directory traversal & absolute override MUST be rejected.
	for _, bad := range []string{"../escape", "/etc", `C:\Windows`} {
		if _, err := r.Exec(context.Background(), ExecRequest{Script: "whoami", WorkingDir: bad}, ExecMeta{}); err == nil {
			t.Fatalf("bad working_dir %q must be rejected", bad)
		}
	}

	// 3. Fail-Closed transcript test: break transcript directory -> command MUST NOT start!
	beforeStarts := atomic.LoadInt32(&fb.startCount)
	brokenPath := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(brokenPath, []byte("file"), 0o600); err != nil {
		t.Fatal(err)
	}
	rFail := &Runner{
		cfg:         cfg,
		backend:     fb,
		transcripts: &TranscriptStore{dir: brokenPath, records: make(map[string]*TranscriptRecord)},
		activeExecs: make(map[string]*activeExecHandle),
		jobs:        make(map[string]*JobRecord),
		bgProcs:     make(map[string]*bgProcessEntry),
	}
	if _, err := rFail.Exec(context.Background(), ExecRequest{Script: "whoami"}, ExecMeta{}); err == nil {
		t.Fatal("expected Exec to fail-closed when transcript cannot be written")
	}
	if atomic.LoadInt32(&fb.startCount) != beforeStarts {
		t.Fatal("StartPowerShell MUST NOT be invoked when WriteStart fails")
	}

	// 4. Background engine launch + foreground blocking command + KillAll!
	fb.startFn = func(c config.ShellConfig, wd LaunchDirectory, script string) (*StartedProcess, error) {
		p, _ := fb.makeBlockingProc(9001)
		return p, nil
	}
	bgJob, err := r.Exec(context.Background(), ExecRequest{
		Script:     "Start-Engine --host 127.0.0.1 --port 8000",
		Background: true,
		Label:      "test-engine",
	}, ExecMeta{CallerLabel: "muse-shell"})
	if err != nil {
		t.Fatalf("background Exec failed: %v", err)
	}
	if bgJob.Mode != "background" || bgJob.Status != "running" {
		t.Fatalf("unexpected bg job: %+v", bgJob)
	}
	if _, bgCnt := r.ActiveCounts(); bgCnt != 1 {
		t.Fatalf("expected 1 running background process, got %d", bgCnt)
	}

	// Launch an async foreground command that blocks until killed.
	asyncJob, err := r.Exec(context.Background(), ExecRequest{
		Script: "Start-Sleep 300",
		Async:  true,
	}, ExecMeta{CallerLabel: "muse-shell"})
	if err != nil {
		t.Fatalf("async Exec failed: %v", err)
	}
	// Wait briefly until activeExecs registers the started process.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		ex, _ := r.ActiveCounts()
		if ex == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	ke, kb := r.KillAll("remote_disable")
	if ke != 1 || kb != 1 {
		t.Fatalf("KillAll expected (1, 1), got (%d, %d)", ke, kb)
	}
	// Wait for both goroutines to finish recording transcripts.
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		ex, bg := r.ActiveCounts()
		j, _ := r.GetJob(asyncJob.ID)
		if ex == 0 && bg == 0 && j.Status == "killed" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	jFinal, _ := r.GetJob(asyncJob.ID)
	if jFinal.Status != "killed" || jFinal.KilledReason != "remote_disable" {
		t.Fatalf("expected killed async job, got %+v", jFinal)
	}
	pInfo, ok := r.GetProcess(bgJob.ID)
	if !ok || pInfo.Running || pInfo.KilledReason != "remote_disable" {
		t.Fatalf("expected killed background process, got ok=%v %+v", ok, pInfo)
	}

	// 5. Command timeout kills hung process via Job Object.
	fb.startFn = func(c config.ShellConfig, wd LaunchDirectory, script string) (*StartedProcess, error) {
		p, _ := fb.makeBlockingProc(9999)
		return p, nil
	}
	// Use a short context timeout via Exec ctx to test cancellation quickly.
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	tJob, err := r.Exec(ctx, ExecRequest{Script: "Start-Sleep 10"}, ExecMeta{CallerLabel: "muse-shell"})
	if err != nil {
		t.Fatalf("Exec timeout test failed: %v", err)
	}
	if tJob.Status != "killed" && tJob.Status != "timed_out" {
		t.Fatalf("expected killed or timed_out status, got %+v", tJob)
	}

	// 6. StartPowerShell launch failure still writes finish transcript.
	fb.startFn = func(c config.ShellConfig, wd LaunchDirectory, script string) (*StartedProcess, error) {
		return nil, errors.New("account disabled (ERROR_ACCOUNT_DISABLED)")
	}
	errJob, err := r.Exec(context.Background(), ExecRequest{Script: "whoami"}, ExecMeta{CallerLabel: "muse-shell"})
	if err != nil {
		t.Fatalf("expected job record with failed status, got err: %v", err)
	}
	if errJob.Status != "failed" || !strings.Contains(errJob.Error, "ERROR_ACCOUNT_DISABLED") {
		t.Fatalf("unexpected failed job: %+v", errJob)
	}
}

func decodePowerShellCommand(t *testing.T, encoded string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("decode -EncodedCommand base64: %v", err)
	}
	if len(raw)%2 != 0 {
		t.Fatalf("decoded UTF-16LE payload has odd byte length %d", len(raw))
	}
	u16 := make([]uint16, len(raw)/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(raw[i*2:])
	}
	return string(utf16.Decode(u16))
}

func extractEncodedLoader(t *testing.T, exe, cmdLine string) string {
	t.Helper()
	prefix := `"` + exe + `" -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -EncodedCommand `
	if !strings.HasPrefix(cmdLine, prefix) {
		t.Fatalf("cmdLine %q missing expected prefix %q", cmdLine, prefix)
	}
	encoded := strings.TrimPrefix(cmdLine, prefix)
	if encoded == "" {
		t.Fatalf("cmdLine has empty -EncodedCommand payload")
	}
	return decodePowerShellCommand(t, encoded)
}

func TestBuildPowerShellFileInvocationAndScriptFormatting(t *testing.T) {
	exe := `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	scriptPath := `D:\work\.tgw-scripts\exec-11111111-2222-3333-4444-555555555555.ps1`

	cmdLine, err := buildPowerShellFileInvocation(exe, scriptPath)
	if err != nil {
		t.Fatalf("buildPowerShellFileInvocation failed: %v", err)
	}
	if !isPrintableASCII(cmdLine) {
		t.Fatalf("command line must be strictly printable ASCII, got %q", cmdLine)
	}
	if n := len(utf16.Encode([]rune(cmdLine))); n > maxDirectLogonCmdLineUTF16 {
		t.Fatalf("command line UTF-16 length %d exceeded limit %d", n, maxDirectLogonCmdLineUTF16)
	}

	loader := extractEncodedLoader(t, exe, cmdLine)
	if !isPrintableASCII(loader) {
		t.Fatalf("decoded loader must be strictly printable ASCII, got %q", loader)
	}
	wantLoader := `$OutputEncoding=[Text.UTF8Encoding]::new($false);[Console]::OutputEncoding=$OutputEncoding;& '` +
		scriptPath +
		`';if(!$?){if($LASTEXITCODE){exit $LASTEXITCODE};exit 1};exit 0`
	if loader != wantLoader {
		t.Fatalf("decoded loader = %q, want %q", loader, wantLoader)
	}

	// Paths containing single quotes, spaces, PowerShell metacharacters, or non-ASCII
	// characters must still produce a strictly printable-ASCII loader within length limits.
	specialCases := []struct {
		name         string
		scriptPath   string
		wantCallExpr string
	}{
		{
			name:         "single_quote_and_metachars",
			scriptPath:   `D:\O'Brien $x ; ` + "`y" + `\.tgw-scripts\exec-1.ps1`,
			wantCallExpr: `& 'D:\O''Brien $x ; ` + "`y" + `\.tgw-scripts\exec-1.ps1'`,
		},
		{
			name:         "non_ascii_directory",
			scriptPath:   `D:\作業\.tgw-scripts\exec-1.ps1`,
			wantCallExpr: `& ('D:\'+[char]0x4f5c+[char]0x696d+'\.tgw-scripts\exec-1.ps1')`,
		},
		{
			name:         "leading_non_ascii",
			scriptPath:   `作業\exec-1.ps1`,
			wantCallExpr: `& (''+[char]0x4f5c+[char]0x696d+'\exec-1.ps1')`,
		},
	}
	for _, tc := range specialCases {
		t.Run(tc.name, func(t *testing.T) {
			gotCmd, err := buildPowerShellFileInvocation(exe, tc.scriptPath)
			if err != nil {
				t.Fatalf("buildPowerShellFileInvocation(%q) failed: %v", tc.scriptPath, err)
			}
			if !isPrintableASCII(gotCmd) {
				t.Fatalf("cmdLine is not printable ASCII: %q", gotCmd)
			}
			if n := len(utf16.Encode([]rune(gotCmd))); n > maxDirectLogonCmdLineUTF16 {
				t.Fatalf("cmdLine UTF-16 length %d exceeded limit %d", n, maxDirectLogonCmdLineUTF16)
			}
			gotLoader := extractEncodedLoader(t, exe, gotCmd)
			if !isPrintableASCII(gotLoader) {
				t.Fatalf("decoded loader is not printable ASCII: %q", gotLoader)
			}
			if !strings.Contains(gotLoader, tc.wantCallExpr) {
				t.Fatalf("decoded loader %q missing expected call expression %q", gotLoader, tc.wantCallExpr)
			}
		})
	}

	// Reject empty paths, quotes, control characters, and excessive command-line length.
	badCases := []struct {
		name       string
		exePath    string
		scriptPath string
	}{
		{"empty_exe", "", scriptPath},
		{"empty_script", exe, ""},
		{"quote_in_exe", `C:\bad"path\powershell.exe`, scriptPath},
		{"quote_in_script", exe, `D:\work\.tgw-scripts\exec-"bad".ps1`},
		{"newline_in_script", exe, "D:\\work\\.tgw-scripts\\exec-\nbad.ps1"},
		{"nul_in_script", exe, "D:\\work\\.tgw-scripts\\exec-\x00bad.ps1"},
		{"del_in_script", exe, "D:\\work\\.tgw-scripts\\exec-\x7fbad.ps1"},
		{"too_long", exe, `D:\work\.tgw-scripts\` + strings.Repeat("a", maxDirectLogonCmdLineUTF16) + `.ps1`},
	}
	for _, tc := range badCases {
		if got, err := buildPowerShellFileInvocation(tc.exePath, tc.scriptPath); err == nil {
			t.Fatalf("%s: expected error, got %q", tc.name, got)
		}
	}

	// formatPowerShellScriptFile prepends UTF-8 BOM once and preserves param(), quotes, here-strings, Unicode, and newlines.
	complexScript := "param([string]$Greeting = \"こんにちは\")\r\n" +
		"Write-Output \"ダブルクォート 'シングルクォート' $Greeting\"\r\n" +
		"$txt = @\"\r\n日本語ヒアストリング\r\nline \"2\"\r\n\"@\r\n" +
		"Write-Output $txt\n"
	formatted := formatPowerShellScriptFile(complexScript)
	if !bytes.HasPrefix(formatted, []byte(utf8BOM)) {
		t.Fatalf("expected UTF-8 BOM prefix, got %x", formatted[:min(8, len(formatted))])
	}
	if string(formatted[len(utf8BOM):]) != complexScript {
		t.Fatalf("script content altered after BOM prefix")
	}

	// Existing BOM must not be doubled.
	alreadyBOM := utf8BOM + complexScript
	formatted2 := formatPowerShellScriptFile(alreadyBOM)
	if !bytes.Equal(formatted2, []byte(alreadyBOM)) {
		t.Fatalf("existing UTF-8 BOM was modified or doubled")
	}
	if bytes.HasPrefix(formatted2[len(utf8BOM):], []byte(utf8BOM)) {
		t.Fatalf("double UTF-8 BOM detected")
	}
}

func TestPowerShellLoaderExitCodeAndUTF8PropagationContract(t *testing.T) {
	exe := `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	scriptPath := `D:\work\.tgw-scripts\exec-11111111-2222-3333-4444-555555555555.ps1`

	cmdLine, err := buildPowerShellFileInvocation(exe, scriptPath)
	if err != nil {
		t.Fatalf("buildPowerShellFileInvocation failed: %v", err)
	}
	loader := extractEncodedLoader(t, exe, cmdLine)

	if !strings.HasSuffix(loader, `& '`+scriptPath+`';if(!$?){if($LASTEXITCODE){exit $LASTEXITCODE};exit 1};exit 0`) {
		t.Fatalf("loader does not gate native failure on script failure: %s", loader)
	}
	if !strings.HasPrefix(strings.TrimSpace(powerShellEpilogue), "$__tgwOK=$?") || !strings.Contains(powerShellEpilogue, "Wait-Job") {
		t.Fatal("missing script status capture or job wait")
	}

	// Verify Runner.Exec propagates exact exit codes and UTF-8 Japanese stdout/stderr without U+FFFD loss.
	workDir := t.TempDir()
	transcriptDir := filepath.Join(t.TempDir(), "transcripts")
	cfg := config.DefaultShellConfig()
	cfg.Enabled = true
	cfg.RunAsUser = `.\muse-shell`
	cfg.WorkingDir = workDir
	fb := newFakeBackend()
	r, err := NewRunner(cfg, transcriptDir, fb)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	runnerCases := []struct {
		name     string
		script   string
		stdout   string
		stderr   string
		exitCode int
	}{
		{"utf8_japanese_stdout", `Write-Output "こんにちは"`, "こんにちは\r\n", "", 0},
		{"native_exit_7", `cmd /c exit 7`, "", "", 7},
		{"explicit_exit_3", `exit 3`, "", "", 3},
		{"throw_japanese_stderr", `throw "日本語エラー"`, "", "日本語エラー\r\n", 1},
	}
	for _, tc := range runnerCases {
		t.Run("runner_"+tc.name, func(t *testing.T) {
			fb.startFn = func(c config.ShellConfig, wd LaunchDirectory, script string) (*StartedProcess, error) {
				return fb.makeSimpleProc(5001, tc.stdout, tc.stderr, tc.exitCode), nil
			}
			job, err := r.Exec(context.Background(), ExecRequest{Script: tc.script}, ExecMeta{CallerLabel: "muse-shell"})
			if err != nil {
				t.Fatalf("Exec(%s) failed: %v", tc.name, err)
			}
			if job.ExitCode == nil || *job.ExitCode != tc.exitCode {
				t.Fatalf("job.ExitCode = %v, want %d", job.ExitCode, tc.exitCode)
			}
			if job.Stdout != tc.stdout || job.Stderr != tc.stderr {
				t.Fatalf("output mismatch: stdout=%q stderr=%q, want stdout=%q stderr=%q", job.Stdout, job.Stderr, tc.stdout, tc.stderr)
			}
			if job.OutputEncodingLossy || strings.ContainsRune(job.Stdout, utf8.RuneError) || strings.ContainsRune(job.Stderr, utf8.RuneError) {
				t.Fatalf("unexpected UTF-8 encoding loss: lossy=%v stdout=%q stderr=%q", job.OutputEncodingLossy, job.Stdout, job.Stderr)
			}
		})
	}
}

func TestWriteAndVerifyTempScriptFileHelpers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "exec-test.ps1")
	script := "Write-Output \"日本語と引用符\"\n"

	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeScriptFileContent(f, script); err != nil {
		_ = f.Close()
		t.Fatalf("writeScriptFileContent failed: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, formatPowerShellScriptFile(script+powerShellEpilogue)) {
		t.Fatalf("written script bytes mismatch: got %q", string(raw))
	}

	if err := verifyScriptFileContent(bytes.NewReader(raw), script); err != nil {
		t.Fatal(err)
	}
	modified := bytes.Clone(raw)
	modified[len(utf8BOM)] ^= 1
	for _, changed := range [][]byte{modified, raw[1:], raw[:len(raw)-1], append(raw, ' ')} {
		if err := verifyScriptFileContent(bytes.NewReader(changed), script); err == nil {
			t.Fatal("accepted modified temporary script")
		}
	}

	// Propagate write errors from io.Writer.
	reader, writer := io.Pipe()
	defer writer.Close()
	closed := errors.New("script writer failed")
	if err := reader.CloseWithError(closed); err != nil {
		t.Fatal(err)
	}
	if err := writeScriptFileContent(writer, "payload"); !errors.Is(err, closed) {
		t.Fatalf("write error = %v, want %v", err, closed)
	}
}

func TestStopJobConfirmationIdempotencyErrorsAndPruning(t *testing.T) {
	workDir := t.TempDir()
	transcriptDir := filepath.Join(t.TempDir(), "transcripts")

	cfg := config.DefaultShellConfig()
	cfg.Enabled = true
	cfg.RunAsUser = `.\muse-shell`
	cfg.WorkingDir = workDir

	fb := newFakeBackend()
	r, err := NewRunner(cfg, transcriptDir, fb)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	// 1. Start a long-running background job.
	fb.startFn = func(c config.ShellConfig, wd LaunchDirectory, script string) (*StartedProcess, error) {
		if strings.Contains(script, "Start-Comfy") {
			p, _ := fb.makeBlockingProc(8188)
			return p, nil
		}
		return fb.makeSimpleProc(5000, "ok\n", "", 0), nil
	}
	bgJob, err := r.Exec(context.Background(), ExecRequest{
		Script:     "Start-Comfy",
		Background: true,
		Label:      "comfyui-bg",
	}, ExecMeta{CallerLabel: "muse-shell"})
	if err != nil {
		t.Fatalf("background Exec failed: %v", err)
	}

	// 2. Run more than maxStoredJobs synchronous commands while the background job stays alive.
	for i := 0; i < maxStoredJobs+8; i++ {
		j, err := r.Exec(context.Background(), ExecRequest{Script: "Write-Output 'ping'"}, ExecMeta{CallerLabel: "muse-shell"})
		if err != nil {
			t.Fatalf("sync Exec #%d failed while background running: %v", i, err)
		}
		if j.Status != "completed" {
			t.Fatalf("sync Exec #%d expected completed, got %+v", i, j)
		}
	}

	// Running background job MUST NOT be evicted from r.jobs!
	if got, ok := r.GetJob(bgJob.ID); !ok || got.Status != "running" {
		t.Fatalf("running background job was evicted or altered: ok=%v job=%+v", ok, got)
	}
	if runningJobs := r.ListJobs(true); len(runningJobs) != 1 || runningJobs[0].ID != bgJob.ID {
		t.Fatalf("expected 1 running job (%s), got %+v", bgJob.ID, runningJobs)
	}
	if runningProcs := r.ListRunningProcesses(); len(runningProcs) != 1 || runningProcs[0].ID != bgJob.ID {
		t.Fatalf("expected 1 running process (%s), got %+v", bgJob.ID, runningProcs)
	}

	// 3. StopJob must terminate and wait until full state update + transcript flush complete.
	stopRes := r.StopJob(context.Background(), bgJob.ID, "stop:muse", 5*time.Second)
	if !stopRes.Found || !stopRes.Killed || !stopRes.Terminated || stopRes.AlreadyStopped || stopRes.TimedOut || stopRes.KillError != "" {
		t.Fatalf("unexpected StopJob result: %+v", stopRes)
	}
	if stopRes.Status != "killed" || stopRes.KilledReason != "stop:muse" || stopRes.FinishedAt == nil {
		t.Fatalf("expected killed final state, got %+v", stopRes)
	}
	if stopRes.Job == nil || stopRes.Job.Status != "killed" || stopRes.Process == nil || stopRes.Process.Running {
		t.Fatalf("expected job+process snapshots finalized, got job=%+v proc=%+v", stopRes.Job, stopRes.Process)
	}
	// Immediately after StopJob returns (without polling), active counts and running lists must be zero.
	if ex, bg := r.ActiveCounts(); ex != 0 || bg != 0 {
		t.Fatalf("expected ActiveCounts (0, 0) immediately after StopJob, got (%d, %d)", ex, bg)
	}
	if runningProcs := r.ListRunningProcesses(); len(runningProcs) != 0 {
		t.Fatalf("expected empty ListRunningProcesses after StopJob, got %+v", runningProcs)
	}
	if runningJobs := r.ListJobs(true); len(runningJobs) != 0 {
		t.Fatalf("expected empty ListJobs(true) after StopJob, got %+v", runningJobs)
	}
	reloaded, err := OpenTranscriptStore(transcriptDir)
	if err != nil {
		t.Fatalf("reload TranscriptStore: %v", err)
	}
	if tr, ok := reloaded.Get(bgJob.ID); !ok || !tr.Completed || tr.KilledReason != "stop:muse" {
		t.Fatalf("expected finalized transcript after StopJob, got ok=%v tr=%+v", ok, tr)
	}

	// 4. Second StopJob on already stopped job must be idempotent.
	stopAgain := r.StopJob(context.Background(), bgJob.ID, "stop:muse", 5*time.Second)
	if !stopAgain.Found || stopAgain.Killed || !stopAgain.AlreadyStopped || !stopAgain.Terminated {
		t.Fatalf("expected idempotent AlreadyStopped result, got %+v", stopAgain)
	}

	// 5. Unknown job returns Found=false.
	if missing := r.StopJob(context.Background(), "00000000-0000-4000-8000-000000000000", "stop:muse", time.Second); missing.Found {
		t.Fatalf("expected Found=false for unknown ID, got %+v", missing)
	}

	// 6. StopJob on async foreground command releases the foreground slot immediately before returning.
	fb.startFn = func(c config.ShellConfig, wd LaunchDirectory, script string) (*StartedProcess, error) {
		if strings.Contains(script, "Sleep-Async") {
			p, _ := fb.makeBlockingProc(6001)
			return p, nil
		}
		return fb.makeSimpleProc(6002, "after-stop\n", "", 0), nil
	}
	asyncJob, err := r.Exec(context.Background(), ExecRequest{Script: "Sleep-Async", Async: true}, ExecMeta{CallerLabel: "muse-shell"})
	if err != nil {
		t.Fatalf("async Exec failed: %v", err)
	}
	if stop := r.StopBackgroundJob(context.Background(), asyncJob.ID, "stop:muse", time.Second); stop.Found {
		t.Fatalf("background stop matched a foreground job: %+v", stop)
	}
	asyncStop := r.StopJob(context.Background(), asyncJob.ID, "stop:muse", 5*time.Second)
	if !asyncStop.Found || !asyncStop.Killed || !asyncStop.Terminated || asyncStop.Status != "killed" {
		t.Fatalf("unexpected async StopJob result: %+v", asyncStop)
	}
	// Immediately execute another foreground command (must NOT hit shell_busy).
	nextJob, err := r.Exec(context.Background(), ExecRequest{Script: "Write-Output 'ok'"}, ExecMeta{CallerLabel: "muse-shell"})
	if err != nil || nextJob.Status != "completed" {
		t.Fatalf("immediate Exec after async StopJob failed: job=%+v err=%v", nextJob, err)
	}

	// 7. StopJob surfaces KillError when OS terminate fails and process stays alive.
	releaseHung1 := make(chan struct{})
	fb.startFn = func(c config.ShellConfig, wd LaunchDirectory, script string) (*StartedProcess, error) {
		outR, outW := io.Pipe()
		errR, errW := io.Pipe()
		return &StartedProcess{
			PID:    7001,
			Stdout: outR,
			Stderr: errR,
			Wait: func() (int, error) {
				<-releaseHung1
				_ = outW.Close()
				_ = errW.Close()
				return 1, nil
			},
			Kill:  func() error { return errors.New("TerminateJobObject failed (win32=5 / 0x5): Access is denied.") },
			Close: func() error { return nil },
		}, nil
	}
	hungErrJob, err := r.Exec(context.Background(), ExecRequest{Script: "Hung-Err", Background: true}, ExecMeta{})
	if err != nil {
		t.Fatal(err)
	}
	errStop := r.StopJob(context.Background(), hungErrJob.ID, "stop:muse", 120*time.Millisecond)
	if !errStop.Found || errStop.Terminated || !strings.Contains(errStop.KillError, "win32=5") {
		t.Fatalf("expected KillError with Terminated=false, got %+v", errStop)
	}
	close(releaseHung1)
	// Confirm monitor goroutine finishes cleanly before test tempdir cleanup.
	if after := r.StopJob(context.Background(), hungErrJob.ID, "cleanup", 2*time.Second); !after.Terminated {
		t.Fatalf("expected hungErrJob to finish after release, got %+v", after)
	}

	// 8. StopJob reports TimedOut when Kill succeeds but process does not exit before timeout.
	releaseHung2 := make(chan struct{})
	fb.startFn = func(c config.ShellConfig, wd LaunchDirectory, script string) (*StartedProcess, error) {
		outR, outW := io.Pipe()
		errR, errW := io.Pipe()
		return &StartedProcess{
			PID:    7002,
			Stdout: outR,
			Stderr: errR,
			Wait: func() (int, error) {
				<-releaseHung2
				_ = outW.Close()
				_ = errW.Close()
				return 1, nil
			},
			Kill:  func() error { return nil },
			Close: func() error { return nil },
		}, nil
	}
	hungTimeoutJob, err := r.Exec(context.Background(), ExecRequest{Script: "Hung-Timeout", Background: true}, ExecMeta{})
	if err != nil {
		t.Fatal(err)
	}
	toStop := r.StopJob(context.Background(), hungTimeoutJob.ID, "stop:muse", 100*time.Millisecond)
	if !toStop.Found || toStop.Terminated || !toStop.TimedOut {
		t.Fatalf("expected TimedOut=true and Terminated=false, got %+v", toStop)
	}
	close(releaseHung2)
	if after := r.StopJob(context.Background(), hungTimeoutJob.ID, "cleanup", 2*time.Second); !after.Terminated {
		t.Fatalf("expected hungTimeoutJob to finish after release, got %+v", after)
	}
}

func TestEmergencyStopAdmissionH1ConcurrentBgCapH2AndRetryRecoveryH3(t *testing.T) {
	newTestRunner := func(t *testing.T, maxBg int) (*Runner, *fakeBackend, string) {
		t.Helper()
		workDir := t.TempDir()
		transcriptDir := filepath.Join(t.TempDir(), "transcripts")
		cfg := config.DefaultShellConfig()
		cfg.Enabled = true
		cfg.RunAsUser = `.\muse-shell`
		cfg.WorkingDir = workDir
		cfg.MaxBackgroundProcesses = maxBg
		fb := newFakeBackend()
		r, err := NewRunner(cfg, transcriptDir, fb)
		if err != nil {
			t.Fatal(err)
		}
		r.SetRetryInterval(20 * time.Millisecond)
		r.SetKillAllTimeout(150 * time.Millisecond)
		t.Cleanup(func() { r.Close() })
		return r, fb, transcriptDir
	}

	t.Run("H1a_CancelInFlightLaunchBeforeResume", func(t *testing.T) {
		r, fb, _ := newTestRunner(t, 4)

		enteredStart := make(chan struct{})
		fb.startCtxFn = func(ctx context.Context, cfg config.ShellConfig, workDir LaunchDirectory, script string) (*StartedProcess, error) {
			close(enteredStart)
			<-ctx.Done()
			return nil, ctx.Err()
		}

		execErrCh := make(chan error, 1)
		go func() {
			_, err := r.Exec(context.Background(), ExecRequest{
				Script:     "Start-SlowBg",
				Background: true,
				Label:      "slow-bg",
			}, ExecMeta{CallerLabel: "muse-shell"})
			execErrCh <- err
		}()

		<-enteredStart
		if st := r.StatusSnapshot(); st.StartingCount != 1 {
			t.Fatalf("expected StartingCount=1 while in-flight, got %+v", st)
		}

		killRes := r.DisableAndKillAll("remote_disable", 2*time.Second)
		if !killRes.AllTerminated || killRes.CanceledStarting != 1 || killRes.RemainingBg != 0 || killRes.RemainingExecs != 0 || len(killRes.RemainingJobIDs) != 0 {
			t.Fatalf("unexpected DisableAndKillAll result for pre-resume cancel: %+v", killRes)
		}

		execErr := <-execErrCh
		var apiErr *httputil.ApiError
		if !errors.As(execErr, &apiErr) || apiErr.Status != http.StatusServiceUnavailable || apiErr.Code != "shell_disabled" {
			t.Fatalf("expected 503 shell_disabled for canceled launch, got %v", execErr)
		}

		// Further Exec calls while disabled MUST be rejected atomically before StartPowerShell.
		startsBefore := atomic.LoadInt32(&fb.startCount)
		_, postErr := r.Exec(context.Background(), ExecRequest{Script: "whoami"}, ExecMeta{})
		if !errors.As(postErr, &apiErr) || apiErr.Status != http.StatusServiceUnavailable || apiErr.Code != "shell_disabled" {
			t.Fatalf("expected 503 shell_disabled after DisableAndKillAll, got %v", postErr)
		}
		if atomic.LoadInt32(&fb.startCount) != startsBefore {
			t.Fatal("StartPowerShell must not be called while Runner admission is disabled")
		}
	})

	t.Run("H1b_RacePastResumeImmediatelyKilledAndConfirmed", func(t *testing.T) {
		r, fb, _ := newTestRunner(t, 4)

		enteredStart := make(chan struct{})
		fb.startCtxFn = func(ctx context.Context, cfg config.ShellConfig, workDir LaunchDirectory, script string) (*StartedProcess, error) {
			close(enteredStart)
			// Wait until DisableAndKillAll cancels ctx, then intentionally ignore ctx.Err()
			// to simulate a process that resumed right before cancellation arrived.
			<-ctx.Done()
			p, _ := fb.makeBlockingProc(8801)
			return p, nil
		}

		execErrCh := make(chan error, 1)
		go func() {
			_, err := r.Exec(context.Background(), ExecRequest{
				Script:     "Start-RacyBg",
				Background: true,
				Label:      "racy-bg",
			}, ExecMeta{CallerLabel: "muse-shell"})
			execErrCh <- err
		}()

		<-enteredStart
		killRes := r.DisableAndKillAll("remote_disable", 2*time.Second)
		if !killRes.AllTerminated || killRes.ConfirmedBg != 1 || killRes.RemainingBg != 0 || len(killRes.RemainingJobIDs) != 0 {
			t.Fatalf("DisableAndKillAll must catch and confirm kill of post-resume race process: %+v", killRes)
		}
		if ex, bg := r.ActiveCounts(); ex != 0 || bg != 0 {
			t.Fatalf("expected ActiveCounts (0,0) after post-resume race stop, got (%d,%d)", ex, bg)
		}
		execErr := <-execErrCh
		var apiErr *httputil.ApiError
		if !errors.As(execErr, &apiErr) || apiErr.Status != http.StatusServiceUnavailable || apiErr.Code != "shell_disabled" {
			t.Fatalf("expected 503 shell_disabled for post-resume race launch, got %v", execErr)
		}
	})

	t.Run("H2_AtomicBackgroundCapUnderConcurrency", func(t *testing.T) {
		r, fb, _ := newTestRunner(t, 1)

		releaseStart := make(chan struct{})
		entered := make(chan struct{}, 4)
		fb.startCtxFn = func(ctx context.Context, cfg config.ShellConfig, workDir LaunchDirectory, script string) (*StartedProcess, error) {
			entered <- struct{}{}
			<-releaseStart
			p, _ := fb.makeBlockingProc(8802)
			return p, nil
		}

		const workers = 4
		var (
			wg        sync.WaitGroup
			okCount   atomic.Int32
			capCount  atomic.Int32
			otherErrs = make(chan error, workers)
		)
		startGate := make(chan struct{})
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-startGate
				_, err := r.Exec(context.Background(), ExecRequest{
					Script:     "Start-Engine",
					Background: true,
					Label:      "concurrent-bg",
				}, ExecMeta{CallerLabel: "muse-shell"})
				if err == nil {
					okCount.Add(1)
					return
				}
				var apiErr *httputil.ApiError
				if errors.As(err, &apiErr) && apiErr.Status == http.StatusTooManyRequests && apiErr.Code == "max_background_processes" {
					capCount.Add(1)
					return
				}
				otherErrs <- err
			}()
		}
		close(startGate)
		// Wait until the single permitted launch enters StartPowerShell, then release it.
		<-entered
		time.Sleep(30 * time.Millisecond)
		close(releaseStart)
		wg.Wait()
		close(otherErrs)

		for err := range otherErrs {
			t.Fatalf("unexpected concurrent background error: %v", err)
		}
		if okCount.Load() != 1 || capCount.Load() != workers-1 {
			t.Fatalf("expected 1 success and %d max_background_processes errors, got ok=%d cap=%d", workers-1, okCount.Load(), capCount.Load())
		}
		if atomic.LoadInt32(&fb.startCount) != 1 {
			t.Fatalf("StartPowerShell must only be invoked once when max_background_processes=1, got %d", atomic.LoadInt32(&fb.startCount))
		}
		if _, bg := r.ActiveCounts(); bg != 1 {
			t.Fatalf("expected 1 running background process, got %d", bg)
		}
	})

	t.Run("H3a_ActiveExecKillRetryWithoutShortCircuit", func(t *testing.T) {
		r, fb, _ := newTestRunner(t, 4)

		var allowKill atomic.Bool
		var killAttempts atomic.Int32
		recoveredCh := make(chan string, 4)
		r.SetHooks(nil, func(jobID string) {
			recoveredCh <- jobID
		})

		fb.startCtxFn = func(ctx context.Context, cfg config.ShellConfig, workDir LaunchDirectory, script string) (*StartedProcess, error) {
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
			return &StartedProcess{
				PID:    8803,
				Stdout: outR,
				Stderr: errR,
				Wait:   func() (int, error) { <-done; return 1, nil },
				Kill: func() error {
					killAttempts.Add(1)
					if !allowKill.Load() {
						return errors.New("TerminateJobObject failed (win32=5 / 0x5): transient access denied")
					}
					finish()
					return nil
				},
				Close: func() error { finish(); return nil },
			}, nil
		}

		asyncJob, err := r.Exec(context.Background(), ExecRequest{Script: "Sleep-Retry", Async: true}, ExecMeta{CallerLabel: "muse-shell"})
		if err != nil {
			t.Fatalf("async Exec failed: %v", err)
		}
		// Wait until activeExecHandle has killFn attached by waiting for PID on JobRecord.
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if j, ok := r.GetJob(asyncJob.ID); ok && j.PID == 8803 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}

		stopRes := r.StopJob(context.Background(), asyncJob.ID, "stop:test", 80*time.Millisecond)
		if !stopRes.Found || stopRes.Terminated || !strings.Contains(stopRes.KillError, "win32=5") {
			t.Fatalf("expected unconfirmed stop with KillError, got %+v", stopRes)
		}
		if st := r.StatusSnapshot(); st.UnconfirmedStopCount != 1 || len(st.RemainingJobIDs) != 1 || st.RemainingJobIDs[0] != asyncJob.ID || !st.TerminationRetrying {
			t.Fatalf("expected UnconfirmedStopCount=1 during retry, got %+v", st)
		}
		if err := r.SetAdmitting(true); err == nil {
			t.Fatal("SetAdmitting(true) must be refused while unconfirmed stops exist")
		}

		// Wait until retryLoop makes at least a second kill attempt (proving activeExecHandle.kill does not short-circuit).
		deadline = time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && killAttempts.Load() < 2 {
			time.Sleep(10 * time.Millisecond)
		}
		if killAttempts.Load() < 2 {
			t.Fatalf("expected retryLoop to re-invoke Kill(), got only %d attempt(s)", killAttempts.Load())
		}

		// Allow Kill() to succeed and confirm full background recovery.
		allowKill.Store(true)
		select {
		case recID := <-recoveredCh:
			if recID != asyncJob.ID {
				t.Fatalf("expected recovery callback for %s, got %s", asyncJob.ID, recID)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for activeExec recovery; status=%+v", r.StatusSnapshot())
		}

		deadline = time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			st := r.StatusSnapshot()
			j, _ := r.GetJob(asyncJob.ID)
			if st.UnconfirmedStopCount == 0 && st.ActiveExecCount == 0 && j.Status == "killed" {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if st := r.StatusSnapshot(); st.UnconfirmedStopCount != 0 || st.ActiveExecCount != 0 || len(st.RemainingJobIDs) != 0 {
			t.Fatalf("expected clean StatusSnapshot after recovery, got %+v", st)
		}
		if j, _ := r.GetJob(asyncJob.ID); j.Status != "killed" {
			t.Fatalf("expected recovered job status=killed, got %+v", j)
		}
	})

	t.Run("H3b_CloseJobObjectUnconfirmedStaysTrackedAndRetries", func(t *testing.T) {
		r, fb, transcriptDir := newTestRunner(t, 4)

		var allowClose atomic.Bool
		var closeAttempts atomic.Int32
		recoveredCh := make(chan string, 4)
		r.SetHooks(nil, func(jobID string) {
			recoveredCh <- jobID
		})

		fb.startCtxFn = func(ctx context.Context, cfg config.ShellConfig, workDir LaunchDirectory, script string) (*StartedProcess, error) {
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
			return &StartedProcess{
				PID:    8804,
				Stdout: outR,
				Stderr: errR,
				Wait:   func() (int, error) { <-done; return 1, nil },
				Kill:   func() error { finish(); return nil },
				Close: func() error {
					closeAttempts.Add(1)
					if !allowClose.Load() {
						return errors.New("job object termination unconfirmed: 1 active process(es) remaining")
					}
					return nil
				},
			}, nil
		}

		bgJob, err := r.Exec(context.Background(), ExecRequest{
			Script:     "Start-WithGrandchild",
			Background: true,
			Label:      "grandchild-bg",
		}, ExecMeta{CallerLabel: "muse-shell"})
		if err != nil {
			t.Fatalf("background Exec failed: %v", err)
		}

		killRes := r.DisableAndKillAll("remote_disable", 120*time.Millisecond)
		if killRes.AllTerminated || killRes.ConfirmedBg != 0 || killRes.RemainingBg != 1 || len(killRes.RemainingJobIDs) != 1 || killRes.RemainingJobIDs[0] != bgJob.ID {
			t.Fatalf("expected DisableAndKillAll to report remaining unconfirmed job when Close() fails: %+v", killRes)
		}
		if len(killRes.Errors) == 0 || !strings.Contains(killRes.Errors[0], "job object termination unconfirmed") {
			t.Fatalf("expected job object unconfirmed error in DisableAndKillAll result, got %+v", killRes)
		}

		st := r.StatusSnapshot()
		if st.BackgroundCount != 1 || st.UnconfirmedStopCount != 1 || len(st.RemainingJobIDs) != 1 || st.RemainingJobIDs[0] != bgJob.ID || !st.TerminationRetrying || !strings.Contains(st.LastStopError, "job object termination unconfirmed") {
			t.Fatalf("expected StatusSnapshot to expose unconfirmed Job Object close, got %+v", st)
		}
		if j, _ := r.GetJob(bgJob.ID); j.Status != "stopping" {
			t.Fatalf("expected job status=stopping while Close() retries, got %+v", j)
		}
		if p, ok := r.GetProcess(bgJob.ID); !ok || !p.Running || !p.Stopping {
			t.Fatalf("expected process running+stopping while Close() retries, got ok=%v %+v", ok, p)
		}
		var apiErr *httputil.ApiError
		if err := r.SetAdmitting(true); !errors.As(err, &apiErr) || apiErr.Status != http.StatusConflict || apiErr.Code != "shell_recovery_in_progress" {
			t.Fatalf("expected 409 shell_recovery_in_progress during recovery, got %v", err)
		}

		// Wait until closeProcWithRetry retries Close() at least once.
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && closeAttempts.Load() < 2 {
			time.Sleep(10 * time.Millisecond)
		}
		if closeAttempts.Load() < 2 {
			t.Fatalf("expected closeProcWithRetry to retry Close(), got %d attempt(s)", closeAttempts.Load())
		}

		// Confirm Job Object drain now succeeds -> process finalizes, transcript flushes, recovery hook fires.
		allowClose.Store(true)
		select {
		case recID := <-recoveredCh:
			if recID != bgJob.ID {
				t.Fatalf("expected recovery callback for %s, got %s", bgJob.ID, recID)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for Job Object close recovery; status=%+v", r.StatusSnapshot())
		}

		if st := r.StatusSnapshot(); st.UnconfirmedStopCount != 0 || st.BackgroundCount != 0 || len(st.RemainingJobIDs) != 0 || st.TerminationRetrying {
			t.Fatalf("expected clean StatusSnapshot after Job Object recovery, got %+v", st)
		}
		if j, _ := r.GetJob(bgJob.ID); j.Status != "killed" {
			t.Fatalf("expected job status=killed after recovery, got %+v", j)
		}
		reloaded, err := OpenTranscriptStore(transcriptDir)
		if err != nil {
			t.Fatalf("reload TranscriptStore: %v", err)
		}
		if tr, ok := reloaded.Get(bgJob.ID); !ok || !tr.Completed || tr.KilledReason != "remote_disable" {
			t.Fatalf("expected completed transcript after recovery, got ok=%v tr=%+v", ok, tr)
		}
		if err := r.SetAdmitting(true); err != nil {
			t.Fatalf("SetAdmitting(true) must succeed once recovery finishes: %v", err)
		}
	})
}

func TestBackendStatusAndLaunchNotifications(t *testing.T) {
	cfg := config.DefaultShellConfig()
	cfg.Enabled, cfg.RunAsUser, cfg.WorkingDir = true, `.\test-user`, t.TempDir()
	fb := newFakeBackend()
	r, err := NewRunner(cfg, t.TempDir(), fb)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var starting, failed atomic.Bool
	r.SetHooks(func() {
		st := r.StatusSnapshot()
		if st.StartingCount > 0 {
			starting.Store(true)
		}
		if st.BackendFailed && st.StartingCount == 0 {
			failed.Store(true)
		}
	}, nil)
	fb.startFn = func(config.ShellConfig, LaunchDirectory, string) (*StartedProcess, error) {
		return nil, errors.New("backend unavailable")
	}
	req := ExecRequest{Script: "test"}
	if job, err := r.Exec(context.Background(), req, ExecMeta{}); err != nil || job.Status != "failed" {
		t.Fatalf("expected failed launch, got %q, %v", job.Status, err)
	}
	if !starting.Load() || !failed.Load() {
		t.Fatal("missing starting or backend failure notification")
	}
	fb.startFn = nil
	if _, err := r.Exec(context.Background(), req, ExecMeta{}); err != nil || r.StatusSnapshot().BackendFailed {
		t.Fatalf("successful launch did not clear backend failure: %v", err)
	}
}
