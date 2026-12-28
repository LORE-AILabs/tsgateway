package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LORE-AILabs/tsgateway/internal/audit"
	"github.com/LORE-AILabs/tsgateway/internal/auth"
	"github.com/LORE-AILabs/tsgateway/internal/config"
	"github.com/LORE-AILabs/tsgateway/internal/shell"
)

type transportTestBackend struct {
	stubShellBackend
	stdout string
	stderr string
}

func (b *transportTestBackend) StartPowerShell(ctx context.Context, cfg config.ShellConfig, workDir shell.LaunchDirectory, script string) (*shell.StartedProcess, error) {
	if b.stdout != "" || b.stderr != "" {
		return &shell.StartedProcess{
			PID:    8888,
			Stdout: io.NopCloser(strings.NewReader(b.stdout)),
			Stderr: io.NopCloser(strings.NewReader(b.stderr)),
			Wait:   func() (int, error) { return 0, nil },
			Kill:   func() error { return nil },
			Close:  func() error { return nil },
		}, nil
	}
	return b.stubShellBackend.StartPowerShell(ctx, cfg, workDir, script)
}

func sha256HexBytes(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestShellFileTransferAndIncrementalOutputHTTP(t *testing.T) {
	workDir := t.TempDir()
	rootDir := t.TempDir()
	stateDir := t.TempDir()
	paths := config.BuildPaths(rootDir, stateDir)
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

	sb := &transportTestBackend{
		stdout: "行1:日本語出力テスト\n行2:増分取得OK🚀\n",
		stderr: "エラー行1:警告\n",
	}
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
	_, restartTok, _ := authMgr.CreateScoped("restart-only", []string{"restart"}, time.Hour)
	_, appManageTok, _ := authMgr.CreateScoped("iphone-manage", []string{"approve:manage"}, 0)
	_, appShellTok, _ := authMgr.CreateScoped("iphone-shell", []string{"approve:shell"}, 0)
	_, shellTok, _ := authMgr.CreateScoped("muse-shell", []string{"shell"}, 0)

	doReq := func(method, path, token, contentType string, headers map[string]string, body []byte) (*http.Response, []byte) {
		var r io.Reader
		if body != nil {
			r = bytes.NewReader(body)
		}
		req, err := http.NewRequest(method, "http://"+srv.Addr()+path, r)
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := srv.testClient().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp, raw
	}
	doJSON := func(method, path, token string, payload any) (*http.Response, []byte) {
		var b []byte
		ct := ""
		if payload != nil {
			b, _ = json.Marshal(payload)
			ct = "application/json"
		}
		return doReq(method, path, token, ct, nil, b)
	}

	// 1. Gate OFF -> /shell/files/* returns 503 shell_disabled for shell token.
	resp, raw := doJSON(http.MethodPost, "/shell/files/uploads", shellTok, map[string]any{
		"path":   "a.bin",
		"size":   0,
		"sha256": sha256HexBytes(nil),
	})
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(raw), "shell_disabled") {
		t.Fatalf("gate OFF upload init = %d %s, want 503 shell_disabled", resp.StatusCode, raw)
	}

	// Enable /shell gate locally.
	if _, _, err := mgr.ToggleShell(true); err != nil {
		t.Fatalf("enable /shell locally: %v", err)
	}

	// 2. Execute a job and verify GET /shell/jobs/{id}, ?omit_output=true, and /output endpoints.
	resp, raw = doJSON(http.MethodPost, "/shell/exec", shellTok, map[string]any{
		"script": "Write-Output \"hello\"",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /shell/exec = %d %s", resp.StatusCode, raw)
	}
	var execJob shell.JobRecord
	if err := json.Unmarshal(raw, &execJob); err != nil {
		t.Fatal(err)
	}
	if execJob.StdoutBytes != int64(len(sb.stdout)) || execJob.StderrBytes != int64(len(sb.stderr)) {
		t.Fatalf("expected stdout_bytes=%d stderr_bytes=%d, got %+v", len(sb.stdout), len(sb.stderr), execJob)
	}

	// GET /shell/jobs/{id}?omit_output=true omits stdout/stderr body but retains byte totals.
	resp, raw = doJSON(http.MethodGet, "/shell/jobs/"+execJob.ID+"?omit_output=true", shellTok, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /shell/jobs/{id}?omit_output=true = %d %s", resp.StatusCode, raw)
	}
	var omitted shell.JobRecord
	if err := json.Unmarshal(raw, &omitted); err != nil {
		t.Fatal(err)
	}
	if omitted.Stdout != "" || omitted.Stderr != "" || omitted.StdoutBytes != int64(len(sb.stdout)) {
		t.Fatalf("omit_output failed: %+v", omitted)
	}

	// Incremental output via GET /shell/jobs/{id}/output with small UTF-8 chunks.
	var gotOut strings.Builder
	var outOffset int64
	for {
		u := fmt.Sprintf("/shell/jobs/%s/output?stream=stdout&offset=%d&length=7&encoding=utf-8", execJob.ID, outOffset)
		resp, raw = doJSON(http.MethodGet, u, shellTok, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET output = %d %s", resp.StatusCode, raw)
		}
		var chunk shell.JobOutputChunk
		if err := json.Unmarshal(raw, &chunk); err != nil {
			t.Fatal(err)
		}
		if chunk.EncodingLossy {
			t.Fatalf("unexpected encoding_lossy: %+v", chunk)
		}
		gotOut.WriteString(chunk.Data)
		outOffset = chunk.NextOffset
		if chunk.EOF {
			break
		}
	}
	if gotOut.String() != sb.stdout {
		t.Fatalf("incremental stdout = %q, want %q", gotOut.String(), sb.stdout)
	}

	// Base64 mode on stderr.
	resp, raw = doJSON(http.MethodGet, "/shell/jobs/"+execJob.ID+"/output?stream=stderr&encoding=base64", shellTok, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET stderr base64 = %d %s", resp.StatusCode, raw)
	}
	var errChunk shell.JobOutputChunk
	if err := json.Unmarshal(raw, &errChunk); err != nil {
		t.Fatal(err)
	}
	decErr, err := base64.StdEncoding.DecodeString(errChunk.Data)
	if err != nil || string(decErr) != sb.stderr || !errChunk.EOF {
		t.Fatalf("base64 stderr mismatch: got %q err=%v chunk=%+v", string(decErr), err, errChunk)
	}

	// Query validation on /output (length=0, negative offset, bad UUID).
	resp, _ = doJSON(http.MethodGet, "/shell/jobs/"+execJob.ID+"/output?length=0", shellTok, nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("length=0 expected 400, got %d", resp.StatusCode)
	}
	resp, _ = doJSON(http.MethodGet, "/shell/jobs/"+execJob.ID+"/output?offset=-1", shellTok, nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("offset=-1 expected 400, got %d", resp.StatusCode)
	}
	resp, _ = doJSON(http.MethodGet, "/shell/jobs/not-a-uuid/output", shellTok, nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad uuid expected 400, got %d", resp.StatusCode)
	}

	// Background job alias GET /shell/processes/{id}/output.
	resp, raw = doJSON(http.MethodPost, "/shell/exec", shellTok, map[string]any{
		"script":     "bg-job",
		"background": true,
	})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST /shell/exec background = %d %s", resp.StatusCode, raw)
	}
	var bgJob shell.JobRecord
	if err := json.Unmarshal(raw, &bgJob); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		resp, raw = doJSON(http.MethodGet, "/shell/processes/"+bgJob.ID+"/output?stream=stdout", shellTok, nil)
		if resp.StatusCode == http.StatusOK {
			var bgOut shell.JobOutputChunk
			_ = json.Unmarshal(raw, &bgOut)
			if bgOut.EOF && bgOut.Data == sb.stdout {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	resp, raw = doJSON(http.MethodGet, "/shell/processes/"+bgJob.ID+"/output?stream=stdout", shellTok, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"eof":true`) {
		t.Fatalf("GET /shell/processes/{id}/output = %d %s", resp.StatusCode, raw)
	}

	// 3. Full HTTP file transfer flow: init -> chunk 0 -> commit 409 (with missing_chunks) -> chunk 1 -> commit 200 -> stat -> download.
	payload := append(bytes.Repeat([]byte("SECRET_PAYLOAD_MARKER_"), 3000), []byte("END_OF_FILE")...)
	payloadSHA := sha256HexBytes(payload)
	chunkSize := int64(shell.MinTransferChunkBytes)

	resp, raw = doJSON(http.MethodPost, "/shell/files/uploads", shellTok, map[string]any{
		"path":       "nested/audio.wav",
		"size":       len(payload),
		"sha256":     payloadSHA,
		"chunk_size": chunkSize,
		"overwrite":  false,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /shell/files/uploads = %d %s", resp.StatusCode, raw)
	}
	var upInfo shell.UploadSessionInfo
	if err := json.Unmarshal(raw, &upInfo); err != nil {
		t.Fatal(err)
	}
	if upInfo.TotalChunks != 2 {
		t.Fatalf("expected 2 chunks, got %+v", upInfo)
	}

	c0 := payload[:chunkSize]
	c1 := payload[chunkSize:]

	// Upload chunk 0 with X-Chunk-SHA256.
	resp, raw = doReq(http.MethodPut, "/shell/files/uploads/"+upInfo.UploadID+"/chunks/0", shellTok, "application/octet-stream", map[string]string{
		"X-Chunk-SHA256": sha256HexBytes(c0),
	}, c0)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT chunk 0 = %d %s", resp.StatusCode, raw)
	}

	// Check upload status via GET.
	resp, raw = doJSON(http.MethodGet, "/shell/files/uploads/"+upInfo.UploadID, shellTok, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"missing_chunks":[1]`) {
		t.Fatalf("GET upload status = %d %s", resp.StatusCode, raw)
	}

	// Commit incomplete -> 409 upload_incomplete with missing_chunks included.
	resp, raw = doJSON(http.MethodPost, "/shell/files/uploads/"+upInfo.UploadID+"/commit", shellTok, nil)
	if resp.StatusCode != http.StatusConflict || !strings.Contains(string(raw), `"upload_incomplete"`) || !strings.Contains(string(raw), `"missing_chunks":[1]`) {
		t.Fatalf("incomplete commit = %d %s", resp.StatusCode, raw)
	}

	// Upload chunk 1 without Content-Type (omitted Content-Type must be allowed).
	resp, raw = doReq(http.MethodPut, "/shell/files/uploads/"+upInfo.UploadID+"/chunks/1", shellTok, "", map[string]string{
		"X-Chunk-SHA256": sha256HexBytes(c1),
	}, c1)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"complete":true`) {
		t.Fatalf("PUT chunk 1 = %d %s", resp.StatusCode, raw)
	}

	// Commit complete -> 200 OK.
	resp, raw = doJSON(http.MethodPost, "/shell/files/uploads/"+upInfo.UploadID+"/commit", shellTok, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST commit = %d %s", resp.StatusCode, raw)
	}
	var commitRes shell.UploadCommitResult
	if err := json.Unmarshal(raw, &commitRes); err != nil || !commitRes.OK || commitRes.SHA256 != payloadSHA {
		t.Fatalf("unexpected commit result: %+v err=%v", commitRes, err)
	}

	// Stat uploaded file.
	resp, raw = doJSON(http.MethodGet, "/shell/files/stat?path=nested/audio.wav", shellTok, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET stat = %d %s", resp.StatusCode, raw)
	}
	var statRes shell.FileStatResult
	if err := json.Unmarshal(raw, &statRes); err != nil || statRes.Size != int64(len(payload)) || statRes.SHA256 != payloadSHA {
		t.Fatalf("unexpected stat: %+v err=%v", statRes, err)
	}

	// Download in 2 chunks and verify headers.
	resp, dl0 := doJSON(http.MethodGet, "/shell/files/download?path=nested/audio.wav&offset=0&length=40000", shellTok, nil)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-File-EOF") != "false" || resp.Header.Get("X-File-Next-Offset") != "40000" || resp.Header.Get("X-File-SHA256") != "" {
		t.Fatalf("download chunk 0 headers unexpected: status=%d headers=%v", resp.StatusCode, resp.Header)
	}
	resp, dl1 := doJSON(http.MethodGet, "/shell/files/download?path=nested/audio.wav&offset=40000&length=100000", shellTok, nil)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-File-EOF") != "true" {
		t.Fatalf("download chunk 1 unexpected: status=%d headers=%v", resp.StatusCode, resp.Header)
	}
	if !bytes.Equal(append(dl0, dl1...), payload) {
		t.Fatal("chunked HTTP download content mismatch")
	}

	// Single-chunk download sets X-File-SHA256.
	resp, dlFull := doJSON(http.MethodGet, "/shell/files/download?path=nested/audio.wav", shellTok, nil)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-File-SHA256") != payloadSHA || !bytes.Equal(dlFull, payload) {
		t.Fatalf("single-chunk HTTP download failed: status=%d sha=%s", resp.StatusCode, resp.Header.Get("X-File-SHA256"))
	}

	// Download range error (416) and invalid length=0 (400).
	resp, _ = doJSON(http.MethodGet, fmt.Sprintf("/shell/files/download?path=nested/audio.wav&offset=%d", len(payload)+1), shellTok, nil)
	if resp.StatusCode != http.StatusRequestedRangeNotSatisfiable {
		t.Fatalf("expected 416, got %d", resp.StatusCode)
	}
	resp, _ = doJSON(http.MethodGet, "/shell/files/download?path=nested/audio.wav&length=0", shellTok, nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for download length=0, got %d", resp.StatusCode)
	}

	// DELETE abort upload.
	resp, raw = doJSON(http.MethodPost, "/shell/files/uploads", shellTok, map[string]any{
		"path":   "to-abort.bin",
		"size":   10,
		"sha256": sha256HexBytes(make([]byte, 10)),
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("init abort session = %d %s", resp.StatusCode, raw)
	}
	var abInfo shell.UploadSessionInfo
	_ = json.Unmarshal(raw, &abInfo)
	resp, raw = doJSON(http.MethodDelete, "/shell/files/uploads/"+abInfo.UploadID, shellTok, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"aborted":true`) {
		t.Fatalf("DELETE upload = %d %s", resp.StatusCode, raw)
	}

	// A failed removal must not be reported as a successful DELETE.
	failed, err := mgr.Shell().InitUpload(shell.UploadInitRequest{Path: "cleanup.bin", SHA256: sha256HexBytes(nil)})
	if err != nil {
		t.Fatal(err)
	}
	part := filepath.Join(workDir, ".tgw-uploads", failed.UploadID+".part")
	if err := os.Rename(part, part+".saved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(part, 0700); err != nil {
		t.Fatal(err)
	}
	resp, raw = doJSON(http.MethodDelete, "/shell/files/uploads/"+failed.UploadID, shellTok, nil)
	if resp.StatusCode != http.StatusInternalServerError || !strings.Contains(string(raw), "upload_cleanup_failed") {
		t.Fatalf("DELETE with failed cleanup = %d %s", resp.StatusCode, raw)
	}

	// 4. Token isolation matrix: master / * / provision / restart / approve:manage / approve:shell MUST get 403 on all new endpoints.
	nonShellTokens := map[string]string{
		"master":         masterTok,
		"star":           starTok,
		"provision":      provTok,
		"restart":        restartTok,
		"approve:manage": appManageTok,
		"approve:shell":  appShellTok,
	}
	protectedEndpoints := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodPost, "/shell/files/uploads", map[string]any{"path": "x.bin", "size": 0, "sha256": sha256HexBytes(nil)}},
		{http.MethodGet, "/shell/files/uploads/" + upInfo.UploadID, nil},
		{http.MethodPut, "/shell/files/uploads/" + upInfo.UploadID + "/chunks/0", nil},
		{http.MethodPost, "/shell/files/uploads/" + upInfo.UploadID + "/commit", nil},
		{http.MethodDelete, "/shell/files/uploads/" + upInfo.UploadID, nil},
		{http.MethodGet, "/shell/files/stat?path=nested/audio.wav", nil},
		{http.MethodGet, "/shell/files/download?path=nested/audio.wav", nil},
		{http.MethodGet, "/shell/jobs/" + execJob.ID + "/output", nil},
		{http.MethodGet, "/shell/processes/" + bgJob.ID + "/output", nil},
	}
	for tokName, tok := range nonShellTokens {
		for _, ep := range protectedEndpoints {
			resp, raw = doJSON(ep.method, ep.path, tok, ep.body)
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("token %s on %s %s = %d %s, want 403 forbidden", tokName, ep.method, ep.path, resp.StatusCode, raw)
			}
		}
	}

	// 5. Turn /shell OFF -> GET /shell/jobs/{id}/output remains readable with shell token, while /shell/files/* and /shell/processes/{id}/output return 503.
	if _, _, err := mgr.ToggleShell(false); err != nil {
		t.Fatal(err)
	}
	resp, raw = doJSON(http.MethodGet, "/shell/jobs/"+execJob.ID+"/output?stream=stdout", shellTok, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "行1:日本語出力テスト") {
		t.Fatalf("GET /shell/jobs/{id}/output after gate OFF = %d %s", resp.StatusCode, raw)
	}
	resp, _ = doJSON(http.MethodGet, "/shell/files/stat?path=nested/audio.wav", shellTok, nil)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("GET /shell/files/stat after gate OFF = %d, want 503", resp.StatusCode)
	}
	resp, _ = doJSON(http.MethodGet, "/shell/processes/"+bgJob.ID+"/output", shellTok, nil)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("GET /shell/processes/{id}/output after gate OFF = %d, want 503", resp.StatusCode)
	}

	// 6. Verify audit log contains all file transfer actions and NEVER leaks content, token, or StateDir path.
	auditBytes, err := os.ReadFile(paths.AuditLogFile)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	auditText := string(auditBytes)
	for _, wantAction := range []string{
		`"action":"shell_file_upload_started"`,
		`"action":"shell_file_upload_committed"`,
		`"action":"shell_file_upload_aborted"`,
		`"action":"shell_file_upload_cleanup_failed"`,
		"upload_id=" + failed.UploadID + " reason=aborted",
		`"action":"shell_file_download"`,
	} {
		if !strings.Contains(auditText, wantAction) {
			t.Fatalf("audit log missing %s", wantAction)
		}
	}
	for _, forbidden := range []string{"SECRET_PAYLOAD_MARKER_", shellTok, masterTok, stateDir} {
		if strings.Contains(auditText, forbidden) {
			t.Fatalf("audit log leaked sensitive string %q", forbidden)
		}
	}
}

func TestShellOutputAvailableAfterGatewayRestart(t *testing.T) {
	workDir := t.TempDir()
	rootDir := t.TempDir()
	stateDir := t.TempDir()
	paths := config.BuildPaths(rootDir, stateDir)
	cfg := config.DefaultGatewayConfig()
	cfg.Port = 0
	cfg.Shell.Enabled = true
	cfg.Shell.RunAsUser = `.\muse-shell`
	cfg.Shell.WorkingDir = workDir

	authMgr, _, err := auth.NewManager(paths.MasterTokenFile, paths.ScopedTokensFile, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	_, shellTok, err := authMgr.CreateScoped("muse-shell", []string{"shell"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	auditLog1, err := audit.Open(paths.AuditLogFile)
	if err != nil {
		t.Fatal(err)
	}
	sb := &transportTestBackend{stdout: "再起動後も取得可能\n"}
	mgr1, err := NewManagerWithShellBackend(paths, cfg, authMgr, auditLog1, sb)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := mgr1.ToggleShell(true); err != nil {
		t.Fatal(err)
	}
	job, err := mgr1.ExecShell(context.Background(), shell.ExecRequest{Script: "echo ok"}, shell.ExecMeta{})
	if err != nil {
		t.Fatal(err)
	}
	mgr1.Close()
	_ = auditLog1.Close()

	// Boot a fresh Manager + Server pointing to the same paths (simulating Gateway restart).
	auditLog2, err := audit.Open(paths.AuditLogFile)
	if err != nil {
		t.Fatal(err)
	}
	defer auditLog2.Close()
	mgr2, err := NewManagerWithShellBackend(paths, cfg, authMgr, auditLog2, &stubShellBackend{})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr2.Close()

	srv2, err := integrationServer(t, mgr2)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv2.Serve() }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv2.Shutdown(ctx)
	}()

	req, _ := http.NewRequest(http.MethodGet, "http://"+srv2.Addr()+"/shell/jobs/"+job.ID+"/output?stream=stdout", nil)
	req.Header.Set("Authorization", "Bearer "+shellTok)
	resp, err := srv2.testClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /shell/jobs/{id}/output after restart = %d %s", resp.StatusCode, raw)
	}
	var chunk shell.JobOutputChunk
	if err := json.Unmarshal(raw, &chunk); err != nil {
		t.Fatal(err)
	}
	if chunk.Data != sb.stdout || !chunk.Completed || !chunk.EOF {
		t.Fatalf("unexpected chunk after restart: %+v", chunk)
	}
}

func TestGatewayStartupCleansOrphanedUploadParts(t *testing.T) {
	workDir := t.TempDir()
	rootDir := t.TempDir()
	stateDir := t.TempDir()
	paths := config.BuildPaths(rootDir, stateDir)
	cfg := config.DefaultGatewayConfig()
	cfg.Port = 0
	cfg.Shell.Enabled = true
	cfg.Shell.RunAsUser = `.\muse-shell`
	cfg.Shell.WorkingDir = workDir

	uploadsDir := filepath.Join(workDir, ".tgw-uploads")
	if err := os.MkdirAll(uploadsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	stalePart := filepath.Join(uploadsDir, "11111111-2222-4333-8444-555555555555.part")
	keepFile := filepath.Join(uploadsDir, "keep.txt")
	if err := os.WriteFile(stalePart, []byte("leftover-before-restart"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keepFile, []byte("non-part"), 0o644); err != nil {
		t.Fatal(err)
	}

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

	if _, err := os.Stat(stalePart); !os.IsNotExist(err) {
		t.Fatalf("expected leftover .part file to be removed at Gateway startup, stat err=%v", err)
	}
	if _, err := os.Stat(keepFile); err != nil {
		t.Fatalf("expected non-.part file to remain untouched, err=%v", err)
	}

	auditBytes, err := os.ReadFile(paths.AuditLogFile)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if !strings.Contains(string(auditBytes), `"action":"shell_orphaned_uploads_cleaned"`) {
		t.Fatalf("expected shell_orphaned_uploads_cleaned in audit log, got: %s", string(auditBytes))
	}
}
