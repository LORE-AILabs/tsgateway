package shell

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/LORE-AILabs/tsgateway/internal/config"
	"github.com/LORE-AILabs/tsgateway/internal/httputil"
)

func TestReadJobOutputStreamingAndCompletedUTF8Boundaries(t *testing.T) {
	workDir := t.TempDir()
	transcriptDir := filepath.Join(t.TempDir(), "transcripts")
	cfg := config.DefaultShellConfig()
	cfg.Enabled = true
	cfg.RunAsUser = `.\muse-shell`
	cfg.WorkingDir = workDir

	outR, outW := io.Pipe()
	errR, errW := io.Pipe()
	finishCh := make(chan struct{})
	var closeOnce sync.Once
	finish := func() {
		closeOnce.Do(func() {
			_ = outW.Close()
			_ = errW.Close()
			close(finishCh)
		})
	}

	fb := newFakeBackend()
	fb.startFn = func(_ config.ShellConfig, _ LaunchDirectory, _ string) (*StartedProcess, error) {
		return &StartedProcess{
			PID:    4321,
			Stdout: outR,
			Stderr: errR,
			Wait: func() (int, error) {
				<-finishCh
				return 0, nil
			},
			Kill:  func() error { finish(); return nil },
			Close: func() error { finish(); return nil },
		}, nil
	}

	r, err := NewRunner(cfg, transcriptDir, fb)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	job, err := r.Exec(context.Background(), ExecRequest{
		Script:     "stream-test",
		Background: true,
		Label:      "stream-bg",
	}, ExecMeta{})
	if err != nil {
		t.Fatalf("Exec background failed: %v", err)
	}

	part1 := "開始:日本語テスト🚀\n"
	errPart := "警告:stderr確認\n"
	if _, err := io.WriteString(outW, part1); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(errW, errPart); err != nil {
		t.Fatal(err)
	}

	// Wait until part1 is flushed to the transcript stream file.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		ch, rerr := r.ReadJobOutput(job.ID, "stdout", 0, 1024, "utf-8")
		if rerr == nil && ch.TotalBytes >= int64(len(part1)) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Live GetJob reports StdoutBytes/StderrBytes while running.
	liveJob, ok := r.GetJob(job.ID)
	if !ok || liveJob.StdoutBytes < int64(len(part1)) {
		t.Fatalf("expected live StdoutBytes >= %d, got %+v", len(part1), liveJob)
	}

	// Read part1 in tiny 1-byte chunks that cut directly through 3-byte Japanese and 4-byte emoji UTF-8 runes.
	var reassembled strings.Builder
	var offset int64
	for {
		ch, rerr := r.ReadJobOutput(job.ID, "stdout", offset, 1, "utf-8")
		if rerr != nil {
			t.Fatalf("ReadJobOutput while running failed: %v", rerr)
		}
		if ch.Completed || ch.EOF {
			t.Fatalf("running job must not report completed/eof: %+v", ch)
		}
		if ch.EncodingLossy {
			t.Fatalf("unexpected encoding_lossy on valid UTF-8 chunk: %+v", ch)
		}
		if !utf8.ValidString(ch.Data) {
			t.Fatalf("returned chunk is not valid UTF-8: %q", ch.Data)
		}
		reassembled.WriteString(ch.Data)
		if ch.NextOffset == offset {
			t.Fatalf("incremental read did not advance at offset %d", offset)
		}
		offset = ch.NextOffset
		if !ch.HasMore {
			break
		}
	}
	if reassembled.String() != part1 {
		t.Fatalf("reassembled part1 = %q, want %q", reassembled.String(), part1)
	}

	// Also verify ReadProcessOutput works for background job stderr while running.
	errChunk, err := r.ReadProcessOutput(job.ID, "stderr", 0, 1024, "utf-8")
	if err != nil {
		t.Fatalf("ReadProcessOutput stderr failed: %v", err)
	}
	if errChunk.Data != errPart || errChunk.Stream != "stderr" || errChunk.EOF {
		t.Fatalf("unexpected stderr chunk: %+v", errChunk)
	}

	// Write second part and finish background job.
	part2 := "終了:あいうえお🎉\n"
	if _, err := io.WriteString(outW, part2); err != nil {
		t.Fatal(err)
	}
	finish()

	// Wait for completion.
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		j, _ := r.GetJob(job.ID)
		if j.Status == "completed" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Continue incremental tail from previous offset until EOF.
	for {
		ch, rerr := r.ReadJobOutput(job.ID, "stdout", offset, 4, "utf-8")
		if rerr != nil {
			t.Fatalf("ReadJobOutput after completion failed: %v", rerr)
		}
		if !utf8.ValidString(ch.Data) || ch.EncodingLossy {
			t.Fatalf("UTF-8 corruption after completion: %+v", ch)
		}
		reassembled.WriteString(ch.Data)
		offset = ch.NextOffset
		if ch.EOF {
			if !ch.Completed || ch.HasMore {
				t.Fatalf("inconsistent EOF state: %+v", ch)
			}
			break
		}
	}
	if reassembled.String() != part1+part2 {
		t.Fatalf("full reassembled output = %q, want %q", reassembled.String(), part1+part2)
	}

	// Simulate Gateway restart: open a brand-new Runner on the same TranscriptStore directory.
	restarted, err := NewRunner(cfg, transcriptDir, newFakeBackend())
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()

	if j, ok := restarted.GetJob(job.ID); !ok || j.Status != "completed" || j.Stdout != part1+part2 {
		t.Fatalf("job not restored: %+v", j)
	}
	fromDisk, err := restarted.ReadJobOutput(job.ID, "stdout", 0, 1024, "utf-8")
	if err != nil {
		t.Fatalf("ReadJobOutput after restart failed: %v", err)
	}
	if fromDisk.Data != part1+part2 || !fromDisk.Completed || !fromDisk.EOF || fromDisk.Status != "completed" {
		t.Fatalf("unexpected output after restart: %+v", fromDisk)
	}
	fromDiskBg, err := restarted.ReadProcessOutput(job.ID, "stderr", 0, 1024, "utf-8")
	if err != nil {
		t.Fatalf("ReadProcessOutput after restart failed: %v", err)
	}
	if fromDiskBg.Data != errPart || !fromDiskBg.EOF {
		t.Fatalf("unexpected background stderr after restart: %+v", fromDiskBg)
	}
}

func TestReadJobOutputBase64AndErrors(t *testing.T) {
	workDir := t.TempDir()
	transcriptDir := filepath.Join(t.TempDir(), "transcripts")
	cfg := config.DefaultShellConfig()
	cfg.Enabled = true
	cfg.RunAsUser = `.\muse-shell`
	cfg.WorkingDir = workDir

	rawBinary := []byte{0x00, 0x01, 0x82, 0xa0, 0xff, 0xfe, 'O', 'K'} // includes CP932/non-UTF-8 bytes
	fb := newFakeBackend()
	fb.startFn = func(_ config.ShellConfig, _ LaunchDirectory, _ string) (*StartedProcess, error) {
		return &StartedProcess{
			PID:    100,
			Stdout: io.NopCloser(bytes.NewReader(rawBinary)),
			Stderr: io.NopCloser(bytes.NewReader(nil)),
			Wait:   func() (int, error) { return 0, nil },
			Kill:   func() error { return nil },
			Close:  func() error { return nil },
		}, nil
	}

	r, err := NewRunner(cfg, transcriptDir, fb)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	job, err := r.Exec(context.Background(), ExecRequest{Script: "bin-test"}, ExecMeta{})
	if err != nil {
		t.Fatalf("Exec failed: %v", err)
	}
	if job.StdoutBytes != int64(len(rawBinary)) {
		t.Fatalf("StdoutBytes = %d, want %d", job.StdoutBytes, len(rawBinary))
	}

	// Base64 mode reproduces raw bytes exactly across splits.
	var decoded []byte
	var offset int64
	for {
		ch, err := r.ReadJobOutput(job.ID, "stdout", offset, 3, "base64")
		if err != nil {
			t.Fatalf("base64 read failed: %v", err)
		}
		part, derr := base64.StdEncoding.DecodeString(ch.Data)
		if derr != nil {
			t.Fatalf("invalid base64: %v", derr)
		}
		decoded = append(decoded, part...)
		offset = ch.NextOffset
		if ch.EOF {
			break
		}
	}
	if !bytes.Equal(decoded, rawBinary) {
		t.Fatalf("base64 decoded = %x, want %x", decoded, rawBinary)
	}

	// UTF-8 mode flags encoding_lossy on invalid UTF-8 bytes at EOF.
	lossyChunk, err := r.ReadJobOutput(job.ID, "stdout", 0, 1024, "utf-8")
	if err != nil {
		t.Fatalf("utf-8 read failed: %v", err)
	}
	if !lossyChunk.EncodingLossy || !lossyChunk.EOF {
		t.Fatalf("expected encoding_lossy=true and eof=true, got %+v", lossyChunk)
	}

	// Foreground job is rejected by ReadProcessOutput with 404 process_not_found.
	_, err = r.ReadProcessOutput(job.ID, "stdout", 0, 1024, "utf-8")
	assertAPIError(t, err, http.StatusNotFound, "process_not_found")

	// Validation errors.
	_, err = r.ReadJobOutput(job.ID, "stdin", 0, 1024, "utf-8")
	assertAPIError(t, err, http.StatusBadRequest, "invalid_input")
	_, err = r.ReadJobOutput(job.ID, "stdout", -1, 1024, "utf-8")
	assertAPIError(t, err, http.StatusBadRequest, "invalid_input")
	_, err = r.ReadJobOutput(job.ID, "stdout", 0, MaxJobOutputLength+1, "utf-8")
	assertAPIError(t, err, http.StatusBadRequest, "invalid_input")
	_, err = r.ReadJobOutput(job.ID, "stdout", 0, 1024, "hex")
	assertAPIError(t, err, http.StatusBadRequest, "invalid_input")
	_, err = r.ReadJobOutput("00000000-0000-4000-8000-000000000000", "stdout", 0, 1024, "utf-8")
	assertAPIError(t, err, http.StatusNotFound, "job_not_found")
}

func assertAPIError(t *testing.T, err error, wantStatus int, wantCode string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %d/%s, got nil", wantStatus, wantCode)
	}
	var apiErr *httputil.ApiError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected ApiError %d/%s, got %T: %v", wantStatus, wantCode, err, err)
	}
	if apiErr.Status != wantStatus || apiErr.Code != wantCode {
		t.Fatalf("got ApiError %d/%s, want %d/%s (detail=%q)", apiErr.Status, apiErr.Code, wantStatus, wantCode, apiErr.Detail)
	}
}
