package shell

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/LORE-AILabs/tsgateway/internal/config"
	"github.com/LORE-AILabs/tsgateway/internal/httputil"
)

func TestTranscriptMetadataLimitsBeforeLaunch(t *testing.T) {
	r, backend := regressionRunner(t)
	_, err := r.Exec(context.Background(), ExecRequest{
		Script: "test", Label: strings.Repeat("é", maxTranscriptLabelBytes/2) + "x",
	}, ExecMeta{})
	requireShellError(t, err, http.StatusRequestEntityTooLarge, "label_too_large")
	_, err = r.Exec(context.Background(), ExecRequest{
		Script: "test", Background: true, WorkingDir: strings.Repeat("a", maxTranscriptWorkDirBytes),
	}, ExecMeta{})
	requireShellError(t, err, http.StatusBadRequest, invalidWorkDir)
	_, err = r.Exec(context.Background(), ExecRequest{Script: "test"}, ExecMeta{
		CallerLabel: strings.Repeat("a", maxTranscriptIdentityBytes),
	})
	requireShellError(t, err, http.StatusInternalServerError, "transcript_unavailable")
	if atomic.LoadInt32(&backend.startCount) != 0 || len(r.transcripts.Recent(1)) != 0 || r.transcripts.writeFailure() != nil {
		t.Fatal("oversized metadata launched a process, wrote a start or disabled the sink")
	}
}

func TestTranscriptFinishReserveEscapedMetadata(t *testing.T) {
	s, err := OpenTranscriptStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.free = func(string) (uint64, error) { return 10 << 30, nil }
	other, err := s.WriteStart(TranscriptEntry{ExecID: "other", Script: "other"})
	if err != nil {
		t.Fatal(err)
	}
	defer other.WriteFinish(TranscriptEntry{ExecID: "other"})
	ev := TranscriptEntry{
		ExecID: "x", Script: "test", Label: strings.Repeat("<", maxTranscriptLabelBytes),
		WorkingDir:  strings.Repeat("&", maxTranscriptWorkDirBytes),
		CallerLabel: strings.Repeat("\x00", maxTranscriptIdentityBytes-1),
	}
	tr, err := s.WriteStart(ev)
	if err != nil {
		t.Fatal(err)
	}
	s.used = maxTranscriptStoreBytes - 2*finishReserve
	if err := tr.reserveOutput(1); !errors.Is(err, errTranscriptCapacity) {
		t.Fatalf("output consumed finish reservation: %v", err)
	}
	ev.Script = ""
	ev.Stdout, ev.Stderr = strings.Repeat("x", finishReserve), "err"
	ev.KilledReason = strings.Repeat("&", maxTranscriptDetailBytes)
	ev.OutputError = ev.KilledReason
	// Put a multibyte rune across the truncation boundary after a prefix
	// that expands sixfold when escaped.
	ev.Error = strings.Repeat("<", maxTranscriptDetailBytes-16) + strings.Repeat("界", 6)
	ev.Status, ev.OutputIncomplete = "failed", true
	ev.StdoutSHA256, ev.StderrSHA256 = strings.Repeat("f", 64), strings.Repeat("a", 64)
	if err := errors.Join(tr.WriteFinish(ev)); err != nil {
		t.Fatal(err)
	}
	if s.used > maxTranscriptStoreBytes-finishReserve {
		t.Fatal("finish consumed another job's reservation")
	}
	reopened, err := OpenTranscriptStore(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	rec, ok := reopened.Get(ev.ExecID)
	if !ok || !rec.Completed || rec.Script != "test" || rec.Label != ev.Label || rec.WorkingDir != ev.WorkingDir ||
		rec.CallerLabel != ev.CallerLabel || rec.KilledReason != ev.KilledReason || rec.OutputError != ev.OutputError ||
		!strings.HasSuffix(rec.Error, "[truncated]") || len(rec.Error) > maxTranscriptDetailBytes || strings.ContainsRune(rec.Error, utf8.RuneError) ||
		rec.Stdout != "" || rec.Stderr != "" || !rec.StdoutTruncated || !rec.StderrTruncated {
		t.Fatal("missing or corrupted finish at the reservation boundary")
	}
}

func TestTranscriptCacheByteLimit(t *testing.T) {
	s, err := OpenTranscriptStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.free = func(string) (uint64, error) { return 10 << 30, nil }
	active, err := s.WriteStart(TranscriptEntry{ExecID: "active", Script: "long running"})
	if err != nil {
		t.Fatal(err)
	}
	preview := strings.Repeat("x", 4<<20)
	for i := range maxInMemoryTranscriptBytes / (2 * len(preview)) {
		id := fmt.Sprint(i)
		tr, err := s.WriteStart(TranscriptEntry{ExecID: id, Script: "test"})
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(tr.WriteFinish(TranscriptEntry{ExecID: id, Stdout: preview, Stderr: preview})); err != nil {
			t.Fatal(err)
		}
	}
	if s.records["active"] == nil || s.records["0"] != nil || s.cachedBytes > maxInMemoryTranscriptBytes {
		t.Fatal("finish did not evict the oldest inactive record")
	}
	if err := errors.Join(active.WriteFinish(TranscriptEntry{ExecID: "active"})); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenTranscriptStore(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, store := range []*TranscriptStore{s, reopened} {
		if store.cachedBytes > maxInMemoryTranscriptBytes || store.records["0"] != nil || store.records["1"] == nil {
			t.Fatal("unexpected cache eviction at byte limit")
		}
		if rec, ok := store.Get("0"); !ok || rec.Script != "test" || rec.Stdout != preview || rec.Stderr != preview {
			t.Fatal("eviction lost indexed transcript")
		}
		if rec, ok := store.Get("active"); !ok || !rec.Completed || rec.Script != "long running" {
			t.Fatal("lost start evicted before finish during reload")
		}
	}
}

func TestTranscriptReloadEvictedStart(t *testing.T) {
	dir := t.TempDir()
	var log strings.Builder
	log.WriteString(`{"phase":"start","exec_id":"long","ts":"2026-12-27T01:00:00Z","script":"long running"}` + "\n")
	for i := range maxInMemoryTranscripts {
		fmt.Fprintf(&log, `{"phase":"start","exec_id":"job-%d","script":"short"}`+"\n", i)
		fmt.Fprintf(&log, `{"phase":"finish","exec_id":"job-%d"}`+"\n", i)
	}
	log.WriteString(`{"phase":"finish","exec_id":"long","ts":"2026-12-27T03:00:00Z","stdout":"done"}` + "\n")
	if err := os.WriteFile(filepath.Join(dir, "transcript-2026-12-27.jsonl"), []byte(log.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	s, err := OpenTranscriptStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	recent := s.Recent(1)
	if len(recent) != 1 || recent[0].ExecID != "long" {
		t.Fatalf("missing long-running job from recent transcripts: %+v", recent)
	}
	rec, ok := s.Get("long")
	if !ok || rec != recent[0] || rec.Script != "long running" || rec.StartedAt != "2026-12-27T01:00:00Z" ||
		!rec.Completed || rec.FinishedAt != "2026-12-27T03:00:00Z" || rec.Stdout != "done" {
		t.Fatalf("incomplete merged transcript: %+v", rec)
	}
}

func makeTranscriptTestSymlink(t *testing.T, target, path string) {
	t.Helper()
	if err := os.Symlink(target, path); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("creating a Windows symlink requires permission: %v", err)
		}
		t.Fatal(err)
	}
}

func TestTranscriptStoreRejectsLinkedDirectory(t *testing.T) {
	target := t.TempDir()
	link := filepath.Join(t.TempDir(), "transcripts")
	makeTranscriptTestSymlink(t, target, link)
	if _, err := OpenTranscriptStore(link); err == nil {
		t.Fatal("opened a linked transcript directory")
	}
}

func TestTranscriptStoreRejectsLinkedFile(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenTranscriptStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "unrelated")
	const original = "original\n"
	if err := os.WriteFile(target, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	link := filepath.Join(dir, store.fileNameFor(start))
	makeTranscriptTestSymlink(t, target, link)
	// Cover a rollover if the test happens to run across UTC midnight.
	tomorrow := filepath.Join(dir, store.fileNameFor(start.Add(24*time.Hour)))
	makeTranscriptTestSymlink(t, target, tomorrow)

	if _, err := OpenTranscriptStore(dir); err == nil {
		t.Fatal("loaded a linked transcript")
	}
	if _, err := store.WriteStart(TranscriptEntry{ExecID: "test", Script: "test script"}); err == nil {
		t.Fatal("wrote a start record through a linked transcript")
	}
	if _, ok := store.Get("test"); ok {
		t.Fatal("failed write changed transcript cache")
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != original {
		t.Fatalf("link target changed: %q, %v", got, err)
	}
}

func TestShellRunnerReportsFinishTranscriptFailure(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "transcripts")
	cfg := config.DefaultShellConfig()
	cfg.Enabled = true
	cfg.RunAsUser = `.\test-user`
	cfg.WorkingDir = t.TempDir()
	backend := newFakeBackend()
	backend.startFn = func(config.ShellConfig, LaunchDirectory, string) (*StartedProcess, error) {
		store, err := OpenTranscriptStore(dir)
		if err != nil {
			t.Fatal(err)
		}
		records := store.Recent(1)
		if len(records) != 1 {
			t.Fatal("missing start transcript")
		}
		log := filepath.Join(dir, records[0].File)
		if err := os.Rename(log, log+".saved"); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(log, 0o700); err != nil {
			t.Fatal(err)
		}
		return backend.makeSimpleProc(1234, "test output", "", 0), nil
	}
	runner, err := NewRunner(cfg, dir, backend)
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	job, err := runner.Exec(context.Background(), ExecRequest{Script: "test script"}, ExecMeta{})
	var apiErr *httputil.ApiError
	var pathErr *os.PathError
	if job.Status != "failed" || !errors.As(err, &apiErr) || apiErr.Code != "transcript_unavailable" || !errors.As(err, &pathErr) {
		t.Fatalf("finish failure status = %q, error = %v", job.Status, err)
	}
	if rec, ok := runner.Transcripts().Get(job.ID); !ok || rec.Completed || !rec.TranscriptIncomplete {
		t.Fatalf("failed finish changed the transcript record: %+v", rec)
	}
}

func runnerTranscriptStart(t *testing.T, dir, execID string) (TranscriptRecord, bool) {
	t.Helper()
	store, err := OpenTranscriptStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	return store.Get(execID)
}

func TestBackgroundTranscriptStreamsFullOutputBeforeExit(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "transcripts")
	cfg := config.DefaultShellConfig()
	cfg.Enabled, cfg.RunAsUser, cfg.WorkingDir = true, `.\test-user`, t.TempDir()
	backend := newFakeBackend()
	outReader, outWriter := io.Pipe()
	errReader, errWriter := io.Pipe()
	done := make(chan struct{})
	var once sync.Once
	finish := func() {
		once.Do(func() {
			_ = outWriter.Close()
			_ = errWriter.Close()
			close(done)
		})
	}
	backend.startFn = func(config.ShellConfig, LaunchDirectory, string) (*StartedProcess, error) {
		return &StartedProcess{
			PID: 1234, Stdout: outReader, Stderr: errReader,
			Wait:  func() (int, error) { <-done; return 0, nil },
			Kill:  func() error { finish(); return nil },
			Close: func() error { finish(); return nil },
		}, nil
	}
	runner, err := NewRunner(cfg, dir, backend)
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()
	defer finish()
	job, err := runner.Exec(context.Background(), ExecRequest{Script: "test script", Background: true}, ExecMeta{})
	if err != nil {
		t.Fatal(err)
	}
	rec, ok := runner.Transcripts().Get(job.ID)
	if !ok || rec.Completed || rec.StdoutFile == "" || rec.StderrFile == "" {
		t.Fatalf("bad start record: %+v", rec)
	}
	wantStdout := "prefix" + strings.Repeat("stdout\x00\xff", 9_000)
	wantStderr := strings.Repeat("stderr\xff", 11_000) + "suffix"
	for _, stream := range []struct {
		file, want string
		writer     io.Writer
	}{
		{rec.StdoutFile, wantStdout, outWriter},
		{rec.StderrFile, wantStderr, errWriter},
	} {
		if _, err := io.WriteString(stream.writer, stream.want); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(3 * time.Second)
		for {
			data, err := os.ReadFile(filepath.Join(dir, stream.file))
			if err != nil {
				t.Fatal(err)
			}
			if string(data) == stream.want {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: only %d of %d bytes persisted before exit", stream.file, len(data), len(stream.want))
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	finish()
	select {
	case <-runner.bgProcs[job.ID].doneCh:
	case <-time.After(3 * time.Second):
		t.Fatal("background execution did not finalize")
	}
	rec, ok = runnerTranscriptStart(t, dir, job.ID)
	// JSON replaces invalid UTF-8 in text previews. Full raw files were checked above.
	wantOut := strings.ToValidUTF8(wantStdout[len(wantStdout)-bgTailLimit:], "\uFFFD")
	wantErr := strings.ToValidUTF8(wantStderr[len(wantStderr)-bgTailLimit:], "\uFFFD")
	if !ok || !rec.Completed || rec.OutputError != "" || !rec.OutputEncodingLossy || !rec.StdoutTruncated || !rec.StderrTruncated ||
		rec.Stdout != wantOut || rec.Stderr != wantErr {
		t.Fatalf("bad finish record: found=%t complete=%t outputError=%q previewBytes=%d,%d", ok, rec.Completed, rec.OutputError, len(rec.Stdout), len(rec.Stderr))
	}
}

func TestTranscriptWriteFailureStopsCaptureAndRefusesNextStart(t *testing.T) {
	store, err := OpenTranscriptStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	transcript, err := store.WriteStart(TranscriptEntry{ExecID: "first", Script: "test script"})
	if err != nil {
		t.Fatal(err)
	}
	if err := transcript.stdout.Close(); err != nil {
		t.Fatal(err)
	}
	stopped := false
	wait := transcript.capture(context.Background(), &StartedProcess{Stdout: io.NopCloser(strings.NewReader("some output"))}, io.Discard, io.Discard, func() { stopped = true })
	stdoutErr, stderrErr := wait()
	if err := errors.Join(stdoutErr, stderrErr); !errors.Is(err, os.ErrClosed) || !stopped {
		t.Fatalf("capture error = %v, stop requested = %t", err, stopped)
	}
	streamErr, recordErr := transcript.WriteFinish(TranscriptEntry{ExecID: "first"})
	if !errors.Is(streamErr, os.ErrClosed) || recordErr != nil {
		t.Fatalf("finish errors = %v, %v", streamErr, recordErr)
	}
	if rec, _ := store.Get("first"); !rec.Completed || !rec.OutputIncomplete || rec.OutputError == "" {
		t.Fatalf("missing persisted output error: %+v", rec)
	}
	if _, err := store.WriteStart(TranscriptEntry{ExecID: "second"}); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("next start error = %v", err)
	}
}

func TestTranscriptReloadLargeAndOversizedLines(t *testing.T) {
	store, err := OpenTranscriptStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	transcript, err := store.WriteStart(TranscriptEntry{ExecID: "large", Script: "test"})
	if err != nil {
		t.Fatal(err)
	}
	// JSON escaping expands this valid finish line beyond the old 8 MiB cap.
	output := strings.Repeat("\x00", 2*1024*1024)
	if streamErr, recordErr := transcript.WriteFinish(TranscriptEntry{ExecID: "large", Stdout: output}); streamErr != nil || recordErr != nil {
		t.Fatal(errors.Join(streamErr, recordErr))
	}
	f, err := os.OpenFile(filepath.Join(store.dir, transcript.file), os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	// Leave a sparse oversized line followed by a normal record in the same file.
	if _, err := f.Seek(maxTranscriptLineBytes+1, io.SeekEnd); err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("\n"); err != nil {
		t.Fatal(err)
	}
	if err := json.NewEncoder(f).Encode(TranscriptEntry{Phase: "finish", ExecID: "later", Stdout: "still visible"}); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	reloaded, err := OpenTranscriptStore(store.dir)
	if err != nil {
		t.Fatal(err)
	}
	if tr, ok := reloaded.Get("large"); !ok || !tr.Completed || tr.Stdout != output {
		t.Fatalf("large finish: found=%t completed=%t stdout bytes=%d", ok, tr.Completed, len(tr.Stdout))
	}
	if tr, ok := reloaded.Get("later"); !ok || !tr.Completed || tr.Stdout != "still visible" {
		t.Fatalf("later entry lost after oversized line: %+v", tr)
	}
}

func TestTranscriptRecoverySameDay(t *testing.T) {
	const earlier = `{"phase":"start","exec_id":"earlier","script":"original"}` + "\n"
	for _, tc := range []struct{ name, damage string }{
		{"partial write", `{"phase":"finish","exec_id":"ear`},
		{"missing newline", `{"phase":"finish","exec_id":"earlier"}`},
		{"malformed middle", "{\n" + `{"phase":"finish","exec_id":"earlier"}` + "\n"},
		{"missing ID", "{\"phase\":\"finish\"}\n"},
		{"missing script", `{"phase":"start","exec_id":"invalid"}` + "\n"},
		{"unknown phase", `{"phase":"other","exec_id":"invalid"}` + "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			daily := "transcript-" + time.Now().UTC().Format("2006-01-02") + ".jsonl"
			path := filepath.Join(dir, daily)
			original := earlier + tc.damage
			if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
				t.Fatal(err)
			}

			var recovered string
			for _, id := range []string{"first", "second"} {
				store, err := OpenTranscriptStore(dir)
				if err != nil {
					t.Fatal(err)
				}
				tr, err := store.WriteStart(TranscriptEntry{ExecID: id, Script: "script " + id})
				if err != nil {
					t.Fatal(err)
				}
				if err := errors.Join(tr.WriteFinish(TranscriptEntry{ExecID: id, Stdout: id})); err != nil {
					t.Fatal(err)
				}
				if tr.file == daily || (recovered != "" && tr.file != recovered) {
					t.Errorf("unexpected append file %q, previous recovery file %q", tr.file, recovered)
				}
				recovered = tr.file
			}
			if data, err := os.ReadFile(path); err != nil || string(data) != original {
				t.Errorf("damaged transcript changed: %v", err)
			}
			store, err := OpenTranscriptStore(dir)
			if err != nil {
				t.Fatal(err)
			}
			if rec, ok := store.Get("earlier"); !ok || rec.Script != "original" {
				t.Fatalf("lost earlier record: %+v", rec)
			}
			if _, ok := store.Get("invalid"); ok {
				t.Fatal("indexed an invalid record")
			}
			for _, id := range []string{"first", "second"} {
				rec, ok := store.Get(id)
				if !ok || !rec.Completed || rec.Script != "script "+id || rec.Stdout != id || rec.File != recovered {
					t.Fatalf("lost %s after restart: %+v", id, rec)
				}
			}
		})
	}
}

func TestTranscriptRecoveryFailureClosesAdmission(t *testing.T) {
	dir := t.TempDir()
	date := time.Now().UTC().Format("2006-01-02")
	if err := os.WriteFile(filepath.Join(dir, "transcript-"+date+".jsonl"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultShellConfig()
	cfg.Enabled, cfg.RunAsUser, cfg.WorkingDir = true, `.\test-user`, t.TempDir()
	backend := newFakeBackend()
	r, err := NewRunner(cfg, dir, backend)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	// An unverified file appeared after the startup scan. Never append to it.
	part := filepath.Join(dir, "transcript-"+date+"_00000001.jsonl")
	if err := os.WriteFile(part, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = r.Exec(context.Background(), ExecRequest{Script: "test", Background: true}, ExecMeta{})
	requireShellError(t, err, http.StatusInternalServerError, "transcript_unavailable")
	if data, err := os.ReadFile(part); err != nil || string(data) != "partial" {
		t.Fatalf("unverified file changed: %q, %v", data, err)
	}
	if err := r.SetAdmitting(true); err == nil {
		t.Fatal("reopened admission after failed transcript recovery")
	}
	_, err = r.Exec(context.Background(), ExecRequest{Script: "test"}, ExecMeta{})
	requireShellError(t, err, http.StatusServiceUnavailable, "shell_disabled")
	if atomic.LoadInt32(&backend.startCount) != 0 {
		t.Fatal("launched without a recoverable transcript")
	}
}

func TestTranscriptRejectsChangedTailBeforeAppend(t *testing.T) {
	r, backend := regressionRunner(t)
	job, err := r.Exec(context.Background(), ExecRequest{Script: "first"}, ExecMeta{})
	if err != nil {
		t.Fatal(err)
	}
	rec, _ := r.transcripts.Get(job.ID)
	path := filepath.Join(r.transcripts.dir, rec.File)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-1] = ' '
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = r.Exec(context.Background(), ExecRequest{Script: "second"}, ExecMeta{})
	requireShellError(t, err, http.StatusInternalServerError, "transcript_unavailable")
	if atomic.LoadInt32(&backend.startCount) != 1 {
		t.Fatal("launched after transcript tail changed")
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != string(data) {
		t.Fatalf("damaged transcript changed: %v", err)
	}
}
