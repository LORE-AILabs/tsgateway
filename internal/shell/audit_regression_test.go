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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LORE-AILabs/tsgateway/internal/config"
)

type pausedBody struct {
	ready, release chan struct{}
	io.Reader
}

func (p *pausedBody) Read(b []byte) (int, error) {
	if p.ready != nil {
		close(p.ready)
		p.ready = nil
		<-p.release
	}
	return p.Reader.Read(b)
}

func TestDisableRevokesUploadInFlight(t *testing.T) {
	r, dir, _ := newTransferTestRunner(t)
	info, err := r.InitUpload(UploadInitRequest{Path: "queued", Size: 1, SHA256: sha256Hex([]byte("x"))})
	if err != nil {
		t.Fatal(err)
	}
	ready, release := make(chan struct{}), make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	defer resume()
	done := make(chan error, 1)
	go func() {
		_, err := r.WriteUploadChunk(info.UploadID, 0, &pausedBody{ready, release, strings.NewReader("x")}, "")
		done <- err
	}()
	waitForShellSignal(t, ready)
	old := r.AdmissionEpoch()
	result := r.DisableAndKillAll("test", 20*time.Millisecond)
	if result.AllTerminated || result.RemainingTransfers == 0 || r.AdmissionEpoch() == old {
		t.Fatalf("unsettled upload not tracked: %+v", result)
	}
	if r.SetAdmitting(true) == nil {
		t.Fatal("reopened during drain")
	}
	resume()
	if err := <-done; err == nil {
		t.Fatal("write after disable succeeded")
	}
	if !r.DisableAndKillAll("test", time.Second).AllTerminated {
		t.Fatal("transfer failed to settle")
	}
	if err := r.SetAdmitting(true); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Exec(context.Background(), ExecRequest{Script: "stale"}, ExecMeta{AdmissionEpoch: &old}); err == nil {
		t.Fatal("executed request from prior approval")
	}
	if _, err := r.CommitUpload(info.UploadID); err == nil {
		t.Fatal("accepted stale session")
	}
	if _, err := os.Stat(filepath.Join(dir, "queued")); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	r.BeginRestartDrain()
	if _, err := r.InitUpload(UploadInitRequest{Path: "new", SHA256: sha256Hex(nil)}); err == nil {
		t.Fatal("accepted during restart")
	}
	r.EndRestartDrain()
}

func TestUploadPruningDoesNotHoldMapAcrossSessions(t *testing.T) {
	r, _, _ := newTransferTestRunner(t)
	info, err := r.InitUpload(UploadInitRequest{Path: "pending", SHA256: sha256Hex(nil)})
	if err != nil {
		t.Fatal(err)
	}
	sess := r.transfers.sessions[info.UploadID]
	sess.mu.Lock()
	defer sess.mu.Unlock()
	done := make(chan struct{})
	go func() { r.pruneExpiredUploads(time.Now().Add(time.Hour * 2)); close(done) }()
	waitForShellSignal(t, done)
}

func TestStagingIdentitySurvivesAcrossRequests(t *testing.T) {
	r, dir, _ := newTransferTestRunner(t)
	info, err := r.InitUpload(UploadInitRequest{Path: "out", SHA256: sha256Hex(nil)})
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(dir, internalUploadsDirName, info.UploadID+".part")
	if err = os.Rename(name, name+".old"); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(name, nil, 0600); err != nil {
		t.Fatal(err)
	}
	_, err = r.CommitUpload(info.UploadID)
	assertAPIError(t, err, http.StatusConflict, "upload_changed")
}

func TestTranscriptBudgets(t *testing.T) {
	r, backend := regressionRunner(t)
	s := r.transcripts
	s.free = func(string) (uint64, error) { return transcriptFreeMargin, nil }
	if _, err := s.WriteStart(TranscriptEntry{ExecID: "low"}); !errors.Is(err, errTranscriptCapacity) {
		t.Fatal(err)
	}
	s.free = func(string) (uint64, error) { return 10 << 30, nil }
	tx := executionTranscript{store: s, written: maxTranscriptJobBytes - 1}
	if err := tx.reserveOutput(2); !errors.Is(err, errTranscriptCapacity) {
		t.Fatal(err)
	}
	s.used = maxTranscriptStoreBytes
	if _, err := s.WriteStart(TranscriptEntry{ExecID: "full"}); !errors.Is(err, errTranscriptCapacity) {
		t.Fatal(err)
	}
	s.used = 0
	backend.startFn = func(_ config.ShellConfig, _ LaunchDirectory, _ string) (*StartedProcess, error) {
		s.mu.Lock()
		s.used = maxTranscriptStoreBytes - finishReserve
		s.mu.Unlock()
		return backend.makeSimpleProc(1, "out", "err", 0), nil
	}
	job, err := r.Exec(context.Background(), ExecRequest{Script: "test"}, ExecMeta{PrincipalID: "executor", ApprovalRequestID: "grant"})
	if !errors.Is(err, errTranscriptCapacity) || job.Status != "failed" || !job.OutputIncomplete || job.ExitCode == nil || *job.ExitCode != 0 {
		t.Fatalf("unexpected result %+v, %v", job, err)
	}
	tr, ok := s.Get(job.ID)
	if !ok || tr.Status != "failed" || tr.OutputError == "" || tr.ApprovalRequestID != "grant" || tr.PrincipalID != "executor" {
		t.Fatalf("missing failure record: %+v", tr)
	}
}

func TestHistoricalIndexAndActiveRetention(t *testing.T) {
	r, _ := regressionRunner(t)
	s := r.transcripts
	active, err := s.WriteStart(TranscriptEntry{ExecID: "live", Script: "long running"})
	if err != nil {
		t.Fatal(err)
	}
	defer active.WriteFinish(TranscriptEntry{ExecID: "live"})
	for i := range maxInMemoryTranscripts + 2 {
		id := fmt.Sprintf("job-%d", i)
		s.mu.Lock()
		_, err := s.appendLocked(TranscriptEntry{ExecID: id, Phase: "start", Script: "archived"}, active.file)
		if err == nil {
			_, err = s.appendLocked(TranscriptEntry{ExecID: id, Phase: "finish", TimedOut: true, KilledReason: "command_timeout"}, active.file)
		}
		s.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
	}
	if s.records["live"] == nil || s.records["job-0"] != nil {
		t.Fatal("unexpected cache eviction")
	}
	if j, ok := r.GetJob("job-0"); !ok || j.Status != "timed_out" {
		t.Fatalf("missing timeout: %+v", j)
	}
	reopened, err := OpenTranscriptStore(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	if tr, ok := reopened.Get("job-0"); !ok || tr.Script != "archived" || inferTranscriptStatus(tr) != "timed_out" {
		t.Fatalf("bad disk lookup: %+v", tr)
	}
}

func TestBackgroundTreeAndConfigSave(t *testing.T) {
	r, backend := regressionRunner(t)
	waiting, release := make(chan struct{}), make(chan struct{})
	finish := sync.OnceFunc(func() { close(release) })
	defer finish()
	backend.startFn = func(_ config.ShellConfig, _ LaunchDirectory, _ string) (*StartedProcess, error) {
		p := backend.makeSimpleProc(1, "tail", "", 0)
		p.WaitDescendants = func() error { close(waiting); <-release; return errors.New("child exited with code 9") }
		p.Kill = func() error { finish(); return nil }
		return p, nil
	}
	j, err := r.Exec(context.Background(), ExecRequest{Background: true, Script: "child"}, ExecMeta{})
	if err != nil {
		t.Fatal(err)
	}
	waitForShellSignal(t, waiting)
	cfg := r.Config()
	cfg.CommandTimeoutSeconds++
	if err := r.SaveConfig(cfg, func() error { t.Fatal("persisted while active"); return nil }); err == nil {
		t.Fatal("saved while running")
	}
	r.mu.RLock()
	done := r.bgProcs[j.ID].doneCh
	r.mu.RUnlock()
	finish()
	waitForShellSignal(t, done)
	got, _ := r.GetJob(j.ID)
	if got.Status != "failed" || *got.ExitCode != 0 || !strings.Contains(got.Error, "code 9") {
		t.Fatalf("child result lost: %+v", got)
	}
	if list := r.ListProcesses(); len(list) != 1 || list[0].StdoutTail != "" {
		t.Fatalf("process list contained output: %+v", list)
	}
	if list := r.ListJobs(false); len(list) != 1 || list[0].Stdout != "" || got.Stdout != "tail" {
		t.Fatalf("bad job list: %+v", list)
	}
}

func TestShortUTF8AndBase64(t *testing.T) {
	r, backend := regressionRunner(t)
	backend.startFn = func(_ config.ShellConfig, _ LaunchDirectory, _ string) (*StartedProcess, error) {
		return backend.makeSimpleProc(2, "🚀語", "", 0), nil
	}
	j, err := r.Exec(context.Background(), ExecRequest{Script: "utf8"}, ExecMeta{})
	if err != nil {
		t.Fatal(err)
	}
	for n := int64(1); n < 4; n++ {
		c, err := r.ReadJobOutput(j.ID, "stdout", 0, n, "utf-8")
		if err != nil || c.Data != "🚀" || c.NextOffset != 4 || c.EncodingLossy {
			t.Fatalf("%+v %v", c, err)
		}
		raw, err := r.ReadJobOutput(j.ID, "stdout", 0, n, "base64")
		if err != nil || raw.NextOffset != n {
			t.Fatalf("%+v %v", raw, err)
		}
		if len(trimIncompleteUTF8Suffix([]byte("🚀")[:n])) != 0 {
			t.Fatal("partial rune consumed")
		}
	}
}

func TestSubmissionCapacityStillRejectsExpiredReplay(t *testing.T) {
	r, _ := regressionRunner(t)
	for i := range maxSubmissionKeys {
		r.submissions[fmt.Sprint(i)] = &submission{accepted: true}
	}
	_, _, err := r.reserveLaunch(context.Background(), "new", submissionIdentity{}, "exec", 0)
	requireShellError(t, err, 429, "idempotency_capacity")
	_, _, err = r.reserveLaunch(context.Background(), "1", submissionIdentity{}, "exec", 0)
	requireShellError(t, err, 410, "idempotency_result_expired")
}

func TestWorkDirGenerationRoundTrip(t *testing.T) {
	cfg := config.DefaultShellConfig()
	cfg.MaxOutputBytes, cfg.MaxScriptBytes = 0, 0
	path := filepath.Join(t.TempDir(), "shell.json")
	if err := config.SaveShellConfigOverride(path, cfg); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.LoadShellConfigOverride(path, config.DefaultShellConfig())
	if err != nil || workDirGeneration(cfg) != workDirGeneration(loaded) {
		t.Fatalf("generation changed on reload: %v", err)
	}
}

func TestOlderThanSevenDaysIndexed(t *testing.T) {
	dir := t.TempDir()
	for i := range 9 {
		day := time.Now().UTC().AddDate(0, 0, -i)
		line, _ := json.Marshal(TranscriptEntry{Timestamp: day.Format(time.RFC3339Nano), ExecID: fmt.Sprint(i), Phase: "finish", Status: "failed"})
		if err := os.WriteFile(filepath.Join(dir, "transcript-"+day.Format("2006-01-02")+".jsonl"), append(line, '\n'), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s, err := OpenTranscriptStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Get("8"); !ok {
		t.Fatal("history unavailable")
	}
	s.PruneOld(5)
	if _, ok := s.Get("8"); ok {
		t.Fatal("pruned entry remained accessible")
	}
}

func TestRetryLoopReleasesOwnership(t *testing.T) {
	r, _ := regressionRunner(t)
	for range 5 {
		r.ensureRetryLoop()
		deadline := time.Now().Add(time.Second)
		for {
			r.mu.RLock()
			running := r.retryRunning
			r.mu.RUnlock()
			if !running {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("idle retry loop still running")
			}
			time.Sleep(time.Millisecond)
		}
	}
	r.Close()
	r.ensureRetryLoop()
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.retryRunning {
		t.Fatal("restarted after runner shutdown")
	}
}

func TestBackgroundDrainDeadlineIsAuditFailure(t *testing.T) {
	r, b := regressionRunner(t)
	reader, writer := io.Pipe()
	defer writer.Close()
	b.startFn = func(_ config.ShellConfig, _ LaunchDirectory, _ string) (*StartedProcess, error) {
		p := b.makeSimpleProc(1, "", "", 0)
		p.Stdout = reader
		return p, nil
	}
	j, err := r.Exec(context.Background(), ExecRequest{Background: true, Script: "drain"}, ExecMeta{})
	if err != nil {
		t.Fatal(err)
	}
	r.mu.RLock()
	done := r.bgProcs[j.ID].doneCh
	r.mu.RUnlock()
	waitForShellSignal(t, done)
	got, ok := r.GetJob(j.ID)
	if !ok || got.Status != "failed" || !got.OutputIncomplete || got.ExitCode == nil || *got.ExitCode != 0 {
		t.Fatalf("audit failure missing: %+v", got)
	}
}
