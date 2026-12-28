package shell

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LORE-AILabs/tsgateway/internal/config"
	"github.com/LORE-AILabs/tsgateway/internal/httputil"
)

func regressionRunner(t *testing.T) (*Runner, *fakeBackend) {
	t.Helper()
	cfg := config.DefaultShellConfig()
	cfg.Enabled = true
	cfg.RunAsUser = `.muse-shell`
	cfg.WorkingDir = t.TempDir()
	backend := newFakeBackend()
	r, err := NewRunner(cfg, t.TempDir(), backend)
	if err != nil {
		t.Fatal(err)
	}
	r.SetKillAllTimeout(250 * time.Millisecond)
	r.SetRetryInterval(10 * time.Millisecond)
	t.Cleanup(func() { r.Close() })
	return r, backend
}

func waitForShellSignal(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for shell lifecycle event")
	}
}

func requireShellError(t *testing.T, err error, status int, code string) {
	t.Helper()
	var apiErr *httputil.ApiError
	if !errors.As(err, &apiErr) || apiErr.Status != status || apiErr.Code != code {
		t.Fatalf("want %d %s, got %v", status, code, err)
	}
}

func TestBackgroundFinalizationIsAtomicWithReplayAndPruning(t *testing.T) {
	r, backend := regressionRunner(t)
	waitingToClose := make(chan struct{})
	releaseClose := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(releaseClose) })
	defer unblock()
	backend.startFn = func(_ config.ShellConfig, _ LaunchDirectory, _ string) (*StartedProcess, error) {
		proc := backend.makeSimpleProc(1, "finished output", "", 0)
		proc.Close = func() error {
			close(waitingToClose)
			<-releaseClose
			return nil
		}
		return proc, nil
	}
	req := ExecRequest{Script: "test", Background: true}
	meta := ExecMeta{IdempotencyKey: "background"}
	job, err := r.Exec(context.Background(), req, meta)
	if err != nil {
		t.Fatal(err)
	}
	waitForShellSignal(t, waitingToClose)

	func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		entry := r.bgProcs[job.ID]
		for i := 1; i < maxStoredJobs; i++ {
			r.storeJobLocked(&JobRecord{ID: "history-" + strconv.Itoa(i), Status: "completed"})
		}
		unblock()
		deadline := time.Now().Add(5 * time.Second)
		for {
			if tr, ok := r.transcripts.Get(job.ID); ok && tr.Completed {
				break
			}
			if !time.Now().Before(deadline) {
				t.Fatal("finish transcript was not written while publication was blocked")
			}
			time.Sleep(time.Millisecond)
		}
		deadline = time.Now().Add(50 * time.Millisecond)
		for i := 0; time.Now().Before(deadline); i++ {
			r.storeJobLocked(&JobRecord{ID: "prune-during-finish-" + strconv.Itoa(i), Status: "completed"})
			replay, err := r.replayLocked(meta.IdempotencyKey, r.submissions[meta.IdempotencyKey].identity)
			running, _, _, _ := entry.stopState()
			if err != nil || !replay.Replayed || replay.Status != "running" || !running {
				t.Fatalf("unpublished finish became prunable or visible: %+v, %v, running=%t", replay, err, running)
			}
			time.Sleep(time.Millisecond)
		}
	}()

	r.mu.RLock()
	done := r.bgProcs[job.ID].doneCh
	r.mu.RUnlock()
	waitForShellSignal(t, done)
	replay, err := r.Exec(context.Background(), req, meta)
	if err != nil || !replay.Replayed || replay.ID != job.ID || replay.Status != "completed" || replay.Stdout != "finished output" {
		t.Fatalf("terminal replay: %+v, %v", replay, err)
	}
	r.storeJob(&JobRecord{ID: "prune-after-finish", Status: "completed"})
	_, err = r.Exec(context.Background(), req, meta)
	requireShellError(t, err, http.StatusGone, "idempotency_result_expired")
}

func TestCanceledBackgroundStartupNeverReplaysAccepted(t *testing.T) {
	r, backend := regressionRunner(t)
	started, killing, releaseKill := make(chan struct{}), make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(releaseKill) })
	defer unblock()
	backend.startCtxFn = func(ctx context.Context, _ config.ShellConfig, _ LaunchDirectory, _ string) (*StartedProcess, error) {
		if atomic.LoadInt32(&backend.startCount) > 1 {
			return backend.makeSimpleProc(2, "", "", 0), nil
		}
		close(started)
		<-ctx.Done()
		proc, _ := backend.makeBlockingProc(1)
		kill := proc.Kill
		signal := sync.OnceFunc(func() { close(killing) })
		proc.Kill = func() error {
			signal()
			<-releaseKill
			return kill()
		}
		return proc, nil
	}
	req := ExecRequest{Script: "test", Background: true}
	meta := ExecMeta{IdempotencyKey: "retry-canceled"}
	original := make(chan error, 1)
	go func() {
		_, err := r.Exec(context.Background(), req, meta)
		original <- err
	}()
	waitForShellSignal(t, started)
	stopped := make(chan KillAllResult, 1)
	go func() { stopped <- r.KillAllDetailed("local_kill_all", 5*time.Second) }()
	waitForShellSignal(t, killing)
	retry, err := r.Exec(context.Background(), req, meta)
	requireShellError(t, err, http.StatusConflict, "idempotency_in_progress")
	if retry.ID != "" {
		t.Fatalf("canceled launch replayed an accepted job: %+v", retry)
	}
	unblock()
	requireShellError(t, <-original, http.StatusServiceUnavailable, "shell_disabled")
	if res := <-stopped; !res.AllTerminated || res.CanceledStarting != 1 || res.ConfirmedBg != 1 {
		t.Fatalf("canceled process was not tracked through termination: %+v", res)
	}
	retry, err = r.Exec(context.Background(), req, meta)
	if err != nil || retry.Replayed || retry.ID == "" || retry.PID != 2 {
		t.Fatalf("key was not available after canceled startup: %+v, %v", retry, err)
	}
}

func TestTransientSubmissionErrorsReleaseKey(t *testing.T) {
	r, backend := regressionRunner(t)
	req := ExecRequest{Script: "test", Background: true}
	meta := ExecMeta{IdempotencyKey: "retry-errors"}
	path := filepath.Join(r.transcripts.dir, r.transcripts.fileNameFor(time.Now()))
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	backend.startFn = func(_ config.ShellConfig, _ LaunchDirectory, _ string) (*StartedProcess, error) {
		if atomic.LoadInt32(&backend.startCount) == 1 {
			return nil, errors.New("injected launch error")
		}
		return backend.makeSimpleProc(2, "", "", 0), nil
	}
	_, err := r.Exec(context.Background(), req, meta)
	requireShellError(t, err, http.StatusInternalServerError, "transcript_unavailable")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	_, err = r.Exec(context.Background(), req, meta)
	requireShellError(t, err, http.StatusInternalServerError, "shell_launch_failed")
	job, err := r.Exec(context.Background(), req, meta)
	if err != nil || job.Replayed || job.PID != 2 {
		t.Fatalf("transient failure retained the key: %+v, %v", job, err)
	}
}

func TestEquivalentEffectiveRequestsReplay(t *testing.T) {
	for _, background := range []bool{false, true} {
		name := "foreground"
		if background {
			name = "background"
		}
		t.Run(name, func(t *testing.T) {
			r, backend := regressionRunner(t)
			meta := ExecMeta{IdempotencyKey: "same-effective-request"}
			if err := os.MkdirAll(filepath.Join(r.Config().WorkingDir, "nested", "sub"), 0o700); err != nil {
				t.Fatal(err)
			}
			first := ExecRequest{Script: "test", Label: "  name ", WorkingDir: "nested/sub", Background: background}
			retry := ExecRequest{Script: "test", Label: "name", WorkingDir: `nested\sub`, Background: background}
			retry.TimeoutSeconds = r.Config().EffectiveCommandTimeoutSeconds()
			if background {
				retry.Async = true
				retry.TimeoutSeconds = 9
			}
			job, err := r.Exec(context.Background(), first, meta)
			if err != nil {
				t.Fatal(err)
			}
			replay, err := r.Exec(context.Background(), retry, meta)
			if err != nil || !replay.Replayed || replay.ID != job.ID || atomic.LoadInt32(&backend.startCount) != 1 {
				t.Fatalf("equivalent request did not replay: %+v, %v", replay, err)
			}
			retry.Script = "different script"
			_, err = r.Exec(context.Background(), retry, meta)
			requireShellError(t, err, http.StatusConflict, "idempotency_conflict")
		})
	}
}

func TestFinishWriteFailureIsVisible(t *testing.T) {
	for _, background := range []bool{false, true} {
		name := "foreground"
		if background {
			name = "background"
		}
		t.Run(name, func(t *testing.T) {
			r, backend := regressionRunner(t)
			recordBlocked := make(chan error, 1)
			backend.startFn = func(_ config.ShellConfig, _ LaunchDirectory, _ string) (*StartedProcess, error) {
				// Replace the daily JSONL file after WriteStart has succeeded.
				path := filepath.Join(r.transcripts.dir, r.transcripts.fileNameFor(time.Now()))
				err := os.Rename(path, path+".saved")
				if err == nil {
					err = os.Mkdir(path, 0o700)
				}
				recordBlocked <- err
				return backend.makeSimpleProc(1, "collected", "", 0), err
			}
			req := ExecRequest{Script: "test", Background: background}
			meta := ExecMeta{IdempotencyKey: "finish-write-failure"}
			job, err := r.Exec(context.Background(), req, meta)
			if background {
				if err != nil {
					t.Fatal(err)
				}
			} else {
				requireShellError(t, err, http.StatusInternalServerError, "transcript_unavailable")
			}
			if err := <-recordBlocked; err != nil {
				t.Fatal(err)
			}
			if background {
				r.mu.RLock()
				done := r.bgProcs[job.ID].doneCh
				r.mu.RUnlock()
				waitForShellSignal(t, done)
				if proc, ok := r.GetProcess(job.ID); !ok || proc.Running || !proc.TranscriptIncomplete {
					t.Fatalf("background process lost the finish-write failure: %+v", proc)
				}
			} else if job.Status != "failed" || !job.TranscriptIncomplete {
				t.Fatalf("foreground response reported a clean result: %+v", job)
			}
			stored, ok := r.GetJob(job.ID)
			if !ok || stored.Status != "failed" || !stored.TranscriptIncomplete || stored.Stdout != "collected" {
				t.Fatalf("stored result: %+v", stored)
			}
			replay, err := r.Exec(context.Background(), req, meta)
			if err != nil || !replay.Replayed || !replay.TranscriptIncomplete || replay.Status != "failed" {
				t.Fatalf("replayed result: %+v, %v", replay, err)
			}
			tr, ok := r.transcripts.Get(job.ID)
			if !ok || tr.Completed || !tr.TranscriptIncomplete || tr.Stdout != "collected" || !strings.Contains(tr.Error, "failed to persist") {
				t.Fatalf("transcript status: %+v", tr)
			}
		})
	}
}

func TestReenableDoesNotDelayDisableDuringTranscriptStart(t *testing.T) {
	r, backend := regressionRunner(t)
	killed := make(chan struct{})
	backend.startFn = func(_ config.ShellConfig, _ LaunchDirectory, _ string) (*StartedProcess, error) {
		proc := backend.makeSimpleProc(1, "", "", 0)
		kill := sync.OnceFunc(func() { close(killed) })
		proc.Kill = func() error { kill(); return nil }
		proc.Wait = func() (int, error) { <-killed; return 1, nil }
		return proc, nil
	}
	if _, err := r.Exec(context.Background(), ExecRequest{Script: "existing", Background: true}, ExecMeta{}); err != nil {
		t.Fatal(err)
	}

	// Stall the next start inside appendLocked while it holds the store mutex.
	writing, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	block := sync.OnceFunc(func() {
		close(writing)
		<-release
	})
	r.transcripts.free = func(string) (uint64, error) {
		block()
		return 10 << 30, nil
	}
	epoch := r.AdmissionEpoch()
	started := make(chan error, 1)
	go func() {
		_, err := r.Exec(context.Background(), ExecRequest{Script: "starting"}, ExecMeta{})
		started <- err
	}()
	waitForShellSignal(t, writing)

	// The gateway serializes the admission commit and disable under shellStateMu.
	reenabled := make(chan error, 1)
	stopped := make(chan KillAllResult, 1)
	go func() {
		reenabled <- r.SetAdmittingIfCurrent(epoch)
		stopped <- r.DisableAndKillAll("remote_disable", 5*time.Second)
	}()
	select {
	case <-killed:
	case <-time.After(5 * time.Second):
		t.Fatal("disable did not request Job termination while transcript start was blocked")
	}
	if err := <-reenabled; err != nil {
		t.Fatal(err)
	}
	_, err := r.Exec(context.Background(), ExecRequest{Script: "after disable"}, ExecMeta{})
	requireShellError(t, err, http.StatusServiceUnavailable, "shell_disabled")
	unblock()
	requireShellError(t, <-started, http.StatusServiceUnavailable, "shell_disabled")
	if res := <-stopped; !res.AllTerminated || res.CanceledStarting != 1 || res.ConfirmedBg != 1 {
		t.Fatalf("unexpected disable result: %+v", res)
	}
}

func TestKillAllDoesNotIncludeLaterAdmissions(t *testing.T) {
	r, backend := regressionRunner(t)
	starting, canceled := make(chan struct{}), make(chan struct{})
	killing, releaseKill := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(releaseKill) })
	defer unblock()
	backend.startCtxFn = func(ctx context.Context, _ config.ShellConfig, _ LaunchDirectory, script string) (*StartedProcess, error) {
		switch script {
		case "existing":
			proc, _ := backend.makeBlockingProc(1)
			kill := proc.Kill
			signal := sync.OnceFunc(func() { close(killing) })
			proc.Kill = func() error {
				signal()
				<-releaseKill
				return kill()
			}
			return proc, nil
		case "starting":
			close(starting)
			<-ctx.Done()
			return nil, ctx.Err()
		default:
			proc, _ := backend.makeBlockingProc(2)
			return proc, nil
		}
	}
	submit := func(script string) (JobRecord, error) {
		return r.Exec(context.Background(), ExecRequest{Script: script, Background: true}, ExecMeta{})
	}
	if _, err := submit("existing"); err != nil {
		t.Fatal(err)
	}
	go func() {
		defer close(canceled)
		_, _ = submit("starting")
	}()
	waitForShellSignal(t, starting)
	stopped := make(chan KillAllResult, 1)
	go func() { stopped <- r.KillAllDetailed("local_kill_all", 5*time.Second) }()
	waitForShellSignal(t, killing)
	waitForShellSignal(t, canceled)
	later, err := submit("later")
	if err != nil {
		t.Fatal(err)
	}
	unblock()
	res := <-stopped
	if !res.AllTerminated || res.CanceledStarting != 1 || res.RequestedBg != 1 || res.ConfirmedBg != 1 {
		t.Fatalf("kill-all included a later admission: %+v", res)
	}
	if proc, ok := r.GetProcess(later.ID); !ok || !proc.Running || proc.Stopping {
		t.Fatalf("later process was affected by kill-all: %+v", proc)
	}
}

func TestInvalidOutputEncodingIsMarked(t *testing.T) {
	r, backend := regressionRunner(t)
	backend.startFn = func(_ config.ShellConfig, _ LaunchDirectory, _ string) (*StartedProcess, error) {
		return backend.makeSimpleProc(1, "invalid: \xff", "valid: �", 0), nil
	}
	job, err := r.Exec(context.Background(), ExecRequest{Script: "test"}, ExecMeta{})
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(job)
	if err != nil {
		t.Fatal(err)
	}
	var decoded JobRecord
	if err := json.Unmarshal(data, &decoded); err != nil || !decoded.OutputEncodingLossy || decoded.Stdout != "invalid: �" {
		t.Fatalf("JSON result: %+v, %v", decoded, err)
	}
	reloaded, err := OpenTranscriptStore(r.transcripts.dir)
	if err != nil {
		t.Fatal(err)
	}
	if tr, ok := reloaded.Get(job.ID); !ok || !tr.OutputEncodingLossy || tr.Stdout != decoded.Stdout || tr.StdoutSHA256 != job.StdoutSHA256 {
		t.Fatalf("transcript result: %+v", tr)
	}
}

func TestFailedLaunchRetainsSuspendedProcessUntilConfirmed(t *testing.T) {
	for _, background := range []bool{false, true} {
		t.Run("background="+strconv.FormatBool(background), func(t *testing.T) {
			r, backend := regressionRunner(t)
			var confirmed atomic.Bool
			retrying := make(chan struct{})
			firstAttempt := sync.OnceFunc(func() { close(retrying) })
			recovered := make(chan struct{})
			r.SetHooks(nil, func(string) { close(recovered) })
			backend.startFn = func(config.ShellConfig, LaunchDirectory, string) (*StartedProcess, error) {
				return &StartedProcess{PID: 1234, Close: func() error {
					if !confirmed.Load() {
						firstAttempt()
						return errors.New("termination unconfirmed")
					}
					return nil
				}}, errors.New("AssignProcessToJobObject failed")
			}
			job, err := r.Exec(context.Background(), ExecRequest{Script: "test", Background: background}, ExecMeta{})
			if background {
				requireShellError(t, err, http.StatusInternalServerError, "shell_launch_failed")
			} else if err != nil || job.Status != "failed" || !job.TerminationUnconfirmed {
				t.Fatalf("launch failure = %+v, %v", job, err)
			}
			st := r.StatusSnapshot()
			if st.UnconfirmedStopCount != 1 || !st.TerminationRetrying || len(st.RemainingJobIDs) != 1 {
				t.Fatalf("lost suspended process: %+v", st)
			}
			_, err = r.Exec(context.Background(), ExecRequest{Script: "blocked"}, ExecMeta{})
			requireShellError(t, err, http.StatusConflict, "shell_recovery_in_progress")
			stop := r.DisableAndKillAll("test", 30*time.Millisecond)
			if stop.AllTerminated || len(stop.RemainingJobIDs) != 1 || stop.RemainingJobIDs[0] != st.RemainingJobIDs[0] {
				t.Fatalf("stop = %+v", stop)
			}
			requireShellError(t, r.SetAdmitting(true), http.StatusConflict, "shell_recovery_in_progress")
			waitForShellSignal(t, retrying)
			confirmed.Store(true)
			waitForShellSignal(t, recovered)
			if r.StatusSnapshot().UnconfirmedStopCount != 0 || r.SetAdmitting(true) != nil {
				t.Fatal("expected retry and recovery")
			}
		})
	}
}
