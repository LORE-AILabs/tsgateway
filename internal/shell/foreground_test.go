package shell

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LORE-AILabs/tsgateway/internal/config"
)

func TestForegroundOutputFinalization(t *testing.T) {
	for _, tc := range []struct {
		name            string
		writerStays     bool
		cancelAfterRoot bool
	}{
		{name: "normal"},
		{name: "descendant retains stdout", writerStays: true},
		{name: "watchdog remains active", writerStays: true, cancelAfterRoot: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.DefaultShellConfig()
			cfg.Enabled = true
			cfg.RunAsUser = `.\muse-shell`
			cfg.WorkingDir = t.TempDir()
			backend := newFakeBackend()
			transcriptDir := t.TempDir()
			r, err := NewRunner(cfg, transcriptDir, backend)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { r.Close() })

			const stdout, stderr = "output\n", "warning\n"
			outR, outW := io.Pipe()
			t.Cleanup(func() { _ = outW.Close() })
			treeFinalized := make(chan struct{})
			killCalled := make(chan struct{}, 1)
			backend.startFn = func(_ config.ShellConfig, _ LaunchDirectory, _ string) (*StartedProcess, error) {
				return &StartedProcess{
					PID:    1234,
					Stdout: outR,
					Stderr: io.NopCloser(strings.NewReader(stderr)),
					Wait: func() (int, error) {
						_, err := io.WriteString(outW, stdout)
						return 0, err
					},
					Kill: func() error {
						select {
						case killCalled <- struct{}{}:
						default:
						}
						return nil
					},
					Close: func() error {
						if !tc.writerStays {
							_ = outW.Close()
						}
						close(treeFinalized)
						return nil
					},
				}, nil
			}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			type execResult struct {
				job JobRecord
				err error
			}
			result := make(chan execResult, 1)
			go func() {
				job, err := r.Exec(ctx, ExecRequest{Script: "test output"}, ExecMeta{})
				result <- execResult{job, err}
			}()

			select {
			case <-treeFinalized:
			case <-time.After(5 * time.Second):
				t.Fatal("foreground finalization waited for output before closing the job tree")
			}
			if tc.cancelAfterRoot {
				cancel()
				select {
				case <-killCalled:
				case <-time.After(5 * time.Second):
					t.Fatal("watchdog was disarmed during output finalization")
				}
			}

			var job JobRecord
			select {
			case got := <-result:
				if (got.err != nil) != tc.writerStays {
					t.Fatal(got.err)
				}
				job = got.job
			case <-time.After(outputDrainTimeout + 2*time.Second):
				t.Fatal("foreground output finalization exceeded the drain deadline")
			}
			wantStatus := "completed"
			if tc.cancelAfterRoot {
				wantStatus = "killed"
			}
			if tc.writerStays {
				wantStatus = "failed"
			}
			if job.ExitCode == nil || *job.ExitCode != 0 || job.Status != wantStatus || job.FinishedAt == nil ||
				job.Stdout != stdout || job.Stderr != stderr ||
				job.StdoutTruncated || job.StderrTruncated || job.OutputIncomplete != tc.writerStays {
				t.Fatalf("unexpected result: %+v", job)
			}
			wantStdoutHash := fmt.Sprintf("%x", sha256.Sum256([]byte(stdout)))
			if tc.writerStays {
				wantStdoutHash = ""
			}
			if job.StdoutSHA256 != wantStdoutHash || job.StderrSHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(stderr))) {
				t.Fatalf("unexpected output hashes: %+v", job)
			}
			if execs, _ := r.ActiveCounts(); execs != 0 {
				t.Fatalf("foreground slot still occupied after return: %d", execs)
			}

			reopened, err := OpenTranscriptStore(transcriptDir)
			if err != nil {
				t.Fatal(err)
			}
			tr, ok := reopened.Get(job.ID)
			if !ok || !tr.Completed || tr.OutputIncomplete != tc.writerStays ||
				tr.Stdout != job.Stdout || tr.StdoutSHA256 != job.StdoutSHA256 {
				t.Fatalf("unexpected persisted transcript: %+v", tr)
			}
			for _, stream := range []struct{ name, want string }{
				{tr.StdoutFile, stdout}, {tr.StderrFile, stderr},
			} {
				raw, err := os.ReadFile(filepath.Join(transcriptDir, stream.name))
				if err != nil || string(raw) != stream.want {
					t.Fatalf("persisted stream %s: %q, %v", stream.name, raw, err)
				}
			}
		})
	}
}

func TestForegroundFinalizesWhileTerminationIsUnconfirmed(t *testing.T) {
	r, backend := regressionRunner(t)
	var allowConfirmation atomic.Bool
	defer allowConfirmation.Store(true)
	var attempts atomic.Int32
	backend.startFn = func(_ config.ShellConfig, _ LaunchDirectory, _ string) (*StartedProcess, error) {
		proc := backend.makeSimpleProc(1, "stdout", "stderr", 0)
		proc.Close = func() error {
			attempts.Add(1)
			if !allowConfirmation.Load() {
				return errors.New("injected Job Object confirmation failure")
			}
			return nil
		}
		return proc, nil
	}
	type execResult struct {
		job JobRecord
		err error
	}
	result := make(chan execResult, 1)
	go func() {
		job, err := r.Exec(context.Background(), ExecRequest{Script: "test"}, ExecMeta{})
		result <- execResult{job, err}
	}()
	var job JobRecord
	select {
	case got := <-result:
		if got.err != nil {
			t.Fatal(got.err)
		}
		job = got.job
	case <-time.After(outputDrainTimeout + 2*time.Second):
		t.Fatal("foreground was blocked by repeated Close errors")
	}
	if job.Status != "failed" || !job.OutputIncomplete || !job.TerminationUnconfirmed ||
		job.FinishedAt == nil || job.Stdout != "stdout" || job.Stderr != "stderr" ||
		!strings.Contains(job.Error, "injected Job Object") || attempts.Load() < 2 {
		t.Fatalf("unconfirmed finish: %+v, close attempts=%d", job, attempts.Load())
	}
	if state := r.StatusSnapshot(); state.ActiveExecCount != 0 || state.UnconfirmedStopCount != 1 ||
		len(state.RemainingJobIDs) != 1 || state.RemainingJobIDs[0] != job.ID {
		t.Fatalf("slot or termination tracking after finalization: %+v", state)
	}
	if res := r.StopJob(context.Background(), job.ID, "stop", 20*time.Millisecond); !res.Found || res.Terminated {
		t.Fatalf("stop lost the unconfirmed process: %+v", res)
	}
	if res := r.DisableAndKillAll("disable", 20*time.Millisecond); res.AllTerminated || res.RemainingExecs != 1 {
		t.Fatalf("disable lost the unconfirmed process: %+v", res)
	}
	store, err := OpenTranscriptStore(r.transcripts.dir)
	if err != nil {
		t.Fatal(err)
	}
	if tr, ok := store.Get(job.ID); !ok || !tr.Completed || !tr.OutputIncomplete || !tr.TerminationUnconfirmed || tr.Stdout != job.Stdout {
		t.Fatalf("persisted unconfirmed finish: %+v", tr)
	}
	r.mu.RLock()
	done := r.activeExecs[job.ID].doneCh
	r.mu.RUnlock()
	allowConfirmation.Store(true)
	waitForShellSignal(t, done)
	if state := r.StatusSnapshot(); state.UnconfirmedStopCount != 0 {
		t.Fatalf("recovered process is still tracked: %+v", state)
	}
}

func TestForegroundDeadlineWinsAtFinalization(t *testing.T) {
	r, _ := regressionRunner(t)
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	for i := 0; i < 40; i++ {
		job, err := r.Exec(ctx, ExecRequest{Script: "test exit zero"}, ExecMeta{})
		if err != nil || !job.TimedOut || job.Status != "timed_out" || job.KilledReason != "command_timeout" {
			t.Fatalf("deadline outcome lost: %+v, %v", job, err)
		}
	}
}

func TestForegroundCollectsStdinFailureAfterTreeTeardown(t *testing.T) {
	r, backend := regressionRunner(t)
	deliveryErr := errors.New("injected stdin delivery failure")
	backend.startFn = func(_ config.ShellConfig, _ LaunchDirectory, _ string) (*StartedProcess, error) {
		proc := backend.makeSimpleProc(1, "", "", 0)
		delivery := make(chan error, 1)
		proc.stdinDone = delivery
		proc.Close = func() error {
			delivery <- deliveryErr
			return nil
		}
		return proc, nil
	}
	job, err := r.Exec(context.Background(), ExecRequest{Script: "test"}, ExecMeta{})
	if err != nil || job.Status != "failed" || !strings.Contains(job.Error, deliveryErr.Error()) {
		t.Fatalf("stdin failure lost after root exit: %+v, %v", job, err)
	}
	tr, ok := r.Transcripts().Get(job.ID)
	if !ok || !tr.Completed || !strings.Contains(tr.Error, deliveryErr.Error()) {
		t.Fatalf("stdin failure missing from transcript: %+v", tr)
	}
}
