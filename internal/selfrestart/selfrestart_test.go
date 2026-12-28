package selfrestart

import (
	"errors"
	"flag"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestBuildChildArgs(t *testing.T) {
	cases := []struct {
		name      string
		orig      []string
		parentPID int
		want      []string
	}{
		{
			name:      "tray mode (no args)",
			orig:      nil,
			parentPID: 1234,
			want:      []string{"--wait-pid", "1234"},
		},
		{
			name:      "console mode preserved",
			orig:      []string{"--console"},
			parentPID: 4321,
			want:      []string{"--console", "--wait-pid", "4321"},
		},
		{
			name:      "repeated restart strips previous wait-pid separate value",
			orig:      []string{"--console", "--wait-pid", "1111"},
			parentPID: 2222,
			want:      []string{"--console", "--wait-pid", "2222"},
		},
		{
			name:      "repeated restart strips previous wait-pid equals form",
			orig:      []string{"-wait-pid=1111", "-console"},
			parentPID: 3333,
			want:      []string{"-console", "--wait-pid", "3333"},
		},
		{
			name:      "strips one-shot maintenance flags",
			orig:      []string{"--console", "--init-token", "--token-path", "--version", "--release-job", "abc", "--release-service=foo"},
			parentPID: 5555,
			want:      []string{"--console", "--wait-pid", "5555"},
		},
		{
			name:      "dangling wait-pid at end does not panic",
			orig:      []string{"--console", "--wait-pid"},
			parentPID: 6666,
			want:      []string{"--console", "--wait-pid", "6666"},
		},
		{
			name:      "preserves args after double-dash terminator",
			orig:      []string{"--wait-pid=10", "--", "--wait-pid", "99"},
			parentPID: 7777,
			want:      []string{"--wait-pid", "7777", "--", "--wait-pid", "99"},
		},
		{
			name:      "inserts wait-pid before first positional arg and preserves transient flags in tail",
			orig:      []string{"--console", "--wait-pid", "111", "stray-positional", "--wait-pid", "999", "--release-job", "abc"},
			parentPID: 8888,
			want:      []string{"--console", "--wait-pid", "8888", "stray-positional", "--wait-pid", "999", "--release-job", "abc"},
		},
		{
			name:      "leading positional arg puts wait-pid first and keeps tail intact",
			orig:      []string{"pos0", "--init-token", "pos1"},
			parentPID: 9999,
			want:      []string{"--wait-pid", "9999", "pos0", "--init-token", "pos1"},
		},
		{
			name:      "bare dash is positional argument",
			orig:      []string{"--console", "-", "--version"},
			parentPID: 1212,
			want:      []string{"--console", "--wait-pid", "1212", "-", "--version"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := BuildChildArgs(tc.orig, tc.parentPID)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("BuildChildArgs(%v, %d) = %v, want %v", tc.orig, tc.parentPID, got, tc.want)
			}
		})
	}
}

func TestBuildChildArgsParsedByFlagSet(t *testing.T) {
	cases := []struct {
		name        string
		orig        []string
		parentPID   int
		wantConsole bool
		wantTail    []string
	}{
		{
			name:        "console flag plus positional tail with transient-looking args",
			orig:        []string{"--console", "--wait-pid=123", "positional-arg", "--wait-pid", "999", "--release-job", "keep-in-tail"},
			parentPID:   54321,
			wantConsole: true,
			wantTail:    []string{"positional-arg", "--wait-pid", "999", "--release-job", "keep-in-tail"},
		},
		{
			name:        "positional arg first without flags",
			orig:        []string{"first-pos", "--console", "--version"},
			parentPID:   65432,
			wantConsole: false,
			wantTail:    []string{"first-pos", "--console", "--version"},
		},
		{
			name:        "double-dash terminator preserves tail after terminator",
			orig:        []string{"--console", "--init-token", "--", "--wait-pid", "77", "tail-item"},
			parentPID:   76543,
			wantConsole: true,
			wantTail:    []string{"--wait-pid", "77", "tail-item"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			childArgs := BuildChildArgs(tc.orig, tc.parentPID)

			fs := flag.NewFlagSet("tsgateway", flag.ContinueOnError)
			fs.SetOutput(io.Discard)
			console := fs.Bool("console", false, "")
			initTok := fs.Bool("init-token", false, "")
			tokenPath := fs.Bool("token-path", false, "")
			releaseJob := fs.String("release-job", "", "")
			releaseSvc := fs.String("release-service", "", "")
			showVer := fs.Bool("version", false, "")
			waitPID := fs.Int(WaitPIDFlag, 0, "")

			if err := fs.Parse(childArgs); err != nil {
				t.Fatalf("FlagSet.Parse(%v) failed: %v", childArgs, err)
			}
			if *waitPID != tc.parentPID {
				t.Fatalf("parsed wait-pid = %d, want %d (childArgs=%v)", *waitPID, tc.parentPID, childArgs)
			}
			if *console != tc.wantConsole {
				t.Fatalf("parsed console = %v, want %v", *console, tc.wantConsole)
			}
			if *initTok || *tokenPath || *showVer || *releaseJob != "" || *releaseSvc != "" {
				t.Fatalf("transient flags must not be active in successor: init=%v tokenPath=%v ver=%v job=%q svc=%q",
					*initTok, *tokenPath, *showVer, *releaseJob, *releaseSvc)
			}
			if !slices.Equal(fs.Args(), tc.wantTail) {
				t.Fatalf("parsed positional tail = %v, want %v", fs.Args(), tc.wantTail)
			}
		})
	}
}

func TestCaptureExecutablePath(t *testing.T) {
	exe, err := CaptureExecutablePath()
	if err != nil {
		t.Fatalf("CaptureExecutablePath: %v", err)
	}
	if exe == "" || !filepath.IsAbs(exe) {
		t.Fatalf("expected absolute executable path, got %q", exe)
	}
}

func TestHandoffRejectsPIDAlone(t *testing.T) {
	for _, pid := range []int{0, -1, os.Getpid(), 99999999, os.Getppid()} {
		err := WaitForProcessExit(pid, 10*time.Millisecond)
		if err == nil || strings.Contains(err.Error(), "timed out") {
			t.Fatalf("accepted unverified PID %d: %v", pid, err)
		}
	}
}

func TestReapSuccessorRetriesAndReportsFailure(t *testing.T) {
	done := make(chan error, 1)
	failure := errors.New("kill failed")
	calls := 0
	kill := func() error { calls++; return failure }
	if err := reapSuccessor(kill, done, time.Millisecond); !errors.Is(err, failure) || calls != 2 {
		t.Fatalf("unconfirmed cancellation: calls=%d err=%v", calls, err)
	}
	done <- errors.New("wait failed")
	if err := reapSuccessor(kill, done, time.Second); err == nil || !strings.Contains(err.Error(), "wait failed") {
		t.Fatalf("lost wait failure: %v", err)
	}
}

func TestSpawnValidationErrors(t *testing.T) {
	if _, err := Spawn(SpawnConfig{ExePath: ""}); err == nil {
		t.Fatal("empty exe path must fail")
	}
	if _, err := Spawn(SpawnConfig{ExePath: filepath.Join(t.TempDir(), "does-not-exist-binary")}); err == nil {
		t.Fatal("non-existent exe path must fail")
	}
	if _, err := Spawn(SpawnConfig{ExePath: t.TempDir()}); err == nil {
		t.Fatal("directory exe path must fail")
	}
}

// TestSelfRestartHelperProcess is invoked as a subprocess by TestSpawnGracePeriodEarlyExitDetection.
func TestSelfRestartHelperProcess(t *testing.T) {
	mode := os.Getenv("GO_SELFRESTART_HELPER_MODE")
	switch mode {
	case "":
		return
	case "exit_error":
		os.Exit(2)
	case "exit_zero":
		os.Exit(0)
	case "stay_alive":
		// A verified handoff must wait for the live parent, not reject
		// the inherited handle/pipe or treat it as already exited.
		err := WaitForProcessExit(os.Getppid(), 10*time.Millisecond)
		if err == nil || !strings.Contains(err.Error(), "timed out") {
			os.Exit(4)
		}
		time.Sleep(10 * time.Second)
		os.Exit(0)
	default:
		os.Exit(3)
	}
}

func TestSpawnGracePeriodEarlyExitDetection(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	helperArgs := []string{"-test.run=^TestSelfRestartHelperProcess$"}

	// Spawn-level outcomes are judged strictly. A genuine early-exit error
	// must carry the monitoring evidence (grace-period message and, for a
	// non-zero exit, the wrapped *exec.ExitError). The only other acceptable
	// failure is Spawn's fail-closed Job Object refusal, which
	// verifyJobRefusal identifies rigorously (environment proof, confirmed
	// Kill/Wait, no surviving successor); in that environment the successor
	// never starts, so early-exit detection itself is verified separately
	// by the monitorSuccessor tests, which run inside the same Job Object.
	// Any other error fails the subtest: a bare err != nil is not a pass.

	t.Run("detects early non-zero exit", func(t *testing.T) {
		t.Setenv("GO_SELFRESTART_HELPER_MODE", "exit_error")
		_, err := Spawn(SpawnConfig{
			ExePath:     exe,
			Args:        helperArgs,
			GracePeriod: 3 * time.Second,
		})
		if err == nil {
			t.Fatal("expected Spawn to fail when successor exits early with non-zero status")
		}
		if verifyJobRefusal(t, err) {
			return
		}
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || !strings.Contains(err.Error(), "exited during startup grace period") {
			t.Fatalf("expected early-exit detection with wrapped ExitError, got: %v", err)
		}
	})

	t.Run("detects early zero exit", func(t *testing.T) {
		t.Setenv("GO_SELFRESTART_HELPER_MODE", "exit_zero")
		_, err := Spawn(SpawnConfig{
			ExePath:     exe,
			Args:        helperArgs,
			GracePeriod: 3 * time.Second,
		})
		if err == nil {
			t.Fatal("expected Spawn to fail when successor exits early with status 0")
		}
		if verifyJobRefusal(t, err) {
			return
		}
		if !strings.Contains(err.Error(), "exited cleanly during startup grace period") {
			t.Fatalf("expected clean early-exit detection, got: %v", err)
		}
	})

	t.Run("succeeds when child survives grace period and Cancel terminates it", func(t *testing.T) {
		t.Setenv("GO_SELFRESTART_HELPER_MODE", "stay_alive")
		res, err := Spawn(SpawnConfig{
			ExePath:     exe,
			Args:        helperArgs,
			GracePeriod: time.Second,
		})
		if err != nil {
			if verifyJobRefusal(t, err) {
				if res.PID != 0 || res.Cancel != nil {
					t.Fatalf("job refusal must not yield a successor result: %+v", res)
				}
				return
			}
			t.Fatalf("expected Spawn to succeed when successor stays alive past grace period: %v", err)
		}
		if res.PID <= 0 {
			t.Fatalf("expected positive child PID, got %d", res.PID)
		}
		if res.Cancel == nil {
			t.Fatal("expected non-nil Cancel callback")
		}
		if err := res.Cancel(); err != nil {
			t.Fatalf("Cancel() returned error: %v", err)
		}
		if err := res.Cancel(); err != nil {
			t.Fatalf("repeated cancellation: %v", err)
		}
	})
}
