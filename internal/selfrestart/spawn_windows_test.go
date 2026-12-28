//go:build windows

package selfrestart

import (
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// verifyJobRefusal reports whether err is Spawn's legitimate fail-closed
// refusal for an environment whose Job Object denies breakaway (e.g. a
// GitHub Actions Windows runner). The identification is strict; once the
// error carries the refusal shape, every supporting fact is verified and
// any inconsistency is a hard failure rather than a "not this error":
//
//   - the error is the composed F3 refusal (breakaway denied + fallback
//     unsafe because the fallback successor belongs to a Job Object);
//   - the refusal left no unconfirmed termination behind, i.e. Spawn's
//     Kill/Wait of the fallback child completed;
//   - this test process itself belongs to a Job Object;
//   - a fresh breakaway creation attempt is denied with
//     ERROR_ACCESS_DENIED in this environment;
//   - the fallback successor named in the error no longer exists.
//
// On success the refusal is judged a pass for the Spawn layer: the safety
// guard refused exactly as designed. The monitoring behavior the successor
// would have exercised is verified separately by
// TestMonitorSuccessorInJobWindows, which runs inside the same Job Object.
func verifyJobRefusal(t *testing.T, err error) bool {
	t.Helper()
	if err == nil {
		return false
	}
	msg := err.Error()
	if !strings.Contains(msg, "spawn breakaway denied") ||
		!strings.Contains(msg, "refusing restart without breakaway") {
		return false
	}
	if strings.Contains(msg, "termination unconfirmed") {
		t.Fatalf("job refusal left successor termination unconfirmed: %v", err)
	}

	self, openErr := syscall.OpenProcess(winProcessQueryLimitedInfo, false, uint32(os.Getpid()))
	if openErr != nil {
		t.Fatalf("open own process: %v", openErr)
	}
	inJob, jobErr := isProcessInAnyJob(self)
	_ = syscall.CloseHandle(self)
	if jobErr != nil {
		t.Fatalf("IsProcessInJob(self): %v", jobErr)
	}
	if !inJob {
		t.Fatalf("Spawn reported a job refusal but the test process is not in a Job Object: %v", err)
	}

	exe, exeErr := os.Executable()
	if exeErr != nil {
		t.Fatalf("os.Executable: %v", exeErr)
	}
	cmd, startErr := startWindowsProcess(SpawnConfig{
		ExePath: exe,
		Args:    []string{"-test.run=^TestSelfRestartHelperProcess$"},
	}, createNewProcessGroup|detachedProcess|createBreakawayFromJob)
	if startErr == nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("breakaway creation succeeded on re-attempt, so Spawn's job refusal is unexplained: %v", err)
	}
	if !errors.Is(startErr, syscall.ERROR_ACCESS_DENIED) {
		t.Fatalf("breakaway re-attempt failed with unexpected error %v (Spawn error: %v)", startErr, err)
	}

	assertProcessGone(t, parseFallbackPID(t, msg))
	return true
}

// parseFallbackPID extracts the fallback successor PID that Spawn's
// refusal message names ("fallback successor pid=%d belongs to ...").
func parseFallbackPID(t *testing.T, msg string) int {
	t.Helper()
	const marker = "fallback successor pid="
	i := strings.Index(msg, marker)
	if i < 0 {
		t.Fatalf("refusal error lacks a fallback pid: %q", msg)
	}
	rest := msg[i+len(marker):]
	j := 0
	for j < len(rest) && rest[j] >= '0' && rest[j] <= '9' {
		j++
	}
	pid, err := strconv.Atoi(rest[:j])
	if err != nil || pid <= 0 {
		t.Fatalf("cannot parse fallback pid from %q", msg)
	}
	return pid
}

// assertProcessGone fails the test unless pid refers to a process that has
// exited (or no longer exists at all): a refused Spawn must leave no
// successor behind.
func assertProcessGone(t *testing.T, pid int) {
	t.Helper()
	h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return
		}
		t.Fatalf("OpenProcess(fallback pid=%d): %v", pid, err)
	}
	defer windows.CloseHandle(h)
	ev, err := windows.WaitForSingleObject(h, 0)
	if err != nil {
		t.Fatalf("WaitForSingleObject(fallback pid=%d): %v", pid, err)
	}
	if ev != uint32(syscall.WAIT_OBJECT_0) {
		t.Fatalf("fallback successor pid=%d is still running after Spawn's refusal", pid)
	}
}

// TestMonitorSuccessorInJobWindows verifies the successor monitoring logic
// (early-exit detection, grace-period survival, Cancel, and — via the
// stay_alive helper — the inherited parent-handle handoff) independently
// of Spawn's breakaway/Job-safety decision. The child is started without
// breakaway, so it stays inside whatever Job Object the test process
// belongs to and monitoring can be exercised even where Spawn must refuse
// to hand off (e.g. a CI runner's job).
func TestMonitorSuccessorInJobWindows(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	helperArgs := []string{"-test.run=^TestSelfRestartHelperProcess$"}

	start := func(t *testing.T, mode string) *exec.Cmd {
		t.Helper()
		t.Setenv("GO_SELFRESTART_HELPER_MODE", mode)
		cmd, err := startWindowsProcess(SpawnConfig{ExePath: exe, Args: helperArgs},
			createNewProcessGroup|detachedProcess)
		if err != nil {
			t.Fatalf("start helper (%s): %v", mode, err)
		}
		return cmd
	}

	t.Run("detects early non-zero exit", func(t *testing.T) {
		cmd := start(t, "exit_error")
		_, err := monitorSuccessor(cmd, 3*time.Second, false)
		if err == nil {
			t.Fatal("expected monitorSuccessor to report the early non-zero exit")
		}
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || !strings.Contains(err.Error(), "exited during startup grace period") {
			t.Fatalf("expected early-exit detection with wrapped ExitError, got: %v", err)
		}
	})

	t.Run("detects early zero exit", func(t *testing.T) {
		cmd := start(t, "exit_zero")
		_, err := monitorSuccessor(cmd, 3*time.Second, false)
		if err == nil || !strings.Contains(err.Error(), "exited cleanly during startup grace period") {
			t.Fatalf("expected clean early-exit detection, got: %v", err)
		}
	})

	t.Run("survives grace period and Cancel terminates it", func(t *testing.T) {
		cmd := start(t, "stay_alive")
		res, err := monitorSuccessor(cmd, time.Second, false)
		if err != nil {
			t.Fatalf("expected monitorSuccessor to accept a successor that stays alive: %v", err)
		}
		if res.PID != cmd.Process.Pid || res.PID <= 0 {
			t.Fatalf("expected successor PID %d, got %d", cmd.Process.Pid, res.PID)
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
