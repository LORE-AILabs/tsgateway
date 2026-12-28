package selfrestart

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// DefaultGracePeriod is the short window after process creation during which Spawn
// monitors the successor for immediate/early exit (e.g. an older binary rejecting
// --wait-pid, missing runtime dependency, or startup crash) before reporting success.
const DefaultGracePeriod = 1 * time.Second

// SpawnConfig specifies how to launch the successor Gateway process.
type SpawnConfig struct {
	ExePath     string
	Args        []string
	ConsoleMode bool
	// GracePeriod overrides DefaultGracePeriod when > 0.
	GracePeriod time.Duration
}

// SpawnResult describes a newly launched successor process.
type SpawnResult struct {
	PID       int
	Breakaway bool
	// Cancel terminates the prepared successor process if the parent must abort
	// handoff before shutdown (for example, if writing/flushing HTTP 202 fails).
	Cancel func() error
}

func effectiveGracePeriod(d time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return DefaultGracePeriod
}

// CaptureExecutablePath resolves and cleans the current executable's canonical path.
// Call this ONCE at process startup so that if the binary on disk is later renamed
// (e.g. tsgateway.exe -> tsgateway.exe.old) and a new binary is placed
// at the original path, self-restart spawns the new binary at the canonical path.
func CaptureExecutablePath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	exe = strings.TrimSpace(exe)
	if exe == "" {
		return "", errors.New("empty executable path")
	}
	if abs, err := filepath.Abs(exe); err == nil {
		exe = abs
	}
	return filepath.Clean(exe), nil
}

// monitorSuccessor has a single owner for Wait, including cancellation
// after a failed delivery. A killed process normally returns *exec.ExitError.
func monitorSuccessor(cmd *exec.Cmd, grace time.Duration, breakaway bool) (SpawnResult, error) {
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	pid := cmd.Process.Pid
	select {
	case err := <-done:
		if err != nil {
			return SpawnResult{}, fmt.Errorf("successor process (pid=%d) exited during startup grace period (%s): %w", pid, grace, err)
		}
		return SpawnResult{}, fmt.Errorf("successor process (pid=%d) exited cleanly during startup grace period (%s)", pid, grace)
	case <-time.After(grace):
	}
	cancel := sync.OnceValue(func() error {
		return reapSuccessor(cmd.Process.Kill, done, time.Second)
	})
	return SpawnResult{PID: pid, Breakaway: breakaway, Cancel: cancel}, nil
}

// Retry once without making shutdown depend indefinitely on a waiting child.
func reapSuccessor(kill func() error, done <-chan error, interval time.Duration) error {
	var killErr error
	for range 2 {
		killErr = kill()
		select {
		case err := <-done:
			var exit *exec.ExitError
			if err != nil && !errors.As(err, &exit) {
				return errors.Join(killErr, fmt.Errorf("successor termination unconfirmed: %w", err))
			}
			return nil
		case <-time.After(interval):
		}
	}
	return errors.Join(killErr, errors.New("successor termination unconfirmed after retry"))
}
