//go:build windows

package selfrestart

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modKernel32SelfRestart = syscall.NewLazyDLL("kernel32.dll")
	procIsProcessInJob     = modKernel32SelfRestart.NewProc("IsProcessInJob")
)

const (
	createBreakawayFromJob     = 0x01000000
	createNewProcessGroup      = 0x00000200
	detachedProcess            = 0x00000008
	winProcessQueryLimitedInfo = 0x1000
)

// Spawn launches the successor executable on Windows.
// It first attempts CREATE_BREAKAWAY_FROM_JOB so that if the parent process belongs
// to a Windows Job Object (such as one with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE),
// the successor is detached from the parent's Job and survives parent exit.
//
// If CREATE_BREAKAWAY_FROM_JOB is rejected with ERROR_ACCESS_DENIED, Spawn retries
// without breakaway and then verifies via kernel32 IsProcessInJob that the child is
// NOT a member of any Job Object. If Job membership cannot be proven safe (child is
// in a Job or IsProcessInJob fails), Spawn terminates the child and returns an error
// (fail-closed) so the current parent process stays alive.
//
// In both paths, Spawn watches the newly created child for a short grace period
// (DefaultGracePeriod) and fails if the child exits early.
func Spawn(cfg SpawnConfig) (SpawnResult, error) {
	if cfg.ExePath == "" {
		return SpawnResult{}, errors.New("executable path is empty")
	}
	fi, err := os.Stat(cfg.ExePath)
	if err != nil {
		return SpawnResult{}, fmt.Errorf("stat executable %q: %w", cfg.ExePath, err)
	}
	if fi.IsDir() {
		return SpawnResult{}, fmt.Errorf("executable path %q is a directory", cfg.ExePath)
	}

	// CREATE_NEW_PROCESS_GROUP isolates the successor from console control signals
	// directed at the exiting parent's process group during handoff.
	// Note (F10): on Windows, processes created with CREATE_NEW_PROCESS_GROUP can
	// start with Ctrl+C processing ignored. Console-mode Ctrl+C handling on the
	// successor requires runtime verification on Windows before altering creation
	// flags or calling SetConsoleCtrlHandler(NULL, FALSE).
	baseFlags := uint32(createNewProcessGroup)
	if !cfg.ConsoleMode {
		baseFlags |= detachedProcess
	}

	breakaway := true
	cmd, err := startWindowsProcess(cfg, baseFlags|createBreakawayFromJob)
	if err != nil {
		// Only fall back when breakaway itself is rejected by access denied.
		if !errors.Is(err, syscall.ERROR_ACCESS_DENIED) {
			return SpawnResult{}, err
		}
		var fallbackErr error
		cmd, fallbackErr = startWindowsProcess(cfg, baseFlags)
		if fallbackErr != nil {
			return SpawnResult{}, fmt.Errorf("spawn failed with breakaway (%v) and fallback (%w)", err, fallbackErr)
		}
		breakaway = false

		// Fail-closed (F3): verify the fallback child is NOT inside a Job Object
		// (which would inherit the parent's Job and risk termination on parent exit).
		if jobErr := verifyWindowsFallbackJobSafety(cmd.Process.Pid); jobErr != nil {
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			cleanupErr := reapSuccessor(cmd.Process.Kill, done, time.Second)
			return SpawnResult{}, errors.Join(fmt.Errorf("spawn breakaway denied (%v) and fallback unsafe: %w", err, jobErr), cleanupErr)
		}
	}

	return monitorSuccessor(cmd, effectiveGracePeriod(cfg.GracePeriod), breakaway)
}

func startWindowsProcess(cfg SpawnConfig, flags uint32) (*exec.Cmd, error) {
	// Pass a real, read-only process handle, never the current-process
	// pseudo-handle. The value in the environment alone grants no access.
	parent, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, true, uint32(os.Getpid()))
	if err != nil {
		return nil, fmt.Errorf("open restart parent handle: %w", err)
	}
	defer windows.CloseHandle(parent)
	cmd := exec.Command(cfg.ExePath, cfg.Args...)
	cmd.Env = append(os.Environ(), parentHandleEnv+"="+strconv.FormatUint(uint64(parent), 10))
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags:              flags,
		AdditionalInheritedHandles: []syscall.Handle{syscall.Handle(parent)},
		HideWindow:                 !cfg.ConsoleMode,
	}
	if cfg.ConsoleMode {
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return cmd, nil
}

func verifyWindowsFallbackJobSafety(pid int) error {
	h, err := syscall.OpenProcess(winProcessQueryLimitedInfo, false, uint32(pid))
	if err != nil {
		return fmt.Errorf("cannot verify Job Object membership for fallback pid=%d (OpenProcess failed): %w", pid, err)
	}
	defer syscall.CloseHandle(h)

	inJob, err := isProcessInAnyJob(h)
	if err != nil {
		return fmt.Errorf("cannot verify Job Object membership for fallback pid=%d (IsProcessInJob failed): %w", pid, err)
	}
	if inJob {
		return fmt.Errorf("fallback successor pid=%d belongs to a Windows Job Object; refusing restart without breakaway", pid)
	}
	return nil
}

func isProcessInAnyJob(h syscall.Handle) (bool, error) {
	var inJob uint32
	r1, _, err := procIsProcessInJob.Call(uintptr(h), 0, uintptr(unsafe.Pointer(&inJob)))
	if r1 == 0 {
		if err != nil && err != syscall.Errno(0) {
			return false, err
		}
		return false, errors.New("IsProcessInJob returned FALSE")
	}
	return inJob != 0, nil
}
