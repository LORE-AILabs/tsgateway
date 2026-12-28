//go:build windows

package selfrestart

import (
	"fmt"
	"os"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

const parentHandleEnv = "TSGATEWAY_RESTART_PARENT_HANDLE"

// WaitForProcessExit never reopens a PID. The inherited handle pins the
// original process object even if the parent has already exited.
func WaitForProcessExit(pid int, timeout time.Duration) error {
	raw := os.Getenv(parentHandleEnv)
	os.Unsetenv(parentHandleEnv)
	value, err := strconv.ParseUint(raw, 10, strconv.IntSize)
	if err != nil || value == 0 || pid <= 0 || pid == os.Getpid() || pid != os.Getppid() {
		return fmt.Errorf("invalid restart handoff for parent PID %d", pid)
	}
	h := windows.Handle(value)
	actual, err := windows.GetProcessId(h)
	if err != nil || int(actual) != pid {
		return fmt.Errorf("restart handle does not identify parent PID %d", pid)
	}
	defer windows.CloseHandle(h)
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ms := uint32(timeout.Milliseconds())
	if ms == 0 {
		ms = 1
	}
	ev, err := windows.WaitForSingleObject(h, ms)
	switch ev {
	case syscall.WAIT_OBJECT_0:
		return nil
	case syscall.WAIT_TIMEOUT:
		return fmt.Errorf("timed out after %s waiting for parent PID %d to exit", timeout, pid)
	default:
		if err != nil {
			return fmt.Errorf("WaitForSingleObject(%d): %w", pid, err)
		}
		return fmt.Errorf("WaitForSingleObject(%d) returned unexpected status 0x%x", pid, ev)
	}
}
