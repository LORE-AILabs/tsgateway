//go:build !windows

package selfrestart

import (
	"fmt"
	"os"
	"syscall"
	"time"
)

// WaitForProcessExit checks the private pipe before watching for reparenting.
// A reused PID cannot become the caller's parent by PID reuse alone.
func WaitForProcessExit(pid int, timeout time.Duration) error {
	const fd = 3
	var info syscall.Stat_t
	if pid <= 0 || pid == os.Getpid() || pid != os.Getppid() ||
		syscall.Fstat(fd, &info) != nil || info.Mode&syscall.S_IFMT != syscall.S_IFIFO ||
		syscall.SetNonblock(fd, true) != nil {
		return fmt.Errorf("invalid restart handoff for parent PID %d", pid)
	}
	var buf [64]byte
	n, err := syscall.Read(fd, buf[:])
	syscall.Close(fd)
	if err != nil || string(buf[:n]) != fmt.Sprintf("tsgateway-restart:%d", pid) {
		return fmt.Errorf("invalid restart pipe for parent PID %d", pid)
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	deadline := time.Now().Add(timeout)
	for os.Getppid() == pid {
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out after %s waiting for parent PID %d to exit", timeout, pid)
		}
		time.Sleep(50 * time.Millisecond)
	}
	return nil
}
