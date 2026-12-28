//go:build !windows

package selfrestart

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

// Spawn launches the successor executable in a new session (Setsid) so it survives
// parent exit and process-group signals, then watches for early exit during a short
// grace period before reporting success.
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

	// Only the successor inherits this read end as fd 3.
	reader, writer, err := os.Pipe()
	if err != nil {
		return SpawnResult{}, err
	}
	defer reader.Close()
	_, err = fmt.Fprintf(writer, "tsgateway-restart:%d", os.Getpid())
	writer.Close()
	if err != nil {
		return SpawnResult{}, err
	}
	cmd := exec.Command(cfg.ExePath, cfg.Args...)
	cmd.ExtraFiles = []*os.File{reader}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid: true,
	}
	if cfg.ConsoleMode {
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
	}
	if err := cmd.Start(); err != nil {
		return SpawnResult{}, err
	}

	return monitorSuccessor(cmd, effectiveGracePeriod(cfg.GracePeriod), true)
}
