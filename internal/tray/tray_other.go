//go:build !windows

package tray

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

func ShowMessageBox(title, text string, isError bool) {
	if isError {
		fmt.Fprintf(os.Stderr, "[%s] ERROR: %s\n", title, text)
	} else {
		fmt.Fprintf(os.Stdout, "[%s] %s\n", title, text)
	}
}

func AcquireSingleInstance() (func(), error) { return func() {}, nil }
func OpenShell(target string)                {}

type consoleTray struct {
	cb   Callbacks
	stop chan struct{}
}

func New(cb Callbacks) App {
	return &consoleTray{cb: cb, stop: make(chan struct{})}
}

func (c *consoleTray) Refresh() {}
func (c *consoleTray) Notify(title, msg string) {
	fmt.Fprintf(os.Stderr, "[%s] %s\n", title, msg)
}
func (c *consoleTray) Stop() {
	select {
	case <-c.stop:
	default:
		close(c.stop)
	}
}

func (c *consoleTray) Run() error {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	select {
	case <-sig:
	case <-c.stop:
	}
	if c.cb.OnShutdown != nil {
		c.cb.OnShutdown()
	}
	return nil
}
