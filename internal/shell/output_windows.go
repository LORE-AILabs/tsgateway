//go:build windows

package shell

import (
	"errors"
	"io"
	"os"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var procPeekNamedPipe = modKernel32Shell.NewProc("PeekNamedPipe")

// outputPipe serializes access to the read handle and only reads buffered bytes.
// Close can interrupt a reader waiting for data even if a writer still owns its
// pipe handle.
type outputPipe struct {
	mu     sync.Mutex
	handle syscall.Handle
	closed chan struct{}
}

func newOutputPipe(handle syscall.Handle) *outputPipe {
	return &outputPipe{handle: handle, closed: make(chan struct{})}
}

func (p *outputPipe) Read(buf []byte) (int, error) {
	if len(buf) == 0 {
		return 0, nil
	}
	n, err := p.readAvailable(buf)
	if n != 0 || err != nil {
		return n, err
	}

	delay := 10 * time.Millisecond
	ticker := time.NewTimer(delay)
	defer ticker.Stop()
	for {
		select {
		case <-p.closed:
			return 0, os.ErrClosed
		case <-ticker.C:
			delay = min(160*time.Millisecond, delay*2)
			ticker.Reset(delay)
			n, err := p.readAvailable(buf)
			if n != 0 || err != nil {
				return n, err
			}
		}
	}
}

func (p *outputPipe) readAvailable(buf []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.handle == 0 {
		return 0, os.ErrClosed
	}

	var available uint32
	ok, _, err := procPeekNamedPipe.Call(
		uintptr(p.handle), 0, 0, 0, uintptr(unsafe.Pointer(&available)), 0,
	)
	if ok == 0 {
		if errors.Is(err, syscall.ERROR_BROKEN_PIPE) {
			return 0, io.EOF
		}
		return 0, formatWin32Error("PeekNamedPipe", err)
	}
	if available == 0 {
		return 0, nil
	}

	var n uint32
	err = syscall.ReadFile(p.handle, buf[:min(len(buf), int(available))], &n, nil)
	if errors.Is(err, syscall.ERROR_BROKEN_PIPE) {
		err = io.EOF
	}
	return int(n), err
}

func (p *outputPipe) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.handle == 0 {
		return os.ErrClosed
	}
	err := syscall.CloseHandle(p.handle)
	p.handle = 0
	close(p.closed)
	return err
}
