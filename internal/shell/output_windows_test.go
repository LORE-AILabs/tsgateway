//go:build windows

package shell

import (
	"errors"
	"io"
	"os"
	"syscall"
	"testing"
	"time"
)

func TestWindowsOutputPipeCloseWithOpenWriter(t *testing.T) {
	var read, write syscall.Handle
	if err := syscall.CreatePipe(&read, &write, nil, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.CloseHandle(write) })
	pipe := newOutputPipe(read)
	t.Cleanup(func() { _ = pipe.Close() })

	var written uint32
	if err := syscall.WriteFile(write, []byte("output"), &written, nil); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, written)
	if _, err := io.ReadFull(pipe, buf); err != nil || string(buf) != "output" {
		t.Fatalf("read %q: %v", buf, err)
	}

	result := make(chan error, 1)
	go func() {
		_, err := pipe.Read(buf)
		result <- err
	}()
	select {
	case err := <-result:
		t.Fatalf("empty pipe with an open writer returned: %v", err)
	case <-time.After(25 * time.Millisecond):
	}

	if err := pipe.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if !errors.Is(err, os.ErrClosed) {
			t.Fatalf("expected closed pipe error, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("closing the read end did not unblock the reader")
	}
}
