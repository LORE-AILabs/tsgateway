package fsutil

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteFileAtomicPropagatesProtectionFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "token")
	if err := os.WriteFile(path, []byte("existing token"), 0o600); err != nil {
		t.Fatal(err)
	}
	protectionErr := errors.New("cannot apply owner protection")
	called := false
	open := func(path string, flag int) (*os.File, error) {
		return openPrivateFile(path, flag, func(f *os.File, directory bool) error {
			called = true
			info, err := f.Stat()
			if err != nil {
				t.Fatal(err)
			}
			if directory || info.Size() != 0 {
				t.Fatalf("protection must run on an empty file, got directory=%t size=%d", directory, info.Size())
			}
			return protectionErr
		})
	}
	if err := writeFileAtomic(path, []byte("replacement token"), true, open); !errors.Is(err, protectionErr) || !called {
		t.Fatalf("write error = %v, protection called = %t", err, called)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "existing token" {
		t.Fatalf("existing file changed: %q, %v", got, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("temporary file cleanup: %v, %v", entries, err)
	}
}

func TestOpenPrivateAppendPropagatesProtectionFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "transcript")
	if err := os.WriteFile(path, []byte("previous record\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	protectionErr := errors.New("cannot apply owner protection")
	f, err := openPrivateFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, func(*os.File, bool) error {
		return protectionErr
	})
	if f != nil {
		_ = f.Close()
		t.Fatal("returned a handle after protection failed")
	}
	if !errors.Is(err, protectionErr) {
		t.Fatalf("open error = %v, want %v", err, protectionErr)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "previous record\n" {
		t.Fatalf("existing transcript changed: %q, %v", got, err)
	}
}
