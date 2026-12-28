//go:build !windows

package fsutil

import (
	"fmt"
	"os"
)

// Directory security descriptors are checked only on Windows.
var verifyPrivateDirDACL func(string) error

func openPrivateFileHandle(path string, flag int) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if err == nil && !info.Mode().IsRegular() {
		return nil, &os.PathError{Op: "open private file", Path: path, Err: fmt.Errorf("not a regular file")}
	}
	return openVerified(path, flag, false)
}

func openPrivateDirHandle(path string) (*os.File, error) {
	return openVerified(path, os.O_RDONLY, true)
}

func openVerified(path string, flag int, directory bool) (*os.File, error) {
	f, err := os.OpenFile(path, flag, 0o600)
	if err != nil {
		return nil, err
	}
	err = verifyOpenFile(f, path, directory)
	if err != nil {
		_ = f.Close()
		return nil, &os.PathError{Op: "verify opened path", Path: path, Err: err}
	}
	return f, nil
}

func verifyOpenFile(f *os.File, path string, directory bool) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	entry, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !os.SameFile(info, entry) || (directory && !info.IsDir()) || (!directory && !info.Mode().IsRegular()) {
		return fmt.Errorf("path does not name the opened regular file or directory")
	}
	return nil
}

func restrictToOwner(f *os.File, directory bool) error {
	if directory {
		return f.Chmod(0o700)
	}
	return f.Chmod(0o600)
}
