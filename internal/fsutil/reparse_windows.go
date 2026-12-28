//go:build windows

package fsutil

import (
	"os"
	"syscall"
)

// IsLinkOrJunction reports whether path is an NTFS symlink, directory junction, or other reparse point.
// Returns (false, nil) if path does not exist.
func IsLinkOrJunction(path string) (bool, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return true, nil
	}
	if data, ok := fi.Sys().(*syscall.Win32FileAttributeData); ok {
		if data.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return true, nil
		}
	}
	return false, nil
}
