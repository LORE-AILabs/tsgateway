//go:build !windows

package fsutil

import "os"

// IsLinkOrJunction reports whether path is a symbolic link.
// Returns (false, nil) if path does not exist.
func IsLinkOrJunction(path string) (bool, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	return fi.Mode()&os.ModeSymlink != 0, nil
}
