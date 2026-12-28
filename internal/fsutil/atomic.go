package fsutil

import (
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
)

// WriteFileAtomic writes data to a temporary file in the same directory, syncs it,
// and atomically replaces path. Private files are protected before receiving data.
func WriteFileAtomic(path string, data []byte, private bool) error {
	return writeFileAtomic(path, data, private, OpenPrivateFile)
}

func writeFileAtomic(path string, data []byte, private bool, openPrivate func(string, int) (*os.File, error)) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create parent dir: %w", err)
	}
	var tmp *os.File
	var err error
	if private {
		var suffix [16]byte
		if _, err := rand.Read(suffix[:]); err != nil {
			return fmt.Errorf("generate temp file name: %w", err)
		}
		name := filepath.Join(dir, fmt.Sprintf(".tg-tmp-%x", suffix))
		tmp, err = openPrivate(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY)
	} else {
		tmp, err = os.CreateTemp(dir, ".tg-tmp-*")
	}
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	defer func() {
		if tmp != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	if !private {
		if err := tmp.Chmod(0o644); err != nil {
			return fmt.Errorf("chmod temp file: %w", err)
		}
	}
	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	// Same-directory rename carries the already-protected file into place.
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replace target file: %w", err)
	}
	tmp = nil
	return nil
}
