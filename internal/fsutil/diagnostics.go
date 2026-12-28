package fsutil

import (
	"fmt"
	"os"
	"sync/atomic"
	"time"
)

// Keep diagnostics independent of both log writers to avoid recursive logging.
// Expose operation and time only, never paths, script content or credentials.
var storageFailure atomic.Pointer[string]

func RecordStorageFailure(operation string) {
	msg := time.Now().UTC().Format(time.RFC3339) + " " + operation
	storageFailure.Store(&msg)
}

func LastStorageFailure() string {
	if msg := storageFailure.Load(); msg != nil {
		return *msg
	}
	return ""
}

// RotateLog moves closed files from the oldest generation down.
func RotateLog(path string, backups int) error {
	for i := backups; i > 0; i-- {
		src := path
		if i > 1 {
			src = fmt.Sprintf("%s.%d", path, i-1)
		}
		if info, err := os.Lstat(src); os.IsNotExist(err) {
			continue
		} else if err != nil {
			return err
		} else if !info.Mode().IsRegular() {
			return fmt.Errorf("invalid log file: %s", src)
		}
		dst := fmt.Sprintf("%s.%d", path, i)
		if info, err := os.Lstat(dst); err == nil && !info.Mode().IsRegular() {
			return fmt.Errorf("invalid backup file: %s", dst)
		}
		if err := os.Remove(dst); err != nil && !os.IsNotExist(err) {
			return err
		}
		if err := os.Rename(src, dst); err != nil {
			return err
		}
	}
	return nil
}
