package fsutil

import (
	"errors"
	"io"
	"os"
	"path/filepath"
)

// OpenPrivateFile opens a regular file with owner-only access (also allowing SYSTEM on Windows).
// Supported modes are read-only, exclusive creation, and create-or-append.
func OpenPrivateFile(path string, flag int) (*os.File, error) {
	return openPrivateFile(path, flag, restrictToOwner)
}

func openPrivateFile(path string, flag int, protect func(*os.File, bool) error) (*os.File, error) {
	switch flag {
	case os.O_RDONLY, os.O_CREATE | os.O_EXCL | os.O_WRONLY, os.O_CREATE | os.O_APPEND | os.O_WRONLY:
	default:
		return nil, &os.PathError{Op: "open private file", Path: path, Err: os.ErrInvalid}
	}
	if err := rejectLink(filepath.Dir(path)); err != nil {
		return nil, err
	}
	if err := rejectLink(path); err != nil {
		return nil, err
	}
	f, err := openPrivateFileHandle(path, flag)
	if err != nil {
		return nil, err
	}
	if err := protect(f, false); err != nil {
		_ = f.Close()
		if flag&os.O_EXCL != 0 {
			_ = os.Remove(path)
		}
		return nil, &os.PathError{Op: "protect private file", Path: path, Err: err}
	}
	return f, nil
}

// ReadPrivateFile protects the file before reading it.
func ReadPrivateFile(path string) ([]byte, error) {
	f, err := OpenPrivateFile(path, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

func rejectLink(path string) error {
	link, err := IsLinkOrJunction(path)
	if err != nil {
		return err
	}
	if link {
		return &os.PathError{Op: "verify private path", Path: path, Err: errors.New("symbolic link or reparse point")}
	}
	return nil
}

// OnPrivateDirWarning reports a protection failure when an existing directory's
// Windows DACL passes the read-back check. Set it before concurrent use of fsutil.
var OnPrivateDirWarning func(dir string, err error)

// VerifyPrivateDir checks an existing Windows directory's owner and DACL
// without changing them. Other platforms have no Windows security descriptor.
func VerifyPrivateDir(dir string) error {
	if verify := verifyPrivateDirDACL; verify != nil {
		return verify(dir)
	}
	return nil
}

// EnsurePrivateDir ensures dir exists and restricts permissions to the current owner
// (also allowing SYSTEM on Windows). An existing Windows directory can retain its
// DACL if protection fails and the owner and DACL pass verification.
func EnsurePrivateDir(dir string) error {
	return ensurePrivateDir(dir, protectPrivateDir, verifyPrivateDirDACL)
}

func ensurePrivateDir(dir string, protect, verify func(string) error) error {
	if dir == "" {
		return &os.PathError{Op: "create private directory", Path: dir, Err: os.ErrInvalid}
	}
	dir = filepath.Clean(dir)
	if err := rejectLink(dir); err != nil {
		return err
	}
	_, err := os.Lstat(dir)
	existed := err == nil
	if os.IsNotExist(err) {
		if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
			return err
		}
		// Mkdir reports whether we created the final directory or another caller did.
		err = os.Mkdir(dir, 0o700)
		existed = os.IsExist(err)
	}
	if err != nil && !existed {
		return err
	}
	// Replacing a permissive DACL cannot establish the integrity of existing state.
	if existed && verify != nil {
		if err := verify(dir); err != nil {
			return &os.PathError{Op: "check existing directory owner and DACL", Path: dir, Err: err}
		}
	}
	var protectionErr error
	if err := protect(dir); err != nil {
		protectionErr = &os.PathError{Op: "protect private directory", Path: dir, Err: err}
		if !existed || verify == nil {
			return protectionErr
		}
	}
	// Setting the DACL does not change the owner, even on success.
	if verify != nil {
		if err := verify(dir); err != nil {
			return errors.Join(protectionErr, &os.PathError{Op: "verify directory owner and DACL", Path: dir, Err: err})
		}
	}
	if protectionErr != nil {
		if warn := OnPrivateDirWarning; warn != nil {
			warn(dir, protectionErr)
		}
	}
	return nil
}

func protectPrivateDir(dir string) error {
	f, err := openPrivateDirHandle(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return restrictToOwner(f, true)
}
