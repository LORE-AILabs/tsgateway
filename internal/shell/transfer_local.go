package shell

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/LORE-AILabs/tsgateway/internal/fsutil"
	"github.com/LORE-AILabs/tsgateway/internal/httputil"
)

// localTransferRoot implements symlink-safe, root-confined file operations on
// POSIX systems and in unit tests using mock backends.
type localTransferRoot struct {
	root     string
	verified os.FileInfo
}

func openLocalTransferRoot(rootDir, protectedStateDir string) (*localTransferRoot, error) {
	if strings.TrimSpace(rootDir) == "" {
		return nil, httputil.NewError(http.StatusServiceUnavailable, "shell_workdir_unavailable", "working directory is not configured.")
	}
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, httputil.NewError(http.StatusServiceUnavailable, "shell_workdir_unavailable", "working directory cannot be resolved.")
	}
	info, err := os.Lstat(absRoot)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, httputil.NewError(http.StatusServiceUnavailable, "shell_workdir_unavailable", "working directory is unavailable or invalid.")
	}
	if link, err := fsutil.IsLinkOrJunction(absRoot); err != nil || link {
		return nil, httputil.NewError(http.StatusServiceUnavailable, "shell_workdir_unavailable", "working directory must not be a link or junction.")
	}
	canonRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, httputil.NewError(http.StatusServiceUnavailable, "shell_workdir_unavailable", "working directory cannot be canonicalized.")
	}
	if pathsOverlap(canonRoot, protectedStateDir) {
		return nil, httputil.NewError(http.StatusServiceUnavailable, "shell_workdir_unavailable", "working directory must not overlap gateway state directory.")
	}
	return &localTransferRoot{root: canonRoot}, nil
}

func (l *localTransferRoot) Close() {}

func (l *localTransferRoot) verifyExistingPrefix(parts []string, checkLeaf bool) (string, error) {
	cur := l.root
	limit := len(parts)
	if !checkLeaf {
		limit--
	}
	for i := 0; i < limit; i++ {
		cur = filepath.Join(cur, parts[i])
		info, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				return "", os.ErrNotExist
			}
			return "", err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", httputil.NewError(http.StatusBadRequest, "invalid_path", "symbolic links and junctions are not permitted.")
		}
		if link, lerr := fsutil.IsLinkOrJunction(cur); lerr != nil || link {
			return "", httputil.NewError(http.StatusBadRequest, "invalid_path", "symbolic links and junctions are not permitted.")
		}
		isLeaf := checkLeaf && i == len(parts)-1
		if !isLeaf && !info.IsDir() {
			return "", httputil.NewError(http.StatusBadRequest, "invalid_path", "parent path component is not a directory.")
		}
	}
	if !checkLeaf {
		cur = filepath.Join(cur, parts[len(parts)-1])
	}
	return cur, nil
}

func (l *localTransferRoot) ensureDirPath(parts []string) (string, error) {
	cur := l.root
	for _, p := range parts {
		cur = filepath.Join(cur, p)
		info, err := os.Lstat(cur)
		if os.IsNotExist(err) {
			if mkErr := os.Mkdir(cur, 0o755); mkErr != nil && !os.IsExist(mkErr) {
				return "", httputil.NewError(http.StatusInternalServerError, "file_write_failed", "failed to create destination directory.")
			}
			info, err = os.Lstat(cur)
		}
		if err != nil {
			return "", httputil.NewError(http.StatusInternalServerError, "file_write_failed", "failed to inspect destination directory.")
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return "", httputil.NewError(http.StatusBadRequest, "invalid_path", "destination parent is a link or non-directory.")
		}
		if link, lerr := fsutil.IsLinkOrJunction(cur); lerr != nil || link {
			return "", httputil.NewError(http.StatusBadRequest, "invalid_path", "symbolic links and junctions are not permitted.")
		}
	}
	canon, err := filepath.EvalSymlinks(cur)
	if err != nil || (canon != l.root && !strings.HasPrefix(canon, l.root+string(os.PathSeparator))) {
		return "", httputil.NewError(http.StatusBadRequest, "invalid_path", "destination escaped working directory.")
	}
	return canon, nil
}

func (l *localTransferRoot) StagingDir() (string, error) {
	return l.ensureDirPath([]string{internalUploadsDirName})
}

func (l *localTransferRoot) stagingPath(stagingName string) (string, error) {
	if err := validateComponent(stagingName); err != nil {
		return "", httputil.NewError(http.StatusBadRequest, "invalid_input", "invalid staging name.")
	}
	dir, err := l.StagingDir()
	if err != nil {
		return "", err
	}
	full := filepath.Join(dir, stagingName)
	if link, err := fsutil.IsLinkOrJunction(full); err != nil || link {
		return "", httputil.NewError(http.StatusBadRequest, "invalid_path", "staging path is a symbolic link or junction.")
	}
	return full, nil
}

func (l *localTransferRoot) TargetExists(parts []string) (bool, bool, error) {
	full, err := l.verifyExistingPrefix(parts, true)
	if err != nil {
		if os.IsNotExist(err) {
			return false, false, nil
		}
		return false, false, err
	}
	info, err := os.Lstat(full)
	if err != nil {
		if os.IsNotExist(err) {
			return false, false, nil
		}
		return false, false, httputil.NewError(http.StatusInternalServerError, "file_stat_failed", "failed to inspect target path.")
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, false, httputil.NewError(http.StatusBadRequest, "invalid_path", "symbolic links and junctions are not permitted.")
	}
	return true, info.IsDir(), nil
}

func (l *localTransferRoot) CreateStaging(stagingName string, identity *os.FileInfo) error {
	full, err := l.stagingPath(stagingName)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(full, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return httputil.NewError(http.StatusInternalServerError, "file_write_failed", "failed to create upload staging file.")
	}
	*identity, err = f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(full)
		return httputil.NewError(http.StatusInternalServerError, "file_write_failed", "failed to finalize upload staging file.")
	}
	return nil
}

func (l *localTransferRoot) WriteStagingAt(stagingName string, offset int64, data []byte, identity os.FileInfo, check func() error) error {
	full, err := l.stagingPath(stagingName)
	if err != nil {
		return err
	}
	info, err := os.Lstat(full)
	if err != nil || !info.Mode().IsRegular() || !singleLink(info) {
		return httputil.NewError(http.StatusNotFound, "upload_not_found", "upload staging file is missing.")
	}
	f, err := os.OpenFile(full, os.O_WRONLY, 0)
	if err != nil {
		return httputil.NewError(http.StatusInternalServerError, "file_write_failed", "failed to open upload staging file.")
	}
	defer f.Close()
	if err := verifyStagingIdentity(f, identity); err != nil {
		return err
	}
	if err := check(); err != nil {
		return err
	}
	if _, err := f.WriteAt(data, offset); err != nil {
		return httputil.NewError(http.StatusInternalServerError, "file_write_failed", "failed to write chunk data.")
	}
	if err := f.Sync(); err != nil {
		return httputil.NewError(http.StatusInternalServerError, "file_write_failed", "failed to sync chunk data.")
	}
	return nil
}

func (l *localTransferRoot) HashStaging(stagingName string, identity os.FileInfo, check func() error) (int64, string, error) {
	full, err := l.stagingPath(stagingName)
	if err != nil {
		return 0, "", err
	}
	info, err := os.Lstat(full)
	if err != nil || !info.Mode().IsRegular() || !singleLink(info) {
		return 0, "", httputil.NewError(http.StatusNotFound, "upload_not_found", "upload staging file is missing.")
	}
	f, err := os.Open(full)
	if err != nil {
		return 0, "", httputil.NewError(http.StatusInternalServerError, "file_read_failed", "failed to open upload staging file.")
	}
	defer f.Close()
	if err := verifyStagingIdentity(f, identity); err != nil {
		return 0, "", err
	}
	l.verified = identity
	h := sha256.New()
	n, err := io.Copy(h, checkedReader{f, check})
	if err != nil {
		return 0, "", httputil.NewError(http.StatusInternalServerError, "file_read_failed", "failed to verify upload staging file.")
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

func (l *localTransferRoot) RemoveStaging(stagingName string) error {
	if err := validateComponent(stagingName); err != nil {
		return err
	}
	full, err := l.verifyExistingPrefix([]string{internalUploadsDirName, stagingName}, true)
	if err != nil {
		return err
	}
	fi, err := os.Lstat(full)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() || !singleLink(fi) {
		return changedStaging()
	}
	return os.Remove(full)
}

func (l *localTransferRoot) CleanupStagingParts(keep map[string]bool) (int, error) {
	dir, err := l.verifyExistingPrefix([]string{internalUploadsDirName}, true)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return 0, httputil.NewError(http.StatusBadRequest, "invalid_path", "staging directory is a link or non-directory.")
	}
	canon, err := filepath.EvalSymlinks(dir)
	if err != nil || !strings.HasPrefix(canon, l.root+string(os.PathSeparator)) {
		return 0, httputil.NewError(http.StatusBadRequest, "invalid_path", "staging directory escaped working directory.")
	}
	entries, err := os.ReadDir(canon)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	var removeErr error
	removed := 0
	for _, entry := range entries {
		name := entry.Name()
		if !isStagingPartFile(name) || keep[strings.ToLower(name)] {
			continue
		}
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		full := filepath.Join(canon, name)
		fi, err := os.Lstat(full)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				removeErr = err
			}
			continue
		}
		if !fi.Mode().IsRegular() || !singleLink(fi) {
			continue
		}
		if link, lerr := fsutil.IsLinkOrJunction(full); lerr != nil {
			removeErr = lerr
			continue
		} else if link {
			continue
		}
		if err := os.Remove(full); err == nil {
			removed++
		} else if !errors.Is(err, os.ErrNotExist) {
			removeErr = err
		}
	}
	return removed, removeErr
}

func (l *localTransferRoot) CommitStaging(stagingName string, targetParts []string, overwrite bool, check func() error) error {
	src, err := l.stagingPath(stagingName)
	if err != nil {
		return err
	}
	parentDir := l.root
	if len(targetParts) > 1 {
		parentDir, err = l.ensureDirPath(targetParts[:len(targetParts)-1])
		if err != nil {
			return err
		}
	}
	dst := filepath.Join(parentDir, targetParts[len(targetParts)-1])
	if info, err := os.Lstat(dst); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || (!info.IsDir() && !singleLink(info)) {
			return httputil.NewError(http.StatusBadRequest, "invalid_path", "target path is a symbolic link.")
		}
		if info.IsDir() {
			return httputil.NewError(http.StatusBadRequest, "invalid_path", "target path is an existing directory.")
		}
		if !overwrite {
			return httputil.NewError(http.StatusConflict, "file_exists", "target file already exists and overwrite is false.")
		}
	} else if !os.IsNotExist(err) {
		return httputil.NewError(http.StatusInternalServerError, "file_write_failed", "failed to inspect target path.")
	}
	if link, lerr := fsutil.IsLinkOrJunction(dst); lerr != nil || link {
		return httputil.NewError(http.StatusBadRequest, "invalid_path", "target path is a symbolic link or junction.")
	}
	current, err := os.Lstat(src)
	if err != nil || l.verified == nil || !os.SameFile(current, l.verified) || !singleLink(current) {
		return changedStaging()
	}
	if err := check(); err != nil {
		return err
	}
	if err := moveCommittedFile(src, dst, overwrite); err != nil {
		if errors.Is(err, os.ErrExist) {
			return httputil.NewError(http.StatusConflict, "file_exists", "target file already exists and overwrite is false.")
		}
		return httputil.NewError(http.StatusInternalServerError, "file_write_failed", "failed to finalize uploaded file.")
	}
	return nil
}

func (l *localTransferRoot) OpenForRead(parts []string) (*os.File, int64, time.Time, error) {
	full, err := l.verifyExistingPrefix(parts, true)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, 0, time.Time{}, httputil.NewError(http.StatusNotFound, "file_not_found", "")
		}
		return nil, 0, time.Time{}, err
	}
	info, err := os.Lstat(full)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, 0, time.Time{}, httputil.NewError(http.StatusNotFound, "file_not_found", "")
		}
		return nil, 0, time.Time{}, httputil.NewError(http.StatusInternalServerError, "file_stat_failed", "failed to inspect file.")
	}
	if info.Mode()&os.ModeSymlink != 0 || info.IsDir() || !info.Mode().IsRegular() || !singleLink(info) {
		return nil, 0, time.Time{}, httputil.NewError(http.StatusBadRequest, "invalid_path", "path must refer to a regular file.")
	}
	canon, err := filepath.EvalSymlinks(full)
	if err != nil || !strings.HasPrefix(canon, l.root+string(os.PathSeparator)) {
		return nil, 0, time.Time{}, httputil.NewError(http.StatusBadRequest, "invalid_path", "path escaped working directory.")
	}
	f, err := os.Open(canon)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, 0, time.Time{}, httputil.NewError(http.StatusNotFound, "file_not_found", "")
		}
		return nil, 0, time.Time{}, httputil.NewError(http.StatusInternalServerError, "file_read_failed", "failed to open file.")
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || !singleLink(fi) {
		_ = f.Close()
		return nil, 0, time.Time{}, httputil.NewError(http.StatusBadRequest, "invalid_path", "path must refer to a regular file.")
	}
	return f, fi.Size(), fi.ModTime(), nil
}
