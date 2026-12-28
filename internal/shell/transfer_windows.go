//go:build windows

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
	"unsafe"

	"github.com/LORE-AILabs/tsgateway/internal/config"
	"github.com/LORE-AILabs/tsgateway/internal/httputil"
	"golang.org/x/sys/windows"
)

// winTransferRoot confines all file transfer operations to the enrolled Windows
// /shell working directory (e.g. D:\work), holding verified directory handles
// without delete sharing and rejecting NTFS reparse points / junctions on every component.
type winTransferRoot struct {
	guard    *workDirGuard
	revert   func()
	verified *os.File
	dosRoot  string
}

func openTransferRoot(backend Backend, cfg config.ShellConfig, protectedStateDir string) (transferRoot, error) {
	wb, ok := backend.(*winBackend)
	if !ok {
		return openLocalTransferRoot(cfg.WorkingDir, protectedStateDir)
	}
	_, token := verifiedShellUser(cfg)
	if token == 0 {
		return nil, rejectWorkDir("logon", "dedicated_user_verification_failed", unavailableWorkDir, true, nil).apiError()
	}
	defer token.Close()

	guard, _, failure := wb.guardWorkDir(cfg, "", windows.Token(token), verifyPin, nil)
	if failure != nil {
		return nil, failure.apiError()
	}
	dosRoot, failure := guard.dosRootPath(windows.Token(token))
	if failure != nil {
		guard.close()
		return nil, failure.apiError()
	}
	if pathsOverlap(dosRoot, protectedStateDir) {
		guard.close()
		return nil, rejectWorkDir("root_path", "overlaps_gateway_state", unavailableWorkDir, true, nil).apiError()
	}
	_, revert, failure := impersonateWorkDirUser(windows.Token(token))
	if failure != nil {
		guard.close()
		return nil, failure.apiError()
	}
	return &winTransferRoot{guard: guard, dosRoot: dosRoot, revert: revert}, nil
}

func (w *winTransferRoot) Close() {
	if w.revert != nil {
		defer w.revert()
	}
	if w.verified != nil {
		w.verified.Close()
	}
	if w.guard != nil {
		w.guard.close()
	}
}

// walkDirs opens each directory component relative to the verified root handle,
// rejecting reparse points, junctions, and canonical volume/parent mismatches.
func (w *winTransferRoot) walkDirs(parts []string, createMissing bool) (windows.Handle, heldDirectory, string, func(), error) {
	var opened []windows.Handle
	cleanup := func() {
		for i := len(opened) - 1; i >= 0; i-- {
			_ = windows.CloseHandle(opened[i])
		}
	}
	parent := w.guard.root
	parentHandle := w.guard.rootHandle
	curDOS := w.dosRoot

	for _, name := range parts {
		curDOS = filepath.Join(curDOS, name)
		h, err := openRelativeWorkDir(parentHandle, name)
		if (errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND)) && createMissing {
			ptr, ptrErr := windows.UTF16PtrFromString(curDOS)
			if ptrErr != nil {
				cleanup()
				return 0, heldDirectory{}, "", nil, httputil.NewError(http.StatusBadRequest, "invalid_path", "invalid directory path.")
			}
			if mkErr := windows.CreateDirectory(ptr, nil); mkErr != nil && !errors.Is(mkErr, windows.ERROR_ALREADY_EXISTS) {
				cleanup()
				return 0, heldDirectory{}, "", nil, httputil.NewError(http.StatusInternalServerError, "file_write_failed", "failed to create destination directory.")
			}
			h, err = openRelativeWorkDir(parentHandle, name)
		}
		if err != nil {
			cleanup()
			if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
				return 0, heldDirectory{}, "", nil, os.ErrNotExist
			}
			return 0, heldDirectory{}, "", nil, httputil.NewError(http.StatusBadRequest, "invalid_path", "directory component is unavailable or invalid.")
		}
		opened = append(opened, h)
		child, failure := readHeldDirectory(h, false)
		if failure != nil {
			cleanup()
			return 0, heldDirectory{}, "", nil, httputil.NewError(http.StatusBadRequest, "invalid_path", "directory component failed integrity check.")
		}
		if child.id.VolumeSerial != w.guard.root.id.VolumeSerial ||
			!parent.final.contains(child.final) ||
			len(child.final.parts) != len(parent.final.parts)+1 {
			cleanup()
			return 0, heldDirectory{}, "", nil, httputil.NewError(http.StatusBadRequest, "invalid_path", "directory component escaped enrolled root.")
		}
		if !strings.EqualFold(child.final.parts[len(child.final.parts)-1], name) || (parentHandle == w.guard.rootHandle && name != internalUploadsDirName && w.reservedDirectory(child)) {
			cleanup()
			return 0, heldDirectory{}, "", nil, httputil.NewError(http.StatusBadRequest, "invalid_path", "Reserved directory or alias.")
		}
		parent = child
		parentHandle = h
	}
	return parentHandle, parent, curDOS, cleanup, nil
}

func (w *winTransferRoot) verifyFileHandle(h windows.Handle, parent heldDirectory, name string) (windows.ByHandleFileInformation, error) {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return info, httputil.NewError(http.StatusInternalServerError, "file_stat_failed", "failed to inspect file handle.")
	}
	if info.NumberOfLinks != 1 || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return info, httputil.NewError(http.StatusBadRequest, "invalid_path", "symbolic links and reparse points are not permitted.")
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return info, httputil.NewError(http.StatusBadRequest, "invalid_path", "target path is a directory.")
	}
	finalGUID, err := finalHandlePath(h, volumeNameGUID)
	if err != nil {
		return info, httputil.NewError(http.StatusInternalServerError, "file_stat_failed", "failed to resolve canonical file path.")
	}
	parsed, err := parseFinalWorkDir(finalGUID)
	if err != nil || !parent.final.contains(parsed) || len(parsed.parts) != len(parent.final.parts)+1 || !strings.EqualFold(parsed.parts[len(parsed.parts)-1], name) {
		return info, httputil.NewError(http.StatusBadRequest, "invalid_path", "file path escaped enrolled root.")
	}
	return info, nil
}

func (w *winTransferRoot) openFileHandle(path string, access, disposition uint32) (windows.Handle, error) {
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	share := uint32(windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE)
	if access&windows.DELETE != 0 {
		share = 0
	}
	const flags = windows.FILE_ATTRIBUTE_NORMAL | windows.FILE_FLAG_OPEN_REPARSE_POINT
	return windows.CreateFile(ptr, access, share, nil, disposition, flags, 0)
}

func (w *winTransferRoot) stagingDir(create bool) (heldDirectory, string, func(), error) {
	_, held, dirDOS, cleanup, err := w.walkDirs([]string{internalUploadsDirName}, create)
	return held, dirDOS, cleanup, err
}

func (w *winTransferRoot) StagingDir() (string, error) {
	// walkDirs requires every child to be on the verified root volume.
	return w.dosRoot, nil
}

func (w *winTransferRoot) TargetExists(parts []string) (bool, bool, error) {
	_, parentHeld, parentDOS, cleanup, err := w.walkDirs(parts[:len(parts)-1], false)
	if err != nil {
		if os.IsNotExist(err) {
			return false, false, nil
		}
		return false, false, err
	}
	defer cleanup()

	full := filepath.Join(parentDOS, parts[len(parts)-1])
	ptr, err := windows.UTF16PtrFromString(full)
	if err != nil {
		return false, false, httputil.NewError(http.StatusBadRequest, "invalid_path", "invalid target path.")
	}
	h, err := windows.CreateFile(
		ptr,
		windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return false, false, nil
		}
		return false, false, httputil.NewError(http.StatusInternalServerError, "file_stat_failed", "failed to inspect target path.")
	}
	defer windows.CloseHandle(h)

	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return false, false, httputil.NewError(http.StatusInternalServerError, "file_stat_failed", "failed to inspect target attributes.")
	}
	if info.NumberOfLinks != 1 || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return false, false, httputil.NewError(http.StatusBadRequest, "invalid_path", "symbolic links and reparse points are not permitted.")
	}
	finalGUID, err := finalHandlePath(h, volumeNameGUID)
	if err != nil {
		return false, false, httputil.NewError(http.StatusInternalServerError, "file_stat_failed", "failed to resolve canonical target path.")
	}
	parsed, err := parseFinalWorkDir(finalGUID)
	if err != nil || !parentHeld.final.contains(parsed) || len(parsed.parts) != len(parentHeld.final.parts)+1 || !strings.EqualFold(parsed.parts[len(parsed.parts)-1], parts[len(parts)-1]) {
		return false, false, httputil.NewError(http.StatusBadRequest, "invalid_path", "target path escaped enrolled root.")
	}
	return true, info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0, nil
}

func (w *winTransferRoot) CreateStaging(stagingName string, identity *os.FileInfo) error {
	if err := validateComponent(stagingName); err != nil {
		return httputil.NewError(http.StatusBadRequest, "invalid_input", "invalid staging name.")
	}
	dirHeld, dirDOS, cleanup, err := w.stagingDir(true)
	if err != nil {
		return err
	}
	defer cleanup()

	full := filepath.Join(dirDOS, stagingName)
	h, err := w.openFileHandle(full, windows.GENERIC_WRITE|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE, windows.CREATE_NEW)
	if err != nil {
		return httputil.NewError(http.StatusInternalServerError, "file_write_failed", "failed to create upload staging file.")
	}
	if _, err := w.verifyFileHandle(h, dirHeld, stagingName); err != nil {
		_ = windows.CloseHandle(h)
		_ = os.Remove(full)
		return err
	}
	f := os.NewFile(uintptr(h), full)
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

func (w *winTransferRoot) WriteStagingAt(stagingName string, offset int64, data []byte, identity os.FileInfo, check func() error) error {
	if err := validateComponent(stagingName); err != nil {
		return httputil.NewError(http.StatusBadRequest, "invalid_input", "invalid staging name.")
	}
	dirHeld, dirDOS, cleanup, err := w.stagingDir(false)
	if err != nil {
		if os.IsNotExist(err) {
			return httputil.NewError(http.StatusNotFound, "upload_not_found", "upload staging directory is missing.")
		}
		return err
	}
	defer cleanup()

	full := filepath.Join(dirDOS, stagingName)
	h, err := w.openFileHandle(full, windows.GENERIC_WRITE|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE, windows.OPEN_EXISTING)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return httputil.NewError(http.StatusNotFound, "upload_not_found", "upload staging file is missing.")
		}
		return httputil.NewError(http.StatusInternalServerError, "file_write_failed", "failed to open upload staging file.")
	}
	if _, err := w.verifyFileHandle(h, dirHeld, stagingName); err != nil {
		_ = windows.CloseHandle(h)
		return err
	}
	f := os.NewFile(uintptr(h), full)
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

func (w *winTransferRoot) HashStaging(stagingName string, identity os.FileInfo, check func() error) (int64, string, error) {
	if err := validateComponent(stagingName); err != nil {
		return 0, "", httputil.NewError(http.StatusBadRequest, "invalid_input", "invalid staging name.")
	}
	dirHeld, dirDOS, cleanup, err := w.stagingDir(false)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, "", httputil.NewError(http.StatusNotFound, "upload_not_found", "upload staging directory is missing.")
		}
		return 0, "", err
	}
	defer cleanup()

	full := filepath.Join(dirDOS, stagingName)
	h, err := w.openFileHandle(full, windows.GENERIC_READ|windows.DELETE|windows.SYNCHRONIZE, windows.OPEN_EXISTING)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return 0, "", httputil.NewError(http.StatusNotFound, "upload_not_found", "upload staging file is missing.")
		}
		return 0, "", httputil.NewError(http.StatusInternalServerError, "file_read_failed", "failed to open upload staging file.")
	}
	if _, err := w.verifyFileHandle(h, dirHeld, stagingName); err != nil {
		_ = windows.CloseHandle(h)
		return 0, "", err
	}
	f := os.NewFile(uintptr(h), full)
	w.verified = f
	if err := verifyStagingIdentity(f, identity); err != nil {
		return 0, "", err
	}
	hasher := sha256.New()
	n, err := io.Copy(hasher, checkedReader{f, check})
	if err != nil {
		return 0, "", httputil.NewError(http.StatusInternalServerError, "file_read_failed", "failed to verify upload staging file.")
	}
	return n, hex.EncodeToString(hasher.Sum(nil)), nil
}

func (w *winTransferRoot) RemoveStaging(stagingName string) error {
	if err := validateComponent(stagingName); err != nil {
		return err
	}
	dirHeld, dirDOS, cleanup, err := w.stagingDir(false)
	if err != nil {
		return err
	}
	defer cleanup()
	if w.verified != nil {
		return deleteTransferHandle(windows.Handle(w.verified.Fd()))
	}
	return w.removePart(dirHeld, dirDOS, stagingName)
}

func deleteTransferHandle(h windows.Handle) error {
	disposition := byte(1)
	return windows.SetFileInformationByHandle(h, windows.FileDispositionInfo, &disposition, 1)
}

func (w *winTransferRoot) removePart(parent heldDirectory, dir, name string) error {
	h, err := w.openFileHandle(filepath.Join(dir, name), windows.DELETE|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE, windows.OPEN_EXISTING)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	if _, err := w.verifyFileHandle(h, parent, name); err != nil {
		return err
	}
	return deleteTransferHandle(h)
}

func (w *winTransferRoot) CleanupStagingParts(keep map[string]bool) (int, error) {
	dirHeld, dirDOS, cleanup, err := w.stagingDir(false)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	defer cleanup()

	entries, err := os.ReadDir(dirDOS)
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
		if entry.IsDir() {
			continue
		}
		if err := w.removePart(dirHeld, dirDOS, name); err == nil {
			removed++
		} else if !errors.Is(err, os.ErrNotExist) {
			removeErr = err
		}
	}
	return removed, removeErr
}

func (w *winTransferRoot) CommitStaging(stagingName string, targetParts []string, overwrite bool, check func() error) error {
	if err := validateComponent(stagingName); err != nil {
		return httputil.NewError(http.StatusBadRequest, "invalid_input", "invalid staging name.")
	}
	if w.verified == nil {
		return changedStaging()
	}
	srcH := windows.Handle(w.verified.Fd())
	dstParent, dstParentHeld, dstParentDOS, cleanupDst, err := w.walkDirs(targetParts[:len(targetParts)-1], true)
	if err != nil {
		return err
	}
	defer cleanupDst()

	dst := filepath.Join(dstParentDOS, targetParts[len(targetParts)-1])
	// Inspect existing destination if present (reject reparse point or directory).
	dstPtr, err := windows.UTF16PtrFromString(dst)
	if err != nil {
		return httputil.NewError(http.StatusBadRequest, "invalid_path", "invalid destination path.")
	}
	if dh, openErr := windows.CreateFile(
		dstPtr,
		windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	); openErr == nil {
		var info windows.ByHandleFileInformation
		infoErr := windows.GetFileInformationByHandle(dh, &info)
		finalGUID, guidErr := finalHandlePath(dh, volumeNameGUID)
		_ = windows.CloseHandle(dh)
		if infoErr != nil || guidErr != nil {
			return httputil.NewError(http.StatusInternalServerError, "file_stat_failed", "failed to inspect destination.")
		}
		if info.NumberOfLinks != 1 || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return httputil.NewError(http.StatusBadRequest, "invalid_path", "destination is a symbolic link or reparse point.")
		}
		if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
			return httputil.NewError(http.StatusBadRequest, "invalid_path", "destination is an existing directory.")
		}
		parsed, pErr := parseFinalWorkDir(finalGUID)
		if pErr != nil || !dstParentHeld.final.contains(parsed) || len(parsed.parts) != len(dstParentHeld.final.parts)+1 || !strings.EqualFold(parsed.parts[len(parsed.parts)-1], targetParts[len(targetParts)-1]) {
			return httputil.NewError(http.StatusBadRequest, "invalid_path", "destination escaped enrolled root.")
		}
		if !overwrite {
			return httputil.NewError(http.StatusConflict, "file_exists", "target file already exists and overwrite is false.")
		}
	} else if !errors.Is(openErr, windows.ERROR_FILE_NOT_FOUND) && !errors.Is(openErr, windows.ERROR_PATH_NOT_FOUND) {
		return httputil.NewError(http.StatusInternalServerError, "file_stat_failed", "failed to inspect destination.")
	}

	var current windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(srcH, &current); err != nil || current.NumberOfLinks != 1 {
		return changedStaging()
	}
	if err := check(); err != nil {
		return err
	}
	if err := renameVerifiedFile(srcH, dstParent, targetParts[len(targetParts)-1], overwrite); err != nil {
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_FILE_EXISTS) || errors.Is(err, os.ErrExist) {
			return httputil.NewError(http.StatusConflict, "file_exists", "target file already exists and overwrite is false.")
		}
		return httputil.NewError(http.StatusInternalServerError, "file_write_failed", "failed to finalize uploaded file.")
	}
	return nil
}

func (w *winTransferRoot) OpenForRead(parts []string) (*os.File, int64, time.Time, error) {
	_, parentHeld, parentDOS, cleanup, err := w.walkDirs(parts[:len(parts)-1], false)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, 0, time.Time{}, httputil.NewError(http.StatusNotFound, "file_not_found", "")
		}
		return nil, 0, time.Time{}, err
	}
	defer cleanup()

	full := filepath.Join(parentDOS, parts[len(parts)-1])
	h, err := w.openFileHandle(full, windows.GENERIC_READ|windows.SYNCHRONIZE, windows.OPEN_EXISTING)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil, 0, time.Time{}, httputil.NewError(http.StatusNotFound, "file_not_found", "")
		}
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return nil, 0, time.Time{}, httputil.NewError(http.StatusBadRequest, "invalid_path", "target path cannot be opened as a regular file.")
		}
		return nil, 0, time.Time{}, httputil.NewError(http.StatusInternalServerError, "file_read_failed", "failed to open file.")
	}
	if _, err := w.verifyFileHandle(h, parentHeld, parts[len(parts)-1]); err != nil {
		_ = windows.CloseHandle(h)
		return nil, 0, time.Time{}, err
	}
	f := os.NewFile(uintptr(h), full)
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, time.Time{}, httputil.NewError(http.StatusInternalServerError, "file_stat_failed", "failed to inspect file.")
	}
	return f, fi.Size(), fi.ModTime(), nil
}

func moveCommittedFile(src, dst string, overwrite bool) error {
	srcPtr, err := windows.UTF16PtrFromString(src)
	if err != nil {
		return err
	}
	dstPtr, err := windows.UTF16PtrFromString(dst)
	if err != nil {
		return err
	}
	var flags uint32
	if overwrite {
		flags = windows.MOVEFILE_REPLACE_EXISTING
	}
	return windows.MoveFileEx(srcPtr, dstPtr, flags)
}

// Check both resolved names and IDs. Access errors cannot establish isolation.
func (w *winTransferRoot) reservedDirectory(child heldDirectory) bool {
	for _, name := range []string{internalScriptsDirName, internalUploadsDirName} {
		if strings.EqualFold(child.final.parts[len(child.final.parts)-1], name) {
			return true
		}
		h, err := openRelativeWorkDir(w.guard.rootHandle, name)
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			continue
		}
		if err != nil {
			return true
		}
		held, failure := readHeldDirectory(h, false)
		windows.CloseHandle(h)
		if failure != nil || held.id == child.id {
			return true
		}
	}
	return false
}

// FILE_RENAME_INFORMATION is relative to the still-open destination directory.
// The source remains exclusively open from hashing through this call.
func renameVerifiedFile(src, parent windows.Handle, name string, overwrite bool) error {
	var info struct {
		Flags  uint32
		Root   windows.Handle
		Length uint32
		Name   [MaxTransferPathUTF16]uint16
	}
	units, err := windows.UTF16FromString(name)
	if err != nil || len(units)-1 > len(info.Name) {
		return windows.ERROR_INVALID_NAME
	}
	if overwrite {
		info.Flags = windows.FILE_RENAME_REPLACE_IF_EXISTS
	}
	info.Root = parent
	info.Length = uint32(copy(info.Name[:], units[:len(units)-1]) * 2)
	var iosb windows.IO_STATUS_BLOCK
	err = windows.NtSetInformationFile(src, &iosb, (*byte)(unsafe.Pointer(&info)), uint32(unsafe.Offsetof(info.Name))+info.Length, windows.FileRenameInformation)
	var status windows.NTStatus
	if errors.As(err, &status) {
		return status.Errno()
	}
	return err
}

// Only used by the local test backend. Windows production I/O verifies
// NumberOfLinks directly on the already-open native handle.
func singleLink(info os.FileInfo) bool { return info.Mode().IsRegular() }
