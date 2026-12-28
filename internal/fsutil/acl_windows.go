//go:build windows

package fsutil

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

var (
	modAdvapi32              = syscall.NewLazyDLL("advapi32.dll")
	procConvertSD            = modAdvapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procGetSDDacl            = modAdvapi32.NewProc("GetSecurityDescriptorDacl")
	procSetSecurityInfo      = modAdvapi32.NewProc("SetSecurityInfo")
	procSetNamedSecurityInfo = modAdvapi32.NewProc("SetNamedSecurityInfoW")
)

const (
	sddlRevision1                    = 1
	seFileObject                     = 1
	daclSecurityInformation          = 0x00000004
	protectedDaclSecurityInformation = 0x80000000
	ownerSecurityInformation         = 0x00000001
	fileListDirectory                = 0x00000001
	fileReadAttributes               = 0x00000080
)

func processUserSID() (string, error) {
	token, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return "", windowsCallError("open current process token", err)
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return "", windowsCallError("get token user", err)
	}
	sid, err := user.User.Sid.String()
	if err != nil {
		return "", windowsCallError("convert token user SID to string", err)
	}
	return sid, nil
}

func ownerSecurityDescriptor(directory bool) (uintptr, error) {
	sid, err := processUserSID()
	if err != nil {
		return 0, err
	}
	flags := ""
	if directory {
		flags = "OICI"
	}
	sddl := fmt.Sprintf("D:P(A;%s;FA;;;%s)(A;%s;FA;;;SY)", flags, sid, flags)
	sddlPtr, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return 0, windowsCallError("encode owner SDDL", err)
	}
	var sd uintptr
	ok, _, callErr := procConvertSD.Call(
		uintptr(unsafe.Pointer(sddlPtr)), sddlRevision1, uintptr(unsafe.Pointer(&sd)), 0,
	)
	if ok == 0 {
		return 0, windowsCallError("convert owner SDDL to security descriptor", callErr)
	}
	return sd, nil
}

func restrictToOwner(f *os.File, directory bool) error {
	sd, err := ownerSecurityDescriptor(directory)
	if err != nil {
		return err
	}
	defer syscall.LocalFree(syscall.Handle(sd))

	var present, defaulted int32
	var dacl uintptr
	ok, _, callErr := procGetSDDacl.Call(
		sd, uintptr(unsafe.Pointer(&present)), uintptr(unsafe.Pointer(&dacl)), uintptr(unsafe.Pointer(&defaulted)),
	)
	if ok == 0 {
		return windowsCallError("get security descriptor DACL", callErr)
	}
	if present == 0 || dacl == 0 {
		return fmt.Errorf("owner security descriptor has no DACL")
	}
	const securityInfo = daclSecurityInformation | protectedDaclSecurityInformation
	return setDACLWithFallback(func() error {
		ret, _, _ := procSetSecurityInfo.Call(f.Fd(), seFileObject, securityInfo, 0, 0, dacl, 0)
		if ret != 0 {
			return windowsCallError("set security info (SetSecurityInfo)", syscall.Errno(ret))
		}
		return nil
	}, func() error {
		// f remains open without delete sharing while the named setter runs.
		name, err := windowsPathName(f.Name())
		if err != nil {
			return err
		}
		ret, _, _ := procSetNamedSecurityInfo.Call(uintptr(unsafe.Pointer(name)), seFileObject, securityInfo, 0, 0, dacl, 0)
		if ret != 0 {
			return windowsCallError("set named security info (SetNamedSecurityInfoW)", syscall.Errno(ret))
		}
		return nil
	})
}

func openPrivateFileHandle(path string, flag int) (*os.File, error) {
	// Keep the immediate directory open without delete sharing until the child
	// has been opened and checked, so a junction cannot replace that directory.
	parent, err := openWindowsPath("open private file's parent directory", filepath.Dir(path), fileListDirectory, syscall.OPEN_EXISTING, nil, true)
	if err != nil {
		return nil, err
	}
	defer parent.Close()

	access := uint32(syscall.GENERIC_READ)
	disposition := uint32(syscall.OPEN_EXISTING)
	if flag&os.O_CREATE != 0 {
		access = syscall.GENERIC_WRITE
		disposition = syscall.CREATE_NEW
		if flag&os.O_APPEND != 0 {
			// Match Go's Windows append access, which omits FILE_WRITE_DATA.
			access = syscall.FILE_APPEND_DATA | syscall.FILE_WRITE_ATTRIBUTES | fileWriteEA |
				syscall.STANDARD_RIGHTS_WRITE | syscall.SYNCHRONIZE
			disposition = syscall.OPEN_ALWAYS
		}
	}

	var attributes *syscall.SecurityAttributes
	if flag&os.O_CREATE != 0 {
		sd, err := ownerSecurityDescriptor(false)
		if err != nil {
			return nil, &os.PathError{Op: "build private file DACL", Path: path, Err: err}
		}
		defer syscall.LocalFree(syscall.Handle(sd))
		attributes = &syscall.SecurityAttributes{SecurityDescriptor: sd}
		attributes.Length = uint32(unsafe.Sizeof(*attributes))
	}
	return openWindowsPath("open private file for DACL write", path, access|writeDACL, disposition, attributes, false)
}

func openPrivateDirHandle(path string) (*os.File, error) {
	return openWindowsPath("open directory for DACL write", path, writeDACL, syscall.OPEN_EXISTING, nil, true)
}

func openWindowsPath(operation, path string, access, disposition uint32, attributes *syscall.SecurityAttributes, directory bool) (*os.File, error) {
	h, err := openWindowsHandle(path, access, disposition, attributes, directory)
	if err != nil {
		// Keep the CreateFileW errno directly inside PathError for callers
		// that use os.IsNotExist or os.IsExist.
		if errno, ok := err.(syscall.Errno); ok {
			operation = fmt.Sprintf("%s (CreateFileW, Win32 error %d)", operation, uint32(errno))
		}
		return nil, &os.PathError{Op: operation, Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

func windowsPathName(path string) (*uint16, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, windowsCallError("resolve absolute path", err)
	}
	if len(path) >= 248 && !strings.HasPrefix(path, `\\?\`) && !strings.HasPrefix(path, `\\.\`) {
		if strings.HasPrefix(path, `\\`) {
			path = `\\?\UNC\` + path[2:]
		} else {
			path = `\\?\` + path
		}
	}
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, windowsCallError("encode path as UTF-16", err)
	}
	return name, nil
}

func openWindowsHandle(path string, access, disposition uint32, attributes *syscall.SecurityAttributes, directory bool) (syscall.Handle, error) {
	name, err := windowsPathName(path)
	if err != nil {
		return syscall.InvalidHandle, err
	}
	flags := uint32(syscall.FILE_FLAG_OPEN_REPARSE_POINT)
	if directory {
		flags |= syscall.FILE_FLAG_BACKUP_SEMANTICS
	}
	h, err := syscall.CreateFile(name, access|fileReadAttributes,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE, attributes, disposition, flags, 0)
	if err != nil {
		return syscall.InvalidHandle, err
	}
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &info); err != nil {
		_ = syscall.CloseHandle(h)
		return syscall.InvalidHandle, windowsCallError("get file information by handle", err)
	}
	if info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		(info.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY != 0) != directory {
		_ = syscall.CloseHandle(h)
		return syscall.InvalidHandle, fmt.Errorf("unexpected file type or reparse point")
	}
	return h, nil
}

func windowsCallError(operation string, err error) error {
	if errno, ok := err.(syscall.Errno); ok {
		return fmt.Errorf("%s (Win32 error %d): %w", operation, uint32(errno), errno)
	}
	return fmt.Errorf("%s: %w", operation, err)
}
