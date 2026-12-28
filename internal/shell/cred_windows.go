//go:build windows

package shell

import (
	"encoding/binary"
	"errors"
	"strings"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

var (
	modAdvapi32Shell = syscall.NewLazyDLL("advapi32.dll")
	procCredReadW    = modAdvapi32Shell.NewProc("CredReadW")
	procCredWriteW   = modAdvapi32Shell.NewProc("CredWriteW")
	procCredDeleteW  = modAdvapi32Shell.NewProc("CredDeleteW")
	procCredFree     = modAdvapi32Shell.NewProc("CredFree")
)

const (
	credTypeGeneric         = 1
	credPersistLocalMachine = 2
	errNotFoundWin32        = 1168
)

// winCredentialW mirrors Windows CREDENTIALW (64-bit aligned).
type winCredentialW struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        syscall.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

func saveGenericCredential(target, username, password string) error {
	target = strings.TrimSpace(target)
	username = strings.TrimSpace(username)
	if target == "" || username == "" || password == "" {
		return errors.New("target, username, and password are required")
	}
	targetPtr, err := syscall.UTF16PtrFromString(target)
	if err != nil {
		return err
	}
	userPtr, err := syscall.UTF16PtrFromString(username)
	if err != nil {
		return err
	}
	commentPtr, _ := syscall.UTF16PtrFromString("tsgateway /shell dedicated standard user")

	u16 := utf16.Encode([]rune(password))
	blob := make([]byte, len(u16)*2)
	for i, v := range u16 {
		binary.LittleEndian.PutUint16(blob[i*2:], v)
	}
	defer func() {
		clear(u16)
		clear(blob)
	}()

	var blobPtr *byte
	if len(blob) > 0 {
		blobPtr = &blob[0]
	}
	cred := winCredentialW{
		Type:               credTypeGeneric,
		TargetName:         targetPtr,
		Comment:            commentPtr,
		CredentialBlobSize: uint32(len(blob)),
		CredentialBlob:     blobPtr,
		Persist:            credPersistLocalMachine,
		UserName:           userPtr,
	}
	r1, _, callErr := procCredWriteW.Call(uintptr(unsafe.Pointer(&cred)), 0)
	if r1 == 0 {
		return formatWin32Error("CredWriteW", callErr)
	}
	return nil
}

// readGenericCredential returns username and UTF-16 null-terminated password slice (caller MUST clear password slice).
func readGenericCredential(target string) (username string, passUTF16 []uint16, err error) {
	return readCredentialWithFallback(target, readCredentialTarget)
}

func readCredentialTarget(target string) (username string, passUTF16 []uint16, err error) {
	if target == "" {
		return "", nil, errors.New("credential target is empty")
	}
	targetPtr, err := syscall.UTF16PtrFromString(target)
	if err != nil {
		return "", nil, err
	}
	var credPtr *winCredentialW
	r1, _, callErr := procCredReadW.Call(
		uintptr(unsafe.Pointer(targetPtr)),
		credTypeGeneric,
		0,
		uintptr(unsafe.Pointer(&credPtr)),
	)
	if r1 == 0 {
		if callErr == syscall.Errno(errNotFoundWin32) {
			return "", nil, errCredentialNotFound
		}
		return "", nil, formatWin32Error("CredReadW", callErr)
	}
	defer procCredFree.Call(uintptr(unsafe.Pointer(credPtr)))

	if credPtr.UserName != nil {
		username = utf16PtrToString(credPtr.UserName)
	}
	if credPtr.CredentialBlobSize == 0 || credPtr.CredentialBlob == nil {
		return username, nil, errors.New("stored credential has empty password")
	}
	raw := unsafe.Slice(credPtr.CredentialBlob, int(credPtr.CredentialBlobSize))
	if len(raw)%2 != 0 {
		return username, nil, errors.New("stored credential blob is not UTF-16LE aligned")
	}
	n := len(raw) / 2
	passUTF16 = make([]uint16, n+1) // null-terminated for Win32 W APIs
	for i := 0; i < n; i++ {
		passUTF16[i] = binary.LittleEndian.Uint16(raw[i*2:])
	}
	passUTF16[n] = 0
	return username, passUTF16, nil
}

func deleteGenericCredential(target string) error {
	return deleteCredentialAndVerify(target, deleteCredentialTarget, readCredentialTarget)
}

func deleteCredentialTarget(target string) error {
	if target == "" {
		return errors.New("credential target is empty")
	}
	targetPtr, err := syscall.UTF16PtrFromString(target)
	if err != nil {
		return err
	}
	r1, _, callErr := procCredDeleteW.Call(uintptr(unsafe.Pointer(targetPtr)), credTypeGeneric, 0)
	if r1 == 0 && callErr != syscall.Errno(errNotFoundWin32) {
		return formatWin32Error("CredDeleteW", callErr)
	}
	return nil
}

func hasGenericCredential(target string) (bool, string) {
	user, pass, err := readGenericCredential(target)
	if pass != nil {
		clear(pass)
	}
	if err != nil {
		return false, ""
	}
	return true, user
}

func utf16PtrToString(p *uint16) string {
	if p == nil {
		return ""
	}
	const maxLen = 1024
	s := unsafe.Slice(p, maxLen)
	for i, v := range s {
		if v == 0 {
			return string(utf16.Decode(s[:i]))
		}
	}
	return string(utf16.Decode(s))
}
