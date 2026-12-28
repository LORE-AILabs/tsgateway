//go:build windows

package auth

import (
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modCrypt32Auth           = syscall.NewLazyDLL("crypt32.dll")
	procCryptUnprotectData   = modCrypt32Auth.NewProc("CryptUnprotectData")
	modKernel32AuthLocalFree = syscall.NewLazyDLL("kernel32.dll").NewProc("LocalFree")
)

type dataBlob struct {
	cbData uint32
	pbData *byte
}

// unprotectMasterToken decrypts a DPAPI blob protected for the current user.
func unprotectMasterToken(blob []byte) (string, error) {
	if len(blob) == 0 {
		return "", fmt.Errorf("empty dpapi blob")
	}
	in := dataBlob{cbData: uint32(len(blob)), pbData: &blob[0]}
	var out dataBlob
	// CRYPTPROTECT_UI_FORBIDDEN (0x1): never prompt during startup.
	r, _, callErr := procCryptUnprotectData.Call(
		uintptr(unsafe.Pointer(&in)),
		0, 0, 0, 0, 0x1,
		uintptr(unsafe.Pointer(&out)),
	)
	if r == 0 {
		return "", dpapiCallError(callErr)
	}
	defer modKernel32AuthLocalFree.Call(uintptr(unsafe.Pointer(out.pbData)))
	if out.cbData == 0 || out.pbData == nil {
		return "", errInvalidDPAPIData
	}
	plain := make([]byte, out.cbData)
	copy(plain, unsafe.Slice(out.pbData, out.cbData))
	return string(plain), nil
}

func dpapiCallError(err error) error {
	reason := "unknown failure"
	switch err {
	case windows.ERROR_NOT_ENOUGH_MEMORY, windows.ERROR_OUTOFMEMORY, windows.ERROR_BUSY, windows.ERROR_RETRY:
		reason = "temporary failure"
	case windows.ERROR_ACCESS_DENIED, windows.ERROR_NOT_LOGGED_ON, windows.ERROR_NO_SUCH_LOGON_SESSION,
		syscall.Errno(windows.NTE_BAD_KEY_STATE), syscall.Errno(windows.NTE_BAD_KEYSET), syscall.Errno(windows.NTE_TEMPORARY_PROFILE):
		reason = "check Windows user and key access"
	case windows.ERROR_INVALID_DATA, windows.ERROR_INVALID_PARAMETER:
		reason = "check Windows user, entropy and data integrity"
	}
	return fmt.Errorf("CryptUnprotectData failed (%s): %w", reason, err)
}
