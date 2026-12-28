//go:build windows

package sysinfo

import (
	"fmt"
	"regexp"
	"syscall"
	"unsafe"
)

var (
	modKernel32Sys             = syscall.NewLazyDLL("kernel32.dll")
	procGetPhysicallyInstalled = modKernel32Sys.NewProc("GetPhysicallyInstalledSystemMemory")
	modAdvapi32Sys             = syscall.NewLazyDLL("advapi32.dll")
	procRegOpenKeyExW          = modAdvapi32Sys.NewProc("RegOpenKeyExW")
	procRegQueryValueExW       = modAdvapi32Sys.NewProc("RegQueryValueExW")
	procRegCloseKey            = modAdvapi32Sys.NewProc("RegCloseKey")
	modNtdll                   = syscall.NewLazyDLL("ntdll.dll")
	procRtlGetVersion          = modNtdll.NewProc("RtlGetVersion")
	driverVersionPattern       = regexp.MustCompile(`^\d+(?:\.\d+){1,4}$`)
)

const (
	hkeyLocalMachine = 0x80000002
	keyRead          = 0x20019
	keyWow6464Key    = 0x0100
	regSZ            = 1
)

type rtlOSVersionInfoW struct {
	dwOSVersionInfoSize uint32
	dwMajorVersion      uint32
	dwMinorVersion      uint32
	dwBuildNumber       uint32
	dwPlatformId        uint32
	szCSDVersion        [128]uint16
}

func osVersionString() string {
	var info rtlOSVersionInfoW
	info.dwOSVersionInfoSize = uint32(unsafe.Sizeof(info))
	if r, _, _ := procRtlGetVersion.Call(uintptr(unsafe.Pointer(&info))); r == 0 {
		return fmt.Sprintf("Windows %d.%d.%d", info.dwMajorVersion, info.dwMinorVersion, info.dwBuildNumber)
	}
	return "Windows"
}

func installedRAM() *uint64 {
	var kb uint64
	if r, _, _ := procGetPhysicallyInstalled.Call(uintptr(unsafe.Pointer(&kb))); r != 0 && kb > 0 {
		bytes := kb * 1024
		return &bytes
	}
	return nil
}

func adrenalinVersion() *string {
	subKey, err := syscall.UTF16PtrFromString(`SOFTWARE\AMD\CN`)
	if err != nil {
		return nil
	}
	var handle uintptr
	ret, _, _ := procRegOpenKeyExW.Call(
		hkeyLocalMachine,
		uintptr(unsafe.Pointer(subKey)),
		0,
		keyRead|keyWow6464Key,
		uintptr(unsafe.Pointer(&handle)),
	)
	if ret != 0 {
		return nil
	}
	defer procRegCloseKey.Call(handle)

	valName, err := syscall.UTF16PtrFromString("RadeonSoftwareVersion")
	if err != nil {
		return nil
	}
	var valType uint32
	var buf [128]uint16
	size := uint32(len(buf) * 2)
	ret, _, _ = procRegQueryValueExW.Call(
		handle,
		uintptr(unsafe.Pointer(valName)),
		0,
		uintptr(unsafe.Pointer(&valType)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if ret != 0 || valType != regSZ {
		return nil
	}
	v := syscall.UTF16ToString(buf[:])
	if !driverVersionPattern.MatchString(v) {
		return nil
	}
	return &v
}
