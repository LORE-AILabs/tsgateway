//go:build windows

package netutil

import "syscall"

// soExclusiveAddrUse matches Windows Winsock2 SO_EXCLUSIVEADDRUSE (~SO_REUSEADDR).
const soExclusiveAddrUse = ^int(syscall.SO_REUSEADDR)

func exclusiveControl(network, address string, c syscall.RawConn) error {
	var sockErr error
	if err := c.Control(func(fd uintptr) {
		sockErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, soExclusiveAddrUse, 1)
	}); err != nil {
		return err
	}
	return sockErr
}
