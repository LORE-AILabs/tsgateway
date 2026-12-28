//go:build !windows

package netutil

import "syscall"

func exclusiveControl(network, address string, c syscall.RawConn) error {
	return nil
}
