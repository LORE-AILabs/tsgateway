//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly || solaris

package config

import (
	"os"

	"golang.org/x/sys/unix"
)

func lockStateFile(f *os.File) error {
	return unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
}
