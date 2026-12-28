//go:build !windows

package sysinfo

import "runtime"

func osVersionString() string   { return runtime.GOOS }
func installedRAM() *uint64     { return nil }
func adrenalinVersion() *string { return nil }
