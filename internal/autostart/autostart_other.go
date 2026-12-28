//go:build !windows

package autostart

import "errors"

func Command() (string, error) { return "", errors.New("autostart unsupported on this platform") }
func Enabled() bool            { return false }
func Set(enable bool) error    { return errors.New("autostart unsupported on this platform") }
func Supported() bool          { return false }
func Migrate() error { return nil }
