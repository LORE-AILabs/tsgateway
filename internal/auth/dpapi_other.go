//go:build !windows

package auth

import "errors"

// unprotectMasterToken is only meaningful on Windows, where DPAPI lives.
func unprotectMasterToken(blob []byte) (string, error) {
	return "", errors.New("dpapi-protected master token can only be read on Windows")
}
