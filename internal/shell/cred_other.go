//go:build !windows

package shell

import "errors"

func saveGenericCredential(target, username, password string) error {
	return errors.New("Windows Credential Manager is only available on Windows")
}

func deleteGenericCredential(target string) error {
	return errors.New("Windows Credential Manager is only available on Windows")
}

func hasGenericCredential(target string) (bool, string) {
	return false, ""
}
