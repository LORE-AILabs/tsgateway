package shell

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/LORE-AILabs/tsgateway/internal/config"
)

var errCredentialNotFound = errors.New("credential not found in Windows Credential Manager")

type credentialReader func(target string) (username string, passUTF16 []uint16, err error)

func credentialTargets(target string) []string {
	target = strings.TrimSpace(target)
	if strings.EqualFold(target, config.DefaultCredentialTarget) {
		return []string{target, config.LegacyCredentialTarget}
	}
	return []string{target}
}

func readCredentialWithFallback(target string, read credentialReader) (string, []uint16, error) {
	for _, name := range credentialTargets(target) {
		user, pass, err := read(name)
		if !errors.Is(err, errCredentialNotFound) {
			return user, pass, err
		}
	}
	return "", nil, errCredentialNotFound
}

func deleteCredentialAndVerify(target string, remove func(string) error, read credentialReader) error {
	// Remove the fallback first so deleting the current entry doesn't expose it.
	var deleteErr error
	for _, name := range slices.Backward(credentialTargets(target)) {
		deleteErr = errors.Join(deleteErr, remove(name))
	}
	if deleteErr != nil {
		return deleteErr
	}

	_, pass, err := readCredentialWithFallback(target, read)
	clear(pass)
	if errors.Is(err, errCredentialNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("verify credential deletion: %w", err)
	}
	return errors.New("credential still readable after deletion")
}
