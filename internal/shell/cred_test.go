package shell

import (
	"errors"
	"maps"
	"testing"

	"github.com/LORE-AILabs/tsgateway/internal/config"
)

func TestDeleteCredentialAndVerify(t *testing.T) {
	const current, legacy = config.DefaultCredentialTarget, config.LegacyCredentialTarget
	deleteErr := errors.New("delete denied")
	for _, tt := range []struct {
		name       string
		configured string
		stored     []string
		wantRead   string
		failDelete string
		wantLeft   map[string]bool
	}{
		{name: "current only", stored: []string{current}, wantRead: current},
		{name: "legacy only", stored: []string{legacy}, wantRead: legacy},
		{name: "both", stored: []string{current, legacy}, wantRead: current},
		{name: "already absent"},
		{name: "legacy setting", configured: legacy, stored: []string{current, legacy}, wantRead: current},
		{
			name: "current delete fails", stored: []string{current, legacy}, wantRead: current,
			failDelete: current, wantLeft: map[string]bool{current: true},
		},
		{
			name: "legacy delete fails", stored: []string{current, legacy}, wantRead: current,
			failDelete: legacy, wantLeft: map[string]bool{legacy: true},
		},
		{
			name: "custom target", configured: "custom", stored: []string{"custom", current, legacy},
			wantRead: "custom", wantLeft: map[string]bool{current: true, legacy: true},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			target := config.ShellConfig{CredentialTarget: tt.configured}.EffectiveCredentialTarget()
			stored := make(map[string]bool)
			for _, name := range tt.stored {
				stored[name] = true
			}
			read := func(name string) (string, []uint16, error) {
				if !stored[name] {
					return "", nil, errCredentialNotFound
				}
				return name, []uint16{1, 0}, nil
			}
			remove := func(name string) error {
				if name == tt.failDelete {
					return deleteErr
				}
				delete(stored, name)
				return nil
			}

			user, pass, err := readCredentialWithFallback(target, read)
			clear(pass)
			if user != tt.wantRead || (err != nil && !errors.Is(err, errCredentialNotFound)) {
				t.Fatalf("before deletion: user = %q, error = %v, want %q", user, err, tt.wantRead)
			}
			err = deleteCredentialAndVerify(target, remove, read)
			if tt.failDelete != "" {
				if !errors.Is(err, deleteErr) {
					t.Errorf("delete error = %v, want %v", err, deleteErr)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if !maps.Equal(stored, tt.wantLeft) {
				t.Errorf("remaining targets = %v, want %v", stored, tt.wantLeft)
			}
		})
	}
}

func TestDeleteCredentialRequiresConfirmedAbsence(t *testing.T) {
	readErr := errors.New("read denied")
	for _, target := range []string{config.DefaultCredentialTarget, config.LegacyCredentialTarget} {
		t.Run(target, func(t *testing.T) {
			remove := func(string) error { return nil }
			pass := []uint16{1, 0}
			read := func(name string) (string, []uint16, error) {
				if name != target {
					return "", nil, errCredentialNotFound
				}
				return "user", pass, nil
			}
			if err := deleteCredentialAndVerify(config.DefaultCredentialTarget, remove, read); err == nil {
				t.Error("deletion succeeded with a readable credential")
			}
			if pass[0] != 0 {
				t.Error("verification password was not cleared")
			}
			read = func(name string) (string, []uint16, error) {
				if name != target {
					return "", nil, errCredentialNotFound
				}
				return "", nil, readErr
			}
			if err := deleteCredentialAndVerify(config.DefaultCredentialTarget, remove, read); !errors.Is(err, readErr) {
				t.Errorf("verification error = %v, want %v", err, readErr)
			}
		})
	}
}
