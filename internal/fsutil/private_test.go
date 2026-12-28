package fsutil

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestOpenPrivateFilePreservesPathErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	if f, err := OpenPrivateFile(path, os.O_RDONLY); !os.IsNotExist(err) {
		if f != nil {
			_ = f.Close()
		}
		t.Fatalf("open missing file error = %v, want os.IsNotExist", err)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if f, err := OpenPrivateFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY); !os.IsExist(err) {
		if f != nil {
			_ = f.Close()
		}
		t.Fatalf("exclusive create error = %v, want os.IsExist", err)
	}
}

func TestEnsurePrivateDirProtectionPolicy(t *testing.T) {
	protectErr := errors.New("cannot apply owner DACL")
	readErr := errors.New("cannot read DACL")
	tests := []struct {
		name       string
		existed    bool
		protectErr error
		beforeErr  error
		afterErr   error
		wantCalls  []string
		wantError  error
	}{
		{
			name:    "existing directory retains clean DACL",
			existed: true, protectErr: protectErr,
			wantCalls: []string{"verify", "protect", "verify", "warn"},
		},
		{
			name:    "existing directory rejects unverifiable state before repair",
			existed: true, beforeErr: readErr,
			wantCalls: []string{"verify"}, wantError: readErr,
		},
		{
			name:    "failed protection requires fresh verification",
			existed: true, protectErr: protectErr, afterErr: readErr,
			wantCalls: []string{"verify", "protect", "verify"}, wantError: readErr,
		},
		{
			name:       "new directory requires protection",
			protectErr: protectErr,
			wantCalls:  []string{"protect"}, wantError: protectErr,
		},
		{
			name:    "successful protection requires verification",
			existed: true, afterErr: readErr,
			wantCalls: []string{"verify", "protect", "verify"}, wantError: readErr,
		},
		{
			name:      "new directory requires owner verification",
			afterErr:  readErr,
			wantCalls: []string{"protect", "verify"}, wantError: readErr,
		},
		{
			name:      "successful protection and verification",
			existed:   true,
			wantCalls: []string{"verify", "protect", "verify"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "parent", "state")
			if tt.existed {
				if err := os.MkdirAll(dir, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			var calls []string
			previousWarning := OnPrivateDirWarning
			t.Cleanup(func() { OnPrivateDirWarning = previousWarning })
			OnPrivateDirWarning = func(path string, err error) {
				calls = append(calls, "warn")
				if path != dir || !errors.Is(err, protectErr) {
					t.Errorf("warning = (%q, %v), want (%q, %v)", path, err, dir, protectErr)
				}
			}
			protect := func(path string) error {
				calls = append(calls, "protect")
				if info, err := os.Stat(path); err != nil || !info.IsDir() || path != dir {
					t.Fatalf("protection called for %q, stat = %v, %v", path, info, err)
				}
				return tt.protectErr
			}
			verify := func(path string) error {
				calls = append(calls, "verify")
				if path != dir {
					t.Errorf("verification path = %q, want %q", path, dir)
				}
				if len(calls) == 1 {
					return tt.beforeErr
				}
				return tt.afterErr
			}
			err := ensurePrivateDir(dir, protect, verify)
			if !errors.Is(err, tt.wantError) {
				t.Errorf("error = %v, want %v", err, tt.wantError)
			}
			if tt.wantError != nil && tt.protectErr != nil && !errors.Is(err, tt.protectErr) {
				t.Errorf("error = %v, want original protection error %v", err, tt.protectErr)
			}
			if !slices.Equal(calls, tt.wantCalls) {
				t.Errorf("calls = %v, want %v", calls, tt.wantCalls)
			}
		})
	}
}

func TestCheckPrivateDirDACL(t *testing.T) {
	const operator = "S-1-5-21-1-2-3-1001"
	const shellUser = "S-1-5-21-1-2-3-1002"
	for _, sid := range []string{"S-1-1-0", "S-1-5-32-545", "S-1-5-11", "S-1-5-7", shellUser, "S-1-5-32-551"} {
		for _, mask := range []uint32{fileWriteData, fileAppendData, 0x10, 0x40, 0x100, writeDACL, writeOwner, deleteAccess, genericWrite, genericAll, 0x1f01ff} {
			entries := []daclACE{{sid: sid, mask: mask, allow: true}}
			if err := checkPrivateDirDACL(operator, operator, entries); err == nil || !strings.Contains(err.Error(), sid) {
				t.Errorf("allow ACE for %s with mask %#x gave %v", sid, mask, err)
			}
		}
	}
	entries := []daclACE{
		{sid: "S-1-1-0", mask: genericAll, allow: false},
		{sid: shellUser, mask: 0x80000000, allow: true}, // GENERIC_READ
		{sid: operator, mask: genericAll, allow: true},
		{sid: "S-1-5-18", mask: genericAll, allow: true},
		{sid: "S-1-5-32-544", mask: genericAll, allow: true},
	}
	for _, owner := range []string{operator, "S-1-5-18", "S-1-5-32-544"} {
		if err := checkPrivateDirDACL(operator, owner, entries); err != nil {
			t.Errorf("trusted owner %s: %v", owner, err)
		}
	}
	for _, owner := range []string{"", shellUser, "S-1-1-0"} {
		if err := checkPrivateDirDACL(operator, owner, entries); err == nil {
			t.Errorf("accepted untrusted owner %q with clean DACL", owner)
		}
	}
	if err := checkPrivateDirDACL("", "S-1-5-18", nil); err == nil {
		t.Error("accepted missing process user SID")
	}
}

func TestSetDACLWithFallback(t *testing.T) {
	handleErr := errors.New("SetSecurityInfo failed")
	pathErr := errors.New("SetNamedSecurityInfoW failed")
	for _, tt := range []struct {
		name      string
		errors    [2]error
		wantCalls []string
	}{
		{"handle succeeds", [2]error{nil, pathErr}, []string{"handle"}},
		{"path succeeds", [2]error{handleErr, nil}, []string{"handle", "path"}},
		{"both fail", [2]error{handleErr, pathErr}, []string{"handle", "path"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var calls []string
			err := setDACLWithFallback(func() error {
				calls = append(calls, "handle")
				return tt.errors[0]
			}, func() error {
				calls = append(calls, "path")
				return tt.errors[1]
			})
			if !slices.Equal(calls, tt.wantCalls) {
				t.Errorf("calls = %v, want %v", calls, tt.wantCalls)
			}
			if tt.errors[0] != nil && tt.errors[1] != nil {
				if !errors.Is(err, handleErr) || !errors.Is(err, pathErr) {
					t.Errorf("error = %v, want both operations' errors", err)
				}
			} else if err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}
