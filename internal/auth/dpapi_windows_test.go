//go:build windows

package auth

import (
	"errors"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

func TestDPAPICallErrorsKeepCauseAndDoNotTriggerRecovery(t *testing.T) {
	for _, tc := range []struct {
		code syscall.Errno
		want string
	}{
		{windows.ERROR_RETRY, "temporary failure"},
		{syscall.Errno(windows.NTE_BAD_KEY_STATE), "Windows user and key access"},
		{windows.ERROR_INVALID_DATA, "data integrity"},
		{windows.ERROR_GEN_FAILURE, "unknown failure"},
	} {
		err := dpapiCallError(tc.code)
		if !errors.Is(err, tc.code) || errors.Is(err, errInvalidDPAPIData) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("DPAPI error %d: %v", tc.code, err)
		}
	}
}
