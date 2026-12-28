//go:build !windows

package selfrestart

import "testing"

// Job Object breakaway refusal is Windows-specific; on other platforms a
// Spawn error is never that refusal, so callers fall through to their
// strict error-shape checks.
func verifyJobRefusal(t *testing.T, err error) bool {
	t.Helper()
	return false
}
