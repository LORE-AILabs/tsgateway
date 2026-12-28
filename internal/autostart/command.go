package autostart

import "strings"

// Match only the whole sign-in command. Never remove a wrapper or another installation.
func matchesCommand(got, quoted string) bool {
	got = strings.TrimSpace(got)
	return strings.EqualFold(got, quoted) || strings.EqualFold(got, strings.Trim(quoted, `"`))
}
