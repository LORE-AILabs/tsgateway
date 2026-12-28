package selfrestart

import (
	"strconv"
	"strings"
)

// WaitPIDFlag is the internal CLI flag passed to a restarted successor process
// so it waits for the exiting parent PID before acquiring locks or binding ports.
const WaitPIDFlag = "wait-pid"

// valueFlagsToStrip are transient or one-shot value-taking flags that must not be
// forwarded to a restarted successor process.
var valueFlagsToStrip = map[string]bool{
	WaitPIDFlag:       true,
	"release-job":     true,
	"release-service": true,
}

// boolFlagsToStrip are one-shot maintenance/query flags that must not be
// forwarded to a restarted successor process.
var boolFlagsToStrip = map[string]bool{
	"init-token": true,
	"token-path": true,
	"version":    true,
}

// BuildChildArgs constructs the CLI argument list for a restarted successor process.
// Persistent startup flags (such as --console) are preserved while --wait-pid and
// one-shot maintenance flags are stripped ONLY in the flag-parsed prefix (before the
// first positional argument or "--" terminator). The new --wait-pid <parentPID> flag
// is inserted right before any positional tail so Go's flag.FlagSet always parses it
// and leaves the unparsed tail unchanged.
func BuildChildArgs(origArgs []string, parentPID int) []string {
	out := make([]string, 0, len(origArgs)+2)
	var tail []string
	for i := 0; i < len(origArgs); i++ {
		arg := origArgs[i]
		// Go's flag.FlagSet stops parsing at "--" or the first non-flag positional token
		// (including "" or a bare "-"). Preserve the entire unparsed tail verbatim.
		if arg == "--" || len(arg) < 2 || arg[0] != '-' {
			tail = origArgs[i:]
			break
		}
		name := strings.TrimLeft(arg, "-")
		eqIdx := strings.IndexByte(name, '=')
		hasEq := eqIdx >= 0
		if hasEq {
			name = name[:eqIdx]
		}
		if valueFlagsToStrip[name] {
			if !hasEq && i+1 < len(origArgs) {
				i++ // skip separate flag value
			}
			continue
		}
		if boolFlagsToStrip[name] {
			continue
		}
		out = append(out, arg)
	}
	if parentPID > 0 {
		out = append(out, "--"+WaitPIDFlag, strconv.Itoa(parentPID))
	}
	if len(tail) > 0 {
		out = append(out, tail...)
	}
	return out
}
