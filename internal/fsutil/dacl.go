package fsutil

import (
	"errors"
	"fmt"
)

// Windows file access bits used by the existing-directory DACL policy.
const (
	fileWriteData       = 0x00000002
	fileAppendData      = 0x00000004
	fileWriteEA         = 0x00000010
	fileDeleteChild     = 0x00000040
	fileWriteAttributes = 0x00000100
	deleteAccess        = 0x00010000
	writeDACL           = 0x00040000
	writeOwner          = 0x00080000
	genericAll          = 0x10000000
	genericWrite        = 0x40000000
	writeAccess         = fileWriteData | fileAppendData | fileWriteEA | fileDeleteChild | fileWriteAttributes |
		deleteAccess | writeDACL | writeOwner | genericAll | genericWrite
)

type daclACE struct {
	index int
	sid   string
	mask  uint32
	allow bool
}

func checkPrivateDirDACL(operator, owner string, entries []daclACE) error {
	if operator == "" {
		return errors.New("missing process user SID")
	}
	trusted := func(sid string) bool {
		// Match the shell workdir trust boundary: operator, SYSTEM and Administrators.
		return sid == operator || sid == "S-1-5-18" || sid == "S-1-5-32-544"
	}
	if !trusted(owner) {
		return fmt.Errorf("untrusted directory owner SID %q", owner)
	}
	for _, ace := range entries {
		if ace.allow && ace.mask&writeAccess != 0 && !trusted(ace.sid) {
			return fmt.Errorf("allow ACE %d grants write access to untrusted SID %s, mask %#08x", ace.index, ace.sid, ace.mask)
		}
	}
	return nil
}

func setDACLWithFallback(setByHandle, setByPath func() error) error {
	if handleErr := setByHandle(); handleErr != nil {
		if pathErr := setByPath(); pathErr != nil {
			return errors.Join(handleErr, pathErr)
		}
	}
	return nil
}
