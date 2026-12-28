//go:build windows

package fsutil

import (
	"encoding/binary"
	"testing"
)

func TestParseDACLACE(t *testing.T) {
	for _, tt := range []struct {
		name      string
		aceType   byte
		sidOffset int
		allow     bool
	}{
		{"allow", 0x00, 8, true},
		{"deny", 0x01, 8, false},
		{"callback object allow with both GUIDs", 0x0b, 44, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ace := make([]byte, tt.sidOffset+12)
			ace[0] = tt.aceType
			binary.LittleEndian.PutUint32(ace[4:8], genericWrite)
			if tt.sidOffset > 8 {
				binary.LittleEndian.PutUint32(ace[8:12], 3)
			}
			copy(ace[tt.sidOffset:], []byte{1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0}) // S-1-1-0
			got, err := parseDACLACE(3, ace)
			want := daclACE{index: 3, sid: "S-1-1-0", mask: genericWrite, allow: tt.allow}
			if err != nil || got != want {
				t.Fatalf("parsed ACE = %+v, error = %v, want %+v", got, err, want)
			}
			if _, err := parseDACLACE(3, ace[:len(ace)-1]); err == nil {
				t.Fatal("truncated SID was accepted")
			}
		})
	}
	if _, err := parseDACLACE(0, []byte{0xff, 0, 4, 0}); err == nil {
		t.Fatal("unsupported ACE was ignored")
	}
}
