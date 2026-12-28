package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LORE-AILabs/tsgateway/internal/fsutil"
)

func TestAuditWriteAndRotationFailuresVisible(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := l.file.Close(); err != nil {
		t.Fatal(err)
	}
	l.Record(Event{Kind: "test"})
	if !strings.Contains(fsutil.LastStorageFailure(), "audit write") {
		t.Fatal("missing write diagnostic")
	}
	l.file = nil
	if err := l.openFile(); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path+".1", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path+".1", "keep"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	l.written = maxFileBytes
	l.Record(Event{Kind: "test"})
	if !strings.Contains(fsutil.LastStorageFailure(), "audit rotation") {
		t.Fatal("missing rotation diagnostic")
	}
}
