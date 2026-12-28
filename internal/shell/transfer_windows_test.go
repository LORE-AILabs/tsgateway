//go:build windows

package shell

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsTransferHandlePlacementAndLinkIsolation(t *testing.T) {
	root := t.TempDir()
	parent, err := openNamedWorkDir(root, workDirAccess)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(parent)
	held, failure := readHeldDirectory(parent, false)
	if failure != nil {
		t.Fatal(failure)
	}
	w := winTransferRoot{guard: &workDirGuard{rootHandle: parent, root: held}, dosRoot: root}
	defer w.Close()
	var id os.FileInfo
	if err := w.CreateStaging("test.part", &id); err != nil {
		t.Fatal(err)
	}
	check := func() error { return nil }
	if err := w.WriteStagingAt("test.part", 0, []byte("hello"), id, check); err != nil {
		t.Fatal(err)
	}
	if _, sum, err := w.HashStaging("test.part", id, check); err != nil || sum != sha256Hex([]byte("hello")) {
		t.Fatalf("hash=%q err=%v", sum, err)
	}
	src := filepath.Join(root, internalUploadsDirName, "test.part")
	if err := os.Rename(src, src+".different"); err == nil {
		t.Fatal("exclusive source was replaceable")
	}
	if err := w.CommitStaging("test.part", []string{"out"}, false, check); err != nil {
		t.Fatal(err)
	}
	if err := w.verified.Close(); err != nil {
		t.Fatal(err)
	}
	w.verified = nil
	dst := filepath.Join(root, "out")
	if fi, err := os.Stat(dst); err != nil || !os.SameFile(id, fi) {
		t.Fatal("placed file identity mismatch")
	}
	if err := os.Link(dst, filepath.Join(root, "other")); err != nil {
		t.Fatal(err)
	}
	if f, _, _, err := w.OpenForRead([]string{"other"}); err == nil {
		f.Close()
		t.Fatal("hard link accepted")
	}
}
