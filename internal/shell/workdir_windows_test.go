//go:build windows

package shell

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsWorkDirRelativeHandle(t *testing.T) {
	root := t.TempDir()
	child := filepath.Join(root, "Mixed Case Directory")
	if err := os.Mkdir(child, 0o700); err != nil {
		t.Fatal(err)
	}
	parent, err := openNamedWorkDir(root, workDirAccess)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(parent)
	mixedCase, err := openRelativeWorkDir(parent, "mixed case directory")
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(mixedCase)
	exact, err := openNamedWorkDir(child, workDirAccess)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(exact)
	got, failure := readHeldDirectory(mixedCase, false)
	if failure != nil {
		t.Fatalf("relative handle: %+v", failure.failure())
	}
	want, failure := readHeldDirectory(exact, false)
	if failure != nil {
		t.Fatalf("absolute handle: %+v", failure.failure())
	}
	if got.id != want.id || !want.final.contains(got.final) || len(got.final.parts) != len(want.final.parts) {
		t.Fatalf("relative directory differs from absolute directory: %+v vs %+v", got, want)
	}
}
