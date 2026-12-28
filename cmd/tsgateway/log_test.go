package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRunningAppLogRotates(t *testing.T) {
	l := &appLog{path: filepath.Join(t.TempDir(), "gateway.log")}
	defer l.Close()
	if _, err := l.Write(make([]byte, 256<<10)); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Write([]byte("next")); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(l.path + ".1"); err != nil || fi.Size() != 256<<10 {
		t.Fatal("old file missing")
	}
	if data, err := os.ReadFile(l.path); err != nil || string(data) != "next" {
		t.Fatal("new record missing")
	}
}
