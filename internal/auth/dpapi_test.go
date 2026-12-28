package auth

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/LORE-AILabs/tsgateway/internal/fsutil"
)

func TestDecodeDPAPIBlobEncodings(t *testing.T) {
	blob := append(append([]byte{}, dpapiBlobSignature...), 0xfa, 0xfb, 0xfc, 0x10, 0x20, 0x30)
	cases := map[string]string{
		"colon base64":    ":" + base64.StdEncoding.EncodeToString(blob),
		"bare base64":     base64.StdEncoding.EncodeToString(blob),
		"equals raw b64":  "=" + base64.RawStdEncoding.EncodeToString(blob),
		"url b64":         base64.URLEncoding.EncodeToString(blob),
		"newline hex":     "\n" + hex.EncodeToString(blob),
		"space upper hex": " " + hex.EncodeToString(blob),
	}
	// Uppercase hex must also decode.
	cases["upper hex"] = ":" + bytes.NewBufferString(hex.EncodeToString(blob)).String()
	for name, payload := range cases {
		got, err := decodeDPAPIBlob(payload)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		want := blob
		if name == "upper hex" {
			want = blob // hex.DecodeString accepts both cases
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s: got %x want %x", name, got, want)
		}
	}
	if _, err := decodeDPAPIBlob(""); err == nil {
		t.Fatal("empty payload must fail")
	}
	if _, err := decodeDPAPIBlob("!!!not-encoded!!!"); err == nil {
		t.Fatal("garbage payload must fail")
	}
}

func TestUnreadableDPAPIMasterIsBackedUpAndReissued(t *testing.T) {
	dir := t.TempDir()
	master := dir + "/token"
	original := "tgw-dpapi-v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
	if err := os.WriteFile(master, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	mgr, result, err := NewManager(master, "", nil, true)
	if err != nil {
		t.Fatalf("NewManager must not fail on unreadable dpapi file: %v", err)
	}
	if mgr == nil || result != MasterRecovered || !mgr.MasterRecovered() {
		t.Fatalf("expected recovery, got mgr=%v result=%v", mgr != nil, result)
	}
	bak, err := os.ReadFile(master + ".dpapi-unreadable.bak")
	if err != nil || string(bak) != original {
		t.Fatalf("backup mismatch: %v %q", err, bak)
	}
	now, err := os.ReadFile(master)
	if err != nil || !strings.HasPrefix(string(now), "sha256:") {
		t.Fatalf("expected verifier file after reissue, got %v %q", err, now)
	}
}

func TestDPAPIRecoveryPreservesBackupsAndOriginalOnFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	original := dpapiMasterPrefix + ":!!!\r\n"
	backup := path + ".dpapi-unreadable.bak"
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	checkFile := func(name, want string) {
		t.Helper()
		if got, err := os.ReadFile(name); err != nil || string(got) != want {
			t.Fatalf("%s changed or missing: %v", name, err)
		}
	}
	if mgr, _, err := NewManager(path, "", nil, false); mgr != nil || !errors.Is(err, errInvalidDPAPIData) {
		t.Fatalf("recovery without creation permission: %v", err)
	}
	checkFile(path, original)
	if _, err := os.Stat(backup); !os.IsNotExist(err) {
		t.Fatal("unexpected backup when recovery disabled")
	}

	writeErr := errors.New("verifier write failed")
	failWrite := func(target string, data []byte, private bool) error {
		checkFile(path, original)
		checkFile(backup, original)
		if target != path || !private || !bytes.HasPrefix(data, []byte("sha256:")) {
			t.Fatal("expected private verifier replacement")
		}
		return writeErr
	}
	m := &Manager{masterPath: path}
	if result, err := m.loadMaster(true, unprotectMasterToken, failWrite); !errors.Is(err, writeErr) || result == MasterRecovered {
		t.Fatalf("failed replacement: result=%v err=%v", result, err)
	}
	checkFile(path, original)
	checkFile(backup, original)

	retry := dpapiMasterPrefix + ":???\n"
	if err := os.WriteFile(path, []byte(retry), 0o600); err != nil {
		t.Fatal(err)
	}
	mgr, result, err := NewManager(path, "", nil, true)
	if err != nil || result != MasterRecovered {
		t.Fatalf("retry: result=%v err=%v", result, err)
	}
	checkFile(backup, original)
	checkFile(backup+".1", retry)
	reloaded, result, err := NewManager(path, "", nil, false)
	if err != nil || result != MasterLoaded || reloaded.masterHash != mgr.masterHash {
		t.Fatalf("reload: result=%v err=%v", result, err)
	}
}

func TestDPAPIMigrationAndDecryptionErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	raw := []byte(dpapiMasterPrefix + ":" + base64.StdEncoding.EncodeToString(dpapiBlobSignature))
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	m := &Manager{masterPath: path}
	checkOriginal := func() {
		t.Helper()
		if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, raw) {
			t.Fatal("decryption failure changed original")
		}
		if _, err := os.Stat(path + ".dpapi-unreadable.bak"); !os.IsNotExist(err) {
			t.Fatal("decryption failure unexpectedly created backup")
		}
	}
	if runtime.GOOS != "windows" {
		if _, _, err := NewManager(path, "", nil, true); err == nil || !strings.Contains(err.Error(), "Windows") {
			t.Fatalf("expected unsupported platform error, got %v", err)
		}
		checkOriginal()
	}
	decryptErr := errors.New("DPAPI unavailable")
	fail := func([]byte) (string, error) { return "", decryptErr }
	if _, err := m.loadMaster(true, fail, fsutil.WriteFileAtomic); !errors.Is(err, decryptErr) {
		t.Fatalf("decryption error lost: %v", err)
	}
	checkOriginal()

	token := strings.Repeat("a", 43)
	decrypt := func([]byte) (string, error) { return token + "\n", nil }
	result, err := m.loadMaster(false, decrypt, fsutil.WriteFileAtomic)
	if err != nil || result != MasterMigrated {
		t.Fatalf("migration: result=%v err=%v", result, err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, masterVerifier(token)) {
		t.Fatal("migration did not preserve credential")
	}
}
