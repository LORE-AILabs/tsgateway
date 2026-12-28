//go:build windows

package shell

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unicode/utf8"

	"golang.org/x/sys/windows"
)

const testScriptUserSID = "S-1-5-21-1-2-3-1001"

func newTestScript(t *testing.T, root, script string) *tempScriptFile {
	t.Helper()
	h, err := openNamedWorkDir(root, workDirAccess)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { windows.CloseHandle(h) })
	held, failure := readHeldDirectory(h, true)
	if failure != nil {
		t.Fatal(failure)
	}
	s, err := createTempScriptFile(&workDirGuard{rootHandle: h, root: held}, root, testScriptUserSID, script)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestTempScriptProtectionWindows(t *testing.T) {
	root := t.TempDir()
	s := newTestScript(t, root, "exit 0")
	defer func() {
		s.cleanup()
		if _, err := os.Lstat(s.path); !os.IsNotExist(err) {
			t.Errorf("script not removed: %v", err)
		}
	}()
	if err := verifyScriptsDirOwner(s.dir, testScriptUserSID); err == nil {
		t.Fatal("accepted a different directory owner")
	}
	// A reader that does not share writes or deletes must still succeed.
	reader, err := s.openVerified(windows.GENERIC_READ, windows.FILE_SHARE_READ)
	if err != nil {
		t.Fatal(err)
	}
	windows.CloseHandle(reader)
	// Another launch must be able to use the same protected directory.
	other := newTestScript(t, root, "exit 1")
	other.cleanup()

	for _, tc := range []struct {
		path   string
		access uint32
	}{
		{s.path, windows.GENERIC_WRITE},
		{s.path, windows.DELETE},
		{filepath.Dir(s.path), windows.DELETE},
	} {
		ptr, err := windows.UTF16PtrFromString(tc.path)
		if err != nil {
			t.Fatal(err)
		}
		const share = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
		h, err := windows.CreateFile(ptr, tc.access, share, nil, windows.OPEN_EXISTING, workDirFlags, 0)
		if err == nil {
			windows.CloseHandle(h)
		}
		if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
			t.Fatalf("open %q with access %#x: got %v, want sharing violation", tc.path, tc.access, err)
		}
	}
}

// scriptFileIDOf returns the verified file identity of an existing file,
// using the same checks production applies to temporary scripts.
func scriptFileIDOf(t *testing.T, path string) fileIdentity {
	t.Helper()
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(ptr, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	id, err := scriptFileIdentity(h)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestTempScriptReplacementWindows(t *testing.T) {
	// The behavior under test is identity verification: openVerified and
	// remove must refuse a file whose identity differs from the recorded
	// one, for that reason, and must leave the replacement untouched.
	// Build the replaced state in a separate, unprotected directory with
	// an independent fixture. Simulating the replacement inside the
	// protected scripts directory conflates fixture setup with the
	// protection itself — the directory handle held by the fixture
	// (FILE_SHARE_READ only) can block the setup rename before identity
	// verification is even reached. The protected directory's locking
	// behavior is covered separately by TestTempScriptProtectionWindows.
	dir := t.TempDir()
	path := filepath.Join(dir, "exec-fixture.ps1")
	original := formatPowerShellScriptFile("exit 0" + powerShellEpilogue)
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	origID := scriptFileIDOf(t, path)

	// Simulate replacement: move the original aside and write a new file
	// at the same path.
	if err := os.Rename(path, path+".original"); err != nil {
		t.Fatal(err)
	}
	replacement := formatPowerShellScriptFile("exit 9" + powerShellEpilogue)
	if err := os.WriteFile(path, replacement, 0600); err != nil {
		t.Fatal(err)
	}
	// The fixture is only meaningful if the replacement really carries a
	// different file identity; confirm that explicitly so the refusals
	// below are attributable to the identity mismatch itself, not to
	// sharing or protection side effects.
	if replID := scriptFileIDOf(t, path); replID == origID {
		t.Fatal("fixture invalid: replacement has the same file identity as the original")
	}

	s := &tempScriptFile{path: path, id: origID}
	if h, err := s.openVerified(windows.GENERIC_READ, windows.FILE_SHARE_READ); err == nil {
		windows.CloseHandle(h)
		t.Fatal("accepted replacement for execution")
	} else if !strings.Contains(err.Error(), "temporary script identity changed") {
		t.Fatalf("openVerified refused for an unexpected reason: %v", err)
	}
	if err := s.remove(); err == nil {
		t.Fatal("accepted replacement for deletion")
	} else if !strings.Contains(err.Error(), "temporary script identity changed") {
		t.Fatalf("remove refused for an unexpected reason: %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, replacement) {
		t.Fatalf("replacement changed: %q, %v", got, err)
	}
}

func TestPowerShellLoaderLiveWindows(t *testing.T) {
	exe, err := resolveShellBinary("powershell.exe")
	if err != nil {
		t.Skipf("powershell.exe unavailable: %v", err)
	}

	// Keep the protected script path within the logon command-line limit.
	root, err := os.MkdirTemp("", "tgw")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })

	runScript := func(t *testing.T, relDir, script string) (int, string, string) {
		t.Helper()
		dir := root
		if relDir != "" {
			dir = filepath.Join(dir, relDir)
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatalf("mkdir %s: %v", dir, err)
			}
		}
		s := newTestScript(t, dir, script)
		defer s.cleanup()

		cmdLine, err := buildPowerShellFileInvocation(exe, s.path)
		if err != nil {
			t.Fatalf("buildPowerShellFileInvocation: %v", err)
		}
		cmd := exec.Command(exe)
		cmd.SysProcAttr = &syscall.SysProcAttr{
			CmdLine:       cmdLine,
			HideWindow:    true,
			CreationFlags: createNoWindow,
		}
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		runErr := cmd.Run()
		code := 0
		if runErr != nil {
			var exitErr *exec.ExitError
			if !errors.As(runErr, &exitErr) {
				t.Fatalf("run powershell.exe: %v", runErr)
			}
			code = exitErr.ExitCode()
		}
		return code, stdout.String(), stderr.String()
	}

	for _, tc := range []struct {
		script string
		code   int
	}{
		{"cmd /c exit 0\nWrite-Error 'failure'", 1},
		{"cmd /c exit 7\nWrite-Output 'success'", 0},
		{"cmd /c exit 7\nWrite-Error 'failure'", 1},
		{"Start-Job { throw 'failure' } | Out-Null", 1},
	} {
		code, _, stderr := runScript(t, "", tc.script)
		if code != tc.code {
			t.Errorf("%q: exit %d, want %d (%s)", tc.script, code, tc.code, stderr)
		}
	}

	t.Run("native_command_exit_code_7", func(t *testing.T) {
		code, _, _ := runScript(t, "", "cmd /c exit 7\n")
		if code != 7 {
			t.Fatalf("exit code = %d, want 7", code)
		}
	})

	t.Run("explicit_exit_3", func(t *testing.T) {
		code, _, _ := runScript(t, "", "exit 3\n")
		if code != 3 {
			t.Fatalf("exit code = %d, want 3", code)
		}
	})

	t.Run("explicit_exit_0_overrides_native_failure", func(t *testing.T) {
		code, _, _ := runScript(t, "", "cmd /c exit 7\nexit 0\n")
		if code != 0 {
			t.Fatalf("exit code = %d, want 0", code)
		}
	})

	t.Run("throw_exits_1_with_utf8_stderr", func(t *testing.T) {
		code, _, stderr := runScript(t, "", "throw \"日本語例外\"\n")
		if code != 1 {
			t.Fatalf("exit code = %d, want 1 (stderr=%q)", code, stderr)
		}
		if !utf8.ValidString(stderr) || strings.ContainsRune(stderr, utf8.RuneError) || !strings.Contains(stderr, "日本語例外") {
			t.Fatalf("expected valid UTF-8 Japanese stderr, got %q", stderr)
		}
	})

	t.Run("utf8_japanese_stdout_without_bom", func(t *testing.T) {
		code, stdout, stderr := runScript(t, "", "Write-Output \"こんにちは\"\n")
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, stderr)
		}
		if strings.HasPrefix(stdout, utf8BOM) {
			t.Fatalf("unexpected UTF-8 BOM prefix in stdout: %x", []byte(stdout))
		}
		if !utf8.ValidString(stdout) || strings.ContainsRune(stdout, utf8.RuneError) || strings.TrimSpace(stdout) != "こんにちは" {
			t.Fatalf("stdout = %q, want %q", stdout, "こんにちは")
		}
	})

	t.Run("write_error_utf8_stderr_exits_1", func(t *testing.T) {
		code, _, stderr := runScript(t, "", "Write-Error \"日本語エラー\"\n")
		if code != 1 {
			t.Fatalf("exit code = %d, want 1 (stderr=%q)", code, stderr)
		}
		if !utf8.ValidString(stderr) || strings.ContainsRune(stderr, utf8.RuneError) || !strings.Contains(stderr, "日本語エラー") {
			t.Fatalf("expected valid UTF-8 Japanese stderr, got %q", stderr)
		}
	})

	t.Run("script_level_param_block_preserved", func(t *testing.T) {
		code, stdout, stderr := runScript(t, "", "param([string]$Greeting = \"こんにちは\")\nWrite-Output $Greeting\n")
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, stderr)
		}
		if strings.TrimSpace(stdout) != "こんにちは" {
			t.Fatalf("stdout = %q, want %q", stdout, "こんにちは")
		}
	})

	t.Run("path_with_spaces_and_single_quote", func(t *testing.T) {
		code, stdout, stderr := runScript(t, "sub 'quoted' dir", "Write-Output \"OK日本語\"\n")
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, stderr)
		}
		if strings.TrimSpace(stdout) != "OK日本語" {
			t.Fatalf("stdout = %q, want %q", stdout, "OK日本語")
		}
	})
}
