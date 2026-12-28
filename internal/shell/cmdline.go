package shell

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf16"
)

// CreateProcessWithLogonW enforces a 1024-WCHAR RPC limit on lpCommandLine.
// Keep a safety margin for the null terminator.
const maxDirectLogonCmdLineUTF16 = 960

const (
	internalScriptsDirName = ".tgw-scripts"
	internalUploadsDirName = ".tgw-uploads"
	utf8BOM                = "\xef\xbb\xbf"
)

func encodePowerShellCommand(script string) string {
	u16 := utf16.Encode([]rune(script))
	raw := make([]byte, len(u16)*2)
	for i, v := range u16 {
		binary.LittleEndian.PutUint16(raw[i*2:], v)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func isPrintableASCII(s string) bool {
	for _, r := range s {
		if r < 0x20 || r > 0x7e {
			return false
		}
	}
	return true
}

// formatPowerShellASCIIStringExpr returns a strictly printable-ASCII PowerShell
// expression that evaluates to s without quoting or codepage hazards.
func formatPowerShellASCIIStringExpr(s string) string {
	if isPrintableASCII(s) {
		return "'" + strings.ReplaceAll(s, "'", "''") + "'"
	}
	var b strings.Builder
	b.WriteByte('(')
	started := false
	var asciiRun strings.Builder
	flushASCII := func() {
		if asciiRun.Len() == 0 {
			return
		}
		if started {
			b.WriteByte('+')
		}
		b.WriteByte('\'')
		b.WriteString(strings.ReplaceAll(asciiRun.String(), "'", "''"))
		b.WriteByte('\'')
		asciiRun.Reset()
		started = true
	}
	for _, r := range s {
		if r >= 0x20 && r <= 0x7e {
			asciiRun.WriteRune(r)
			continue
		}
		flushASCII()
		if !started {
			// Ensure the left-most operand is [string] so '+' always concatenates strings.
			b.WriteString("''")
			started = true
		}
		for _, cu := range utf16.Encode([]rune{r}) {
			fmt.Fprintf(&b, "+[char]0x%04x", cu)
		}
	}
	flushASCII()
	b.WriteByte(')')
	return b.String()
}

// formatPowerShellScriptFile encodes a UTF-8 script with a leading UTF-8 BOM so
// Windows PowerShell 5.1 (powershell.exe) parses Unicode/Japanese text reliably
// even under non-UTF-8 OEM/ANSI codepages such as CP932.
func formatPowerShellScriptFile(script string) []byte {
	if strings.HasPrefix(script, utf8BOM) {
		return []byte(script)
	}
	out := make([]byte, len(utf8BOM)+len(script))
	copy(out, utf8BOM)
	copy(out[len(utf8BOM):], script)
	return out
}

// buildPowerShellLoaderScript returns a short, fixed-form, strictly printable-ASCII
// PowerShell loader that:
//  1. Sets $OutputEncoding and [Console]::OutputEncoding to UTF-8 without BOM before
//     invoking the .ps1 file (preventing CP932/OEM mojibake on stdout/stderr under
//     Windows PowerShell 5.1 without interfering with script-level param() blocks).
//  2. Invokes the protected .ps1 file via '&'.
//  3. Propagates explicit exit codes only on failure. A successful
//     invocation must not reuse an earlier native command's failure.
func buildPowerShellLoaderScript(scriptFilePath string) (string, error) {
	if err := validateCmdLinePath(scriptFilePath, "script file"); err != nil {
		return "", err
	}
	pathExpr := formatPowerShellASCIIStringExpr(scriptFilePath)
	loader := "$OutputEncoding=[Text.UTF8Encoding]::new($false);[Console]::OutputEncoding=$OutputEncoding;& " +
		pathExpr +
		";if(!$?){if($LASTEXITCODE){exit $LASTEXITCODE};exit 1};exit 0"
	if !isPrintableASCII(loader) {
		return "", errors.New("PowerShell loader script contains non-ASCII characters")
	}
	return loader, nil
}

// buildPowerShellFileInvocation builds a fixed-form PowerShell -EncodedCommand command line
// that runs the pure-ASCII loader against the protected .ps1 file, bypassing quoting hazards
// and staying well below CreateProcessWithLogonW's 1024-WCHAR RPC limit regardless of script
// length or contents.
func buildPowerShellFileInvocation(exePath, scriptFilePath string) (string, error) {
	if err := validateCmdLinePath(exePath, "shell binary"); err != nil {
		return "", err
	}
	loader, err := buildPowerShellLoaderScript(scriptFilePath)
	if err != nil {
		return "", err
	}
	encoded := encodePowerShellCommand(loader)
	cmdLine := fmt.Sprintf(`"%s" -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -EncodedCommand %s`, exePath, encoded)
	if len(utf16.Encode([]rune(cmdLine))) > maxDirectLogonCmdLineUTF16 {
		return "", fmt.Errorf("PowerShell command line exceeds CreateProcessWithLogonW limit (%d UTF-16 code units)", maxDirectLogonCmdLineUTF16)
	}
	return cmdLine, nil
}

func validateCmdLinePath(path, label string) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("%s path is empty", label)
	}
	if strings.ContainsRune(path, '"') {
		return fmt.Errorf("%s path contains an invalid quote character", label)
	}
	for _, r := range path {
		if r < 0x20 || r == 0x7f {
			return errors.New(label + " path contains a control character")
		}
	}
	return nil
}

// Capture $? inside the script, before returning through the call operator
// (which may reset it). An explicit exit bypasses this epilogue. On normal
// fall-through, drain PowerShell jobs owned by this fresh session. A final
// cmdlet error or failed job must not inherit a stale native success code.
const powerShellEpilogue = `
$__tgwOK=$?
$__tgwCode=0
if(!$__tgwOK){
  $__tgwCode=1
  if($LASTEXITCODE -and !$Error.Count){$__tgwCode=$LASTEXITCODE}
}
foreach($__tgwJob in @(Get-Job)){
  $__tgwJob | Wait-Job | Out-Null
  Receive-Job -Job $__tgwJob
  if(!$? -or $__tgwJob.State -ne 'Completed'){$__tgwCode=1}
}
exit $__tgwCode
`

// writeScriptFileContent writes the UTF-8 BOM formatted PowerShell script to w.
func writeScriptFileContent(w io.Writer, script string) error {
	payload := formatPowerShellScriptFile(script + powerShellEpilogue)
	n, err := w.Write(payload)
	if err == nil && n != len(payload) {
		err = io.ErrShortWrite
	}
	return err
}

// Verify the exact bytes under the read-only lock, including the BOM and epilogue.
func verifyScriptFileContent(r io.Reader, script string) error {
	want := formatPowerShellScriptFile(script + powerShellEpilogue)
	got, err := io.ReadAll(io.LimitReader(r, int64(len(want))+1))
	if err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return errors.New("temporary script content changed")
	}
	return nil
}
