//go:build windows

package shell

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/LORE-AILabs/tsgateway/internal/config"
	"golang.org/x/sys/windows"
)

var (
	modKernel32Shell = syscall.NewLazyDLL("kernel32.dll")

	procLogonUserW              = modAdvapi32Shell.NewProc("LogonUserW")
	procLookupPrivilegeNameW    = modAdvapi32Shell.NewProc("LookupPrivilegeNameW")
	procCreateProcessWithLogonW = modAdvapi32Shell.NewProc("CreateProcessWithLogonW")

	procCreateJobObjectW          = modKernel32Shell.NewProc("CreateJobObjectW")
	procSetInformationJobObject   = modKernel32Shell.NewProc("SetInformationJobObject")
	procQueryInformationJobObject = modKernel32Shell.NewProc("QueryInformationJobObject")
	procIsProcessInJob            = modKernel32Shell.NewProc("IsProcessInJob")
	procAssignProcessToJobObj     = modKernel32Shell.NewProc("AssignProcessToJobObject")
	procTerminateJobObject        = modKernel32Shell.NewProc("TerminateJobObject")
	procResumeThread              = modKernel32Shell.NewProc("ResumeThread")
)

const (
	logon32LogonInteractive = 2
	logon32ProviderDefault  = 0
	tokenElevationDefault   = 1
	logonWithProfile        = 0x00000001
	createSuspended         = 0x00000004
	createNoWindow          = 0x08000000

	jobObjectBasicAccountingInfo = 1
	jobObjectExtendedLimitInfo   = 9
	jobObjectLimitKillOnClose    = 0x00002000
)

var privilegedSIDs = map[string]string{
	"S-1-5-32-544": "BUILTIN\\Administrators",
	"S-1-5-32-547": "BUILTIN\\Power Users",
	"S-1-5-32-548": "BUILTIN\\Account Operators",
	"S-1-5-32-549": "BUILTIN\\Server Operators",
	"S-1-5-32-551": "BUILTIN\\Backup Operators",
}

// jobObjectBasicAccountingInfoStruct mirrors Win32 JOBOBJECT_BASIC_ACCOUNTING_INFORMATION (48 bytes on amd64).
type jobObjectBasicAccountingInfoStruct struct {
	TotalUserTime             int64
	TotalKernelTime           int64
	ThisPeriodTotalUserTime   int64
	ThisPeriodTotalKernelTime int64
	TotalPageFaultCount       uint32
	TotalProcesses            uint32
	ActiveProcesses           uint32
	TotalTerminatedProcesses  uint32
}

type jobObjectBasicLimitInfo struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type jobObjectExtendedLimitInfoStruct struct {
	BasicLimitInformation jobObjectBasicLimitInfo
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

type winBackend struct {
	startMu  sync.Mutex
	pinMu    sync.Mutex
	pinPath  string
	enrolled bool // protected by pinMu
}

// NewDefaultBackend returns the native Windows dedicated-standard-user PowerShell backend.
func NewDefaultBackend(pinPath string) Backend { return &winBackend{pinPath: pinPath} }

func formatWin32Error(api string, err error) error {
	if err == nil {
		return fmt.Errorf("%s failed (unknown Win32 error)", api)
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return fmt.Errorf("%s failed (win32=%d / 0x%x): %w", api, uint32(errno), uint32(errno), err)
	}
	return fmt.Errorf("%s failed: %w", api, err)
}

func queryJobActiveProcesses(hJob uintptr) (uint32, error) {
	var acct jobObjectBasicAccountingInfoStruct
	var retLen uint32
	r1, _, callErr := procQueryInformationJobObject.Call(
		hJob,
		jobObjectBasicAccountingInfo,
		uintptr(unsafe.Pointer(&acct)),
		unsafe.Sizeof(acct),
		uintptr(unsafe.Pointer(&retLen)),
	)
	if r1 == 0 {
		return 0, formatWin32Error("QueryInformationJobObject", callErr)
	}
	return acct.ActiveProcesses, nil
}

func waitJobEmpty(hJob uintptr, timeout time.Duration) (uint32, error) {
	deadline := time.Now().Add(timeout)
	for {
		active, err := queryJobActiveProcesses(hJob)
		if err != nil {
			return 0, err
		}
		if active == 0 {
			return 0, nil
		}
		if time.Now().After(deadline) {
			return active, fmt.Errorf("job object termination unconfirmed: %d active process(es) remaining after %s", active, timeout)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func (*winBackend) SaveCredentials(target, username, password string) error {
	return saveGenericCredential(target, username, password)
}

func (*winBackend) DeleteCredentials(target string) error {
	return deleteGenericCredential(target)
}

func (*winBackend) HasCredentials(target string) (bool, string) {
	return hasGenericCredential(target)
}

func parseDomainUser(raw string) (domain, username string) {
	raw = strings.TrimSpace(raw)
	if idx := strings.IndexByte(raw, '\\'); idx >= 0 {
		domain = strings.TrimSpace(raw[:idx])
		username = strings.TrimSpace(raw[idx+1:])
		if domain == "" {
			domain = "."
		}
		return domain, username
	}
	return ".", raw
}

func verifiedShellUser(cfg config.ShellConfig) (UserCheckResult, syscall.Token) {
	res := UserCheckResult{RunAsUser: strings.TrimSpace(cfg.RunAsUser)}
	if res.RunAsUser == "" {
		res.Detail = "shell.run_as_user が未設定です"
		return res, 0
	}
	domain, user := parseDomainUser(res.RunAsUser)
	res.Domain = domain
	res.Username = user
	if user == "" {
		res.Detail = "shell.run_as_user のユーザー名が空です"
		return res, 0
	}

	credUser, passUTF16, err := readGenericCredential(cfg.EffectiveCredentialTarget())
	if passUTF16 != nil {
		defer clear(passUTF16)
	}
	if err != nil {
		res.HasCredentials = false
		res.Detail = "Windows 資格情報マネージャーに専用ユーザーのパスワードが未登録です: " + err.Error()
		return res, 0
	}
	res.HasCredentials = true
	if credUser != "" {
		_, credUserName := parseDomainUser(credUser)
		if !strings.EqualFold(credUserName, user) {
			res.Detail = fmt.Sprintf("資格情報のユーザー名 (%s) と run_as_user (%s) が一致しません", credUser, res.RunAsUser)
			return res, 0
		}
	}

	token, err := logonStandardUser(domain, user, passUTF16)
	if err != nil {
		res.Detail = err.Error()
		return res, 0
	}

	sidStr, err := checkTokenIsIsolatedStandardUser(token)
	if err != nil {
		res.SID = sidStr
		res.Detail = err.Error()
		_ = token.Close()
		return res, 0
	}
	res.SID = sidStr

	return res, token
}

func (b *winBackend) VerifyStandardUser(cfg config.ShellConfig) UserCheckResult {
	res, token := verifiedShellUser(cfg)
	if token == 0 {
		return res
	}
	defer token.Close()
	guard, status, failure := b.guardWorkDir(cfg, "", windows.Token(token), previewEnrollment, nil)
	res.WorkDir = &status
	if failure != nil {
		status.Failure = failure.failure()
		res.Detail = "作業ディレクトリ検証エラー: " + failure.reason
		return res
	}
	guard.close()
	if _, err := resolveShellBinary(cfg.EffectiveShellBinary()); err != nil {
		res.Detail = "PowerShell バイナリ検出エラー: " + err.Error()
		return res
	}
	res.OK = true
	res.Detail = "専用標準ユーザー（非管理者・別SID）・資格情報・作業ディレクトリの検証に成功しました"
	return res
}

func logonStandardUser(domain, username string, passUTF16 []uint16) (syscall.Token, error) {
	userPtr, err := syscall.UTF16PtrFromString(username)
	if err != nil {
		return 0, err
	}
	domPtr, err := syscall.UTF16PtrFromString(domain)
	if err != nil {
		return 0, err
	}
	if len(passUTF16) == 0 {
		return 0, errors.New("empty password")
	}
	var hToken syscall.Token
	r1, _, callErr := procLogonUserW.Call(
		uintptr(unsafe.Pointer(userPtr)),
		uintptr(unsafe.Pointer(domPtr)),
		uintptr(unsafe.Pointer(&passUTF16[0])),
		logon32LogonInteractive,
		logon32ProviderDefault,
		uintptr(unsafe.Pointer(&hToken)),
	)
	if r1 == 0 {
		return 0, fmt.Errorf("ログオン検証に失敗しました (アカウント無効化またはパスワード不一致): %w", formatWin32Error("LogonUserW", callErr))
	}
	return hToken, nil
}

func checkTokenIsIsolatedStandardUser(targetToken syscall.Token) (string, error) {
	targetUser, err := targetToken.GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("対象ユーザー SID の取得に失敗: %w", formatWin32Error("GetTokenUser", err))
	}
	if targetUser.User.Sid == nil {
		return "", errors.New("GetTokenUser returned a missing target SID")
	}
	targetSID, err := targetUser.User.Sid.String()
	if err != nil {
		return "", fmt.Errorf("対象ユーザー SID 文字列化に失敗: %w", formatWin32Error("Sid.String", err))
	}

	// 1. Must NOT be the same account running tsgateway (protects owner-only NTFS ACLs on %LOCALAPPDATA%\tsgateway).
	curTok, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return targetSID, fmt.Errorf("現在プロセストークン取得に失敗: %w", formatWin32Error("OpenCurrentProcessToken", err))
	}
	defer curTok.Close()
	curUser, err := curTok.GetTokenUser()
	if err != nil {
		return targetSID, fmt.Errorf("現在ユーザー SID 取得に失敗: %w", formatWin32Error("GetTokenUser(current)", err))
	}
	if curUser.User.Sid == nil {
		return targetSID, errors.New("GetTokenUser returned a missing gateway SID")
	}
	curSID, err := curUser.User.Sid.String()
	if err != nil {
		return targetSID, fmt.Errorf("現在ユーザー SID 文字列化に失敗: %w", formatWin32Error("Sid.String(current)", err))
	}
	if strings.EqualFold(targetSID, curSID) {
		return targetSID, errors.New("拒否: Gateway と同一ユーザーでは /shell を実行できません（専用標準ユーザーを指定してください）")
	}

	// TokenElevationTypeDefault is Windows' positive indication of no linked token.
	if err := checkTokenValue(targetToken, syscall.TokenElevationType, tokenElevationDefault); err != nil {
		return targetSID, fmt.Errorf("TokenElevationType: %w", err)
	}
	if err := checkTokenValue(targetToken, syscall.TokenElevation, 0); err != nil {
		return targetSID, fmt.Errorf("TokenElevation: %w", err)
	}

	// Check every group, including disabled and deny-only entries.
	groups, err := readTokenEntries[syscall.SIDAndAttributes](targetToken, syscall.TokenGroups)
	if err != nil {
		return targetSID, fmt.Errorf("TokenGroups: %w", err)
	}
	for _, group := range groups {
		if group.Sid == nil {
			return targetSID, errors.New("TokenGroups contains a missing SID")
		}
		sid, err := group.Sid.String()
		if err != nil {
			return targetSID, formatWin32Error("Sid.String(group)", err)
		}
		if label, blocked := privilegedSIDs[sid]; blocked {
			return targetSID, fmt.Errorf("拒否: 特権グループ %s (%s) に所属するアカウントは使用できません", label, sid)
		}
	}

	privileges, err := readTokenEntries[tokenPrivilege](targetToken, syscall.TokenPrivileges)
	if err != nil {
		return targetSID, fmt.Errorf("TokenPrivileges: %w", err)
	}
	for _, privilege := range privileges {
		// A process can enable an assigned privilege even if it starts disabled.
		name, err := tokenPrivilegeName(privilege)
		if err != nil {
			return targetSID, err
		}
		if sensitivePrivileges[name] {
			return targetSID, fmt.Errorf("拒否: 特権 %s を持つアカウントは使用できません", name)
		}
	}

	return targetSID, nil
}

var sensitivePrivileges = map[string]bool{
	"SeAssignPrimaryTokenPrivilege":             true,
	"SeBackupPrivilege":                         true,
	"SeCreatePermanentPrivilege":                true,
	"SeCreateTokenPrivilege":                    true,
	"SeDebugPrivilege":                          true,
	"SeDelegateSessionUserImpersonatePrivilege": true,
	"SeEnableDelegationPrivilege":               true,
	"SeImpersonatePrivilege":                    true,
	"SeLoadDriverPrivilege":                     true,
	"SeManageVolumePrivilege":                   true,
	"SeRelabelPrivilege":                        true,
	"SeRestorePrivilege":                        true,
	"SeSecurityPrivilege":                       true,
	"SeSystemEnvironmentPrivilege":              true,
	"SeTakeOwnershipPrivilege":                  true,
	"SeTcbPrivilege":                            true,
	"SeTrustedCredManAccessPrivilege":           true,
}

type tokenPrivilege struct {
	luid struct {
		low  uint32
		high int32
	}
	attributes uint32
}

func tokenPrivilegeName(privilege tokenPrivilege) (string, error) {
	var name [128]uint16
	length := uint32(len(name))
	ok, _, err := procLookupPrivilegeNameW.Call(0, uintptr(unsafe.Pointer(&privilege.luid)),
		uintptr(unsafe.Pointer(&name[0])), uintptr(unsafe.Pointer(&length)))
	if ok == 0 {
		return "", formatWin32Error("LookupPrivilegeNameW", err)
	}
	if length == 0 || length >= uint32(len(name)) {
		return "", errors.New("LookupPrivilegeNameW returned an invalid name length")
	}
	return syscall.UTF16ToString(name[:length]), nil
}

func checkTokenValue(token syscall.Token, class, want uint32) error {
	var value, length uint32
	size := uint32(unsafe.Sizeof(value))
	if err := syscall.GetTokenInformation(token, class, (*byte)(unsafe.Pointer(&value)), size, &length); err != nil {
		return formatWin32Error("GetTokenInformation", err)
	}
	if length != size || value != want {
		return fmt.Errorf("unexpected token value %d (length %d)", value, length)
	}
	return nil
}

// TOKEN_GROUPS and TOKEN_PRIVILEGES encode a count followed by an aligned array.
func readTokenEntries[T any](token syscall.Token, class uint32) ([]T, error) {
	var layout struct {
		count uint32
		entry T
	}
	offset := unsafe.Offsetof(layout.entry)
	var needed uint32
	err := syscall.GetTokenInformation(token, class, nil, 0, &needed)
	if err != syscall.ERROR_INSUFFICIENT_BUFFER {
		if err != nil {
			return nil, formatWin32Error("GetTokenInformation(size)", err)
		}
		return nil, errors.New("GetTokenInformation(size) unexpectedly succeeded")
	}
	if uintptr(needed) < offset {
		return nil, errors.New("GetTokenInformation returned an invalid buffer size")
	}
	buf := make([]byte, needed)
	if err := syscall.GetTokenInformation(token, class, &buf[0], uint32(len(buf)), &needed); err != nil {
		return nil, formatWin32Error("GetTokenInformation", err)
	}
	if uintptr(needed) < offset || needed > uint32(len(buf)) {
		return nil, errors.New("GetTokenInformation returned an invalid data length")
	}
	count := *(*uint32)(unsafe.Pointer(&buf[0]))
	if uintptr(count) > (uintptr(needed)-offset)/unsafe.Sizeof(layout.entry) {
		return nil, errors.New("GetTokenInformation returned an invalid entry count")
	}
	if count == 0 {
		return nil, nil
	}
	return unsafe.Slice((*T)(unsafe.Pointer(&buf[offset])), int(count)), nil
}

func checkSuspendedProcessToken(process syscall.Handle, expectedSID string) error {
	var token syscall.Token
	if err := syscall.OpenProcessToken(process, syscall.TOKEN_QUERY, &token); err != nil {
		return formatWin32Error("OpenProcessToken(child)", err)
	}
	defer token.Close()

	sid, err := checkTokenIsIsolatedStandardUser(token)
	if err != nil {
		return err
	}
	if sid != expectedSID {
		return errors.New("suspended process token SID does not match the dedicated account")
	}
	return nil
}

func resolveShellBinary(name string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "powershell.exe":
		sysRoot := os.Getenv("SystemRoot")
		if sysRoot == "" {
			sysRoot = `C:\Windows`
		}
		p := filepath.Join(sysRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
		if fi, err := os.Stat(p); err != nil || fi.IsDir() {
			return "", fmt.Errorf("powershell.exe not found at %s", p)
		}
		return p, nil
	case "pwsh.exe":
		p, err := exec.LookPath("pwsh.exe")
		if err != nil {
			return "", fmt.Errorf("pwsh.exe not found: %w", err)
		}
		return filepath.Abs(p)
	default:
		return "", fmt.Errorf("unsupported shell binary %q", name)
	}
}

func (b *winBackend) StartPowerShell(ctx context.Context, cfg config.ShellConfig, workDir LaunchDirectory, script string) (*StartedProcess, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("launch canceled before start: %w", err)
		}
	}
	domain, user := parseDomainUser(cfg.RunAsUser)
	if user == "" {
		return nil, errors.New("shell.run_as_user is not configured")
	}
	credUser, passUTF16, err := readGenericCredential(cfg.EffectiveCredentialTarget())
	if passUTF16 != nil {
		defer clear(passUTF16)
	}
	if err != nil {
		return nil, fmt.Errorf("load shell credentials: %w", err)
	}
	if credUser != "" {
		_, credUserName := parseDomainUser(credUser)
		if !strings.EqualFold(credUserName, user) {
			return nil, errors.New("credential username does not match shell.run_as_user")
		}
	}

	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("launch canceled before logon: %w", err)
		}
	}
	// Mandatory fail-closed verification immediately before every execution (enforces Layer 4 account disablement too).
	logonTok, err := logonStandardUser(domain, user, passUTF16)
	if err != nil {
		return nil, err
	}
	expectedSID, verifyErr := checkTokenIsIsolatedStandardUser(logonTok)
	// The job monitor uses the same verified token to open surviving
	// descendants for exit-code queries. Close owns it after successful launch.
	owned := true
	defer func() {
		if owned {
			logonTok.Close()
		}
	}()
	if verifyErr != nil {
		return nil, verifyErr
	}
	exePath, err := resolveShellBinary(cfg.EffectiveShellBinary())
	if err != nil {
		return nil, err
	}

	userPtr, err := syscall.UTF16PtrFromString(user)
	if err != nil {
		return nil, err
	}
	domPtr, err := syscall.UTF16PtrFromString(domain)
	if err != nil {
		return nil, err
	}
	exePtr, err := syscall.UTF16PtrFromString(exePath)
	if err != nil {
		return nil, err
	}

	// Serialize handle setup + CreateProcessWithLogonW + Job assignment to avoid handle inheritance races
	// or Secondary Logon profile-load contention across concurrent background/foreground launches.
	b.startMu.Lock()
	defer b.startMu.Unlock()
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("launch canceled before process creation: %w", err)
		}
	}

	// Prepare pipes for stdout/stderr and NUL stdin (scripts are passed via protected .ps1 invoked by an ASCII loader).
	saInherit := syscall.SecurityAttributes{
		Length:        uint32(unsafe.Sizeof(syscall.SecurityAttributes{})),
		InheritHandle: 1,
	}
	var outR, outW, errR, errW syscall.Handle
	if err := syscall.CreatePipe(&outR, &outW, &saInherit, 0); err != nil {
		return nil, formatWin32Error("CreatePipe(stdout)", err)
	}
	if err := syscall.SetHandleInformation(outR, syscall.HANDLE_FLAG_INHERIT, 0); err != nil {
		_ = syscall.CloseHandle(outR)
		_ = syscall.CloseHandle(outW)
		return nil, formatWin32Error("SetHandleInformation(stdout)", err)
	}
	if err := syscall.CreatePipe(&errR, &errW, &saInherit, 0); err != nil {
		_ = syscall.CloseHandle(outR)
		_ = syscall.CloseHandle(outW)
		return nil, formatWin32Error("CreatePipe(stderr)", err)
	}
	if err := syscall.SetHandleInformation(errR, syscall.HANDLE_FLAG_INHERIT, 0); err != nil {
		_ = syscall.CloseHandle(outR)
		_ = syscall.CloseHandle(outW)
		_ = syscall.CloseHandle(errR)
		_ = syscall.CloseHandle(errW)
		return nil, formatWin32Error("SetHandleInformation(stderr)", err)
	}

	nulName, _ := syscall.UTF16PtrFromString("NUL")
	stdinChild, err := syscall.CreateFile(nulName, syscall.GENERIC_READ, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE, &saInherit, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		_ = syscall.CloseHandle(outR)
		_ = syscall.CloseHandle(outW)
		_ = syscall.CloseHandle(errR)
		_ = syscall.CloseHandle(errW)
		return nil, formatWin32Error("CreateFile(NUL)", err)
	}

	var si syscall.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Flags = syscall.STARTF_USESTDHANDLES
	si.StdInput = stdinChild
	si.StdOutput = outW
	si.StdErr = errW

	// On guard failure or cancellation all five pipe ends still belong to us.
	closePipes := func() {
		for _, h := range []syscall.Handle{stdinChild, outR, outW, errR, errW} {
			if h != 0 {
				_ = syscall.CloseHandle(h)
			}
		}
	}
	guard, _, failure := b.guardWorkDir(cfg, workDir.Relative, windows.Token(logonTok), verifyPin, nil)
	if failure != nil {
		closePipes()
		return nil, failure
	}
	// Keep every ancestor of the script path pinned until the Job is empty.
	var scriptFile *tempScriptFile
	cleanupFiles := func() {
		if scriptFile != nil {
			scriptFile.cleanup()
		}
		guard.close()
	}
	defer func() {
		if owned {
			cleanupFiles()
		}
	}()
	launchPath, failure := guard.dosLaunchPath(windows.Token(logonTok), workDir.Relative == "")
	if failure != nil {
		closePipes()
		return nil, failure
	}
	rootDOSPath := launchPath
	if workDir.Relative != "" {
		rootDOSPath, failure = guard.dosRootPath(windows.Token(logonTok))
		if failure != nil {
			closePipes()
			return nil, failure
		}
	}
	workDirPtr, err := syscall.UTF16PtrFromString(launchPath)
	if err != nil {
		closePipes()
		return nil, rejectWorkDir("leaf_path", "unsupported_launch_path", unavailableWorkDir, workDir.Relative == "", nil)
	}
	if ctx != nil && ctx.Err() != nil {
		closePipes()
		return nil, fmt.Errorf("launch canceled before process creation: %w", ctx.Err())
	}

	scriptFile, err = createTempScriptFile(guard, rootDOSPath, expectedSID, script)
	if err != nil {
		closePipes()
		return nil, fmt.Errorf("prepare PowerShell script file: %w", err)
	}
	cmdLineStr, err := buildPowerShellFileInvocation(exePath, scriptFile.path)
	if err != nil {
		closePipes()
		return nil, err
	}
	cmdLineBuf, err := syscall.UTF16FromString(cmdLineStr)
	if err != nil {
		closePipes()
		return nil, err
	}

	// Pass lpEnvironment = NULL (0) with LOGON_WITH_PROFILE so Windows' Secondary Logon service
	// (seclogon, running as SYSTEM) loads/references the target user's profile hive and builds a clean,
	// isolated environment block strictly from that user's profile (never inheriting Gateway's environment).
	// Calling CreateEnvironmentBlock directly in the non-elevated Gateway process fails with
	// ERROR_ACCESS_DENIED (win32=5) whenever a background job keeps HKEY_USERS\<targetSID> loaded.
	// The verified DOS current directory lets PowerShell initialize its filesystem location.
	// Held handles deny delete sharing throughout execution. In-place component
	// mutation between verification and process creation
	// remains possible with the directory permissions already accepted in report mode.
	var pi syscall.ProcessInformation
	flags := uintptr(createSuspended | createNoWindow)
	r1, _, callErr := procCreateProcessWithLogonW.Call(
		uintptr(unsafe.Pointer(userPtr)),
		uintptr(unsafe.Pointer(domPtr)),
		uintptr(unsafe.Pointer(&passUTF16[0])),
		logonWithProfile,
		uintptr(unsafe.Pointer(exePtr)),
		uintptr(unsafe.Pointer(&cmdLineBuf[0])),
		flags,
		0, // lpEnvironment = NULL -> seclogon builds target user's isolated profile environment
		uintptr(unsafe.Pointer(workDirPtr)),
		uintptr(unsafe.Pointer(&si)),
		uintptr(unsafe.Pointer(&pi)),
	)
	// Always close parent copies of child-side pipe/stdin handles immediately.
	_ = syscall.CloseHandle(stdinChild)
	_ = syscall.CloseHandle(outW)
	_ = syscall.CloseHandle(errW)

	if r1 == 0 {
		_ = syscall.CloseHandle(outR)
		_ = syscall.CloseHandle(errR)
		if errors.Is(callErr, windows.ERROR_DIRECTORY) || errors.Is(callErr, windows.ERROR_BAD_PATHNAME) {
			return nil, rejectWorkDir("process_creation", "launch_directory_refused", unavailableWorkDir, workDir.Relative == "", callErr)
		}
		return nil, formatWin32Error("CreateProcessWithLogonW", callErr)
	}

	cleanupLaunch := func(hJob uintptr, cause error) (*StartedProcess, error) {
		// The primary thread has never run. Closing the job also requests
		// kill-on-close if assignment succeeded, but cannot prove root exit.
		if hJob != 0 {
			_ = syscall.CloseHandle(syscall.Handle(hJob))
		}
		_ = syscall.CloseHandle(pi.Thread)
		_ = syscall.CloseHandle(outR)
		_ = syscall.CloseHandle(errR)
		stop := func() error {
			if err := terminateSuspended(pi.Process); err != nil {
				return err
			}
			_ = syscall.CloseHandle(pi.Process)
			return nil
		}
		if err := stop(); err != nil {
			// Retain the original process handle and pinned files through retry.
			owned = false
			logonTok.Close()
			return &StartedProcess{PID: int(pi.ProcessId), Close: func() error {
				if err := stop(); err != nil {
					return err
				}
				cleanupFiles()
				return nil
			}}, errors.Join(cause, err)
		}
		return nil, cause
	}

	// Create isolated Job Object with KILL_ON_JOB_CLOSE and assign BEFORE resuming the process!
	hJob, _, jobErr := procCreateJobObjectW.Call(0, 0)
	if hJob == 0 {
		return cleanupLaunch(0, formatWin32Error("CreateJobObjectW", jobErr))
	}
	var limitInfo jobObjectExtendedLimitInfoStruct
	limitInfo.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnClose
	r1, _, callErr = procSetInformationJobObject.Call(
		hJob,
		jobObjectExtendedLimitInfo,
		uintptr(unsafe.Pointer(&limitInfo)),
		unsafe.Sizeof(limitInfo),
	)
	if r1 == 0 {
		return cleanupLaunch(hJob, formatWin32Error("SetInformationJobObject", callErr))
	}
	r1, _, callErr = procAssignProcessToJobObj.Call(hJob, uintptr(pi.Process))
	if r1 == 0 {
		return cleanupLaunch(hJob, formatWin32Error("AssignProcessToJobObject", callErr))
	}

	if err := checkSuspendedProcessToken(pi.Process, expectedSID); err != nil {
		return cleanupLaunch(hJob, fmt.Errorf("verify suspended shell process token: %w", err))
	}

	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return cleanupLaunch(hJob, fmt.Errorf("launch canceled before resume: %w", err))
		}
	}

	if r1, _, callErr := procResumeThread.Call(uintptr(pi.Thread)); int32(r1) < 0 {
		return cleanupLaunch(hJob, formatWin32Error("ResumeThread", callErr))
	}

	var closeMu sync.Mutex
	var killMu sync.Mutex
	jobClosed := false

	killFn := func() error {
		killMu.Lock()
		defer killMu.Unlock()
		if jobClosed {
			return nil
		}
		r1, _, callErr := procTerminateJobObject.Call(hJob, 1)
		if r1 == 0 {
			return formatWin32Error("TerminateJobObject", callErr)
		}
		return nil
	}
	closeFn := func() error {
		closeMu.Lock()
		defer closeMu.Unlock()
		killMu.Lock()
		if jobClosed {
			killMu.Unlock()
			return nil
		}
		killMu.Unlock()

		active, qErr := queryJobActiveProcesses(hJob)
		if qErr != nil {
			return qErr
		}
		if active > 0 {
			killMu.Lock()
			if !jobClosed {
				if r1, _, callErr := procTerminateJobObject.Call(hJob, 1); r1 == 0 {
					killMu.Unlock()
					return formatWin32Error("TerminateJobObject", callErr)
				}
			}
			killMu.Unlock()
			if _, wErr := waitJobEmpty(hJob, 5*time.Second); wErr != nil {
				return wErr
			}
		}

		// Confirmed ActiveProcesses == 0: now safe to close Job, Thread, and Process handles
		// and remove the temporary PowerShell script file.
		killMu.Lock()
		if !jobClosed {
			jobClosed = true
			logonTok.Close()
			_ = syscall.CloseHandle(syscall.Handle(hJob))
			_ = syscall.CloseHandle(pi.Thread)
			_ = syscall.CloseHandle(pi.Process)
			cleanupFiles()
		}
		killMu.Unlock()
		return nil
	}
	waitFn := func() (int, error) {
		event, err := syscall.WaitForSingleObject(pi.Process, syscall.INFINITE)
		if err != nil {
			return -1, formatWin32Error("WaitForSingleObject", err)
		}
		if event != syscall.WAIT_OBJECT_0 {
			return -1, fmt.Errorf("WaitForSingleObject returned unexpected status 0x%x", event)
		}
		var code uint32
		if err := syscall.GetExitCodeProcess(pi.Process, &code); err != nil {
			return -1, formatWin32Error("GetExitCodeProcess", err)
		}
		return int(code), nil
	}

	owned = false
	return &StartedProcess{
		PID:             int(pi.ProcessId),
		Stdout:          newOutputPipe(outR),
		Stderr:          newOutputPipe(errR),
		Wait:            waitFn,
		WaitDescendants: func() error { return waitBackgroundTree(hJob, windows.Token(logonTok)) },
		Kill:            killFn,
		Close:           closeFn,
	}, nil
}

// TerminateProcess is asynchronous. Even a failed request can race with
// job teardown, so only the signaled process handle confirms termination.
func terminateSuspended(process syscall.Handle) error {
	killErr := syscall.TerminateProcess(process, 1)
	event, err := syscall.WaitForSingleObject(process, 250)
	if err == nil && event == syscall.WAIT_OBJECT_0 {
		return nil
	}
	if killErr != nil {
		killErr = formatWin32Error("TerminateProcess", killErr)
	}
	return errors.Join(fmt.Errorf("suspended process termination unconfirmed (wait status 0x%x)", event), killErr, err)
}

// Keep the Job Object armed after root exit. Pin each observed survivor
// by handle and verify membership before collecting its exit code. A child
// failure is separate from the PowerShell root's OS exit code.
func waitBackgroundTree(job uintptr, token windows.Token) error {
	children := make(map[uint32]windows.Handle)
	defer func() {
		for _, h := range children {
			windows.CloseHandle(h)
		}
	}()
	var result error
	for {
		active, err := queryJobActiveProcesses(job)
		if err != nil {
			return errors.Join(result, err)
		}
		for pid, h := range children {
			event, waitErr := windows.WaitForSingleObject(h, 0)
			if waitErr == nil && event == uint32(windows.WAIT_TIMEOUT) {
				continue
			}
			var code uint32
			codeErr := windows.GetExitCodeProcess(h, &code)
			windows.CloseHandle(h)
			delete(children, pid)
			if waitErr != nil || event != windows.WAIT_OBJECT_0 || codeErr != nil {
				result = fmt.Errorf("cannot collect background child %d exit", pid)
			} else if code != 0 && result == nil {
				result = fmt.Errorf("background child %d exited with code %d", pid, code)
			}
		}
		if active == 0 && len(children) == 0 {
			return result
		}
		if int(active) > len(children) {
			if err := trackJobChildren(job, token, active, children); err != nil && result == nil {
				result = err
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func trackJobChildren(job uintptr, token windows.Token, active uint32, children map[uint32]windows.Handle) error {
	// JOBOBJECT_BASIC_PROCESS_ID_LIST begins with two DWORDs.
	ids := make([]uintptr, int(active)+16)
	ok, _, callErr := procQueryInformationJobObject.Call(job, windows.JobObjectBasicProcessIdList, uintptr(unsafe.Pointer(&ids[0])), uintptr(len(ids))*unsafe.Sizeof(ids[0]), 0)
	if ok == 0 {
		if errors.Is(callErr, windows.ERROR_MORE_DATA) {
			return nil
		}
		return formatWin32Error("query background process IDs", callErr)
	}
	count := *(*uint32)(unsafe.Add(unsafe.Pointer(&ids[0]), 4))
	first := int(8 / unsafe.Sizeof(ids[0]))
	if int(count) > len(ids)-first {
		return errors.New("invalid Job Object process list")
	}
	var result error
	failure := asWorkDirToken(token, func(string) *workDirError {
		for _, id := range ids[first : first+int(count)] {
			pid := uint32(id)
			if _, ok := children[pid]; ok {
				continue
			}
			h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
			if err != nil {
				if !errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
					result = fmt.Errorf("cannot verify background child %d exit: %w", pid, err)
				}
				continue
			}
			var member int32
			ok, _, err := procIsProcessInJob.Call(uintptr(h), job, uintptr(unsafe.Pointer(&member)))
			if ok == 0 || member == 0 {
				windows.CloseHandle(h)
				if ok == 0 {
					result = formatWin32Error("IsProcessInJob", err)
				}
				continue
			}
			children[pid] = h
		}
		return nil
	})
	if failure != nil {
		return failure
	}
	return result
}
