package shell

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"syscall"
	"unicode/utf16"

	"github.com/LORE-AILabs/tsgateway/internal/config"
	"github.com/LORE-AILabs/tsgateway/internal/httputil"
)

const (
	invalidWorkDir     = "invalid_working_dir"
	unavailableWorkDir = "shell_workdir_unavailable"
)

type workDirError struct {
	code        string
	stage       string
	reason      string
	osCode      uint32
	root        bool // blocks future admission until the root is verified locally
	diagnostics *WorkDirStatus
}

func (e *workDirError) Error() string { return e.code }

func (e *workDirError) apiError() error {
	if e.code == invalidWorkDir {
		return httputil.NewError(http.StatusBadRequest, e.code, "The working_dir override is invalid or unavailable.")
	}
	return httputil.NewError(http.StatusServiceUnavailable, e.code, "The working directory could not be verified. See local shell diagnostics.")
}

func rejectWorkDir(stage, reason string, code string, root bool, err error) *workDirError {
	var errno syscall.Errno
	errors.As(err, &errno)
	return &workDirError{code: code, stage: stage, reason: reason, root: root, osCode: uint32(errno)}
}

type WorkDirFailure struct {
	Code   string `json:"code"`
	Stage  string `json:"stage"`
	Reason string `json:"reason"`
	OSCode uint32 `json:"os_code,omitempty"`
}

// WorkDirStatus is local-only. It omits raw security descriptors and carries
// structured findings even if report mode permits use of the directory.
type WorkDirStatus struct {
	Policy     string           `json:"policy"`
	Enrolled   bool             `json:"enrolled"`
	Root       string           `json:"root"`
	VolumeGUID string           `json:"volume_guid,omitempty"`
	Findings   []WorkDirFinding `json:"findings,omitempty"`
	Failure    *WorkDirFailure  `json:"failure,omitempty"`
}

type WorkDirFinding struct {
	Directory string `json:"directory,omitempty"`
	InScope   bool   `json:"in_scope"`
	Reason    string `json:"reason"`
	SID       string `json:"sid,omitempty"`
	Mask      uint32 `json:"mask,omitempty"`
	Inherited bool   `json:"inherited,omitempty"`
	OSCode    uint32 `json:"os_code,omitempty"`
}

type WorkDirAudit struct {
	Policy            string          `json:"policy"`
	Mode              string          `json:"mode"`
	AttemptID         string          `json:"attempt_id,omitempty"`
	JobID             string          `json:"job_id,omitempty"`
	ApprovalRequestID string          `json:"approval_request_id,omitempty"`
	Approver          string          `json:"approver,omitempty"`
	Failure           *WorkDirFailure `json:"failure,omitempty"`
	Findings          map[string]int  `json:"findings,omitempty"`
}

func (e *workDirError) failure() *WorkDirFailure {
	return &WorkDirFailure{Code: e.code, Stage: e.stage, Reason: e.reason, OSCode: e.osCode}
}

type enrollmentMode int

const (
	verifyPin enrollmentMode = iota
	previewEnrollment
	enrollMissing
	replacePin
)

type commitWorkDirPin func(write func() error) error

type workDirBackend interface {
	validateWorkDir(config.ShellConfig, enrollmentMode, commitWorkDirPin) (WorkDirStatus, *workDirError)
}

// fileIdentity mirrors the Windows FILE_ID_INFO payload.
type fileIdentity struct {
	VolumeSerial uint64   `json:"volume_serial"`
	FileID       [16]byte `json:"file_id"`
}

type workDirPin struct {
	VolumeGUID string       `json:"volume_guid"`
	Identity   fileIdentity `json:"identity"`
	OwnerSID   string       `json:"owner_sid,omitempty"`
	Generation string       `json:"generation"`
}

func workDirGeneration(cfg config.ShellConfig) string {
	// Keep existing pins valid across the default credential target rename.
	if cfg.CredentialTarget == config.DefaultCredentialTarget {
		cfg.CredentialTarget = config.LegacyCredentialTarget
	}
	cfg.WorkDirPolicy = cfg.EffectiveWorkDirPolicy()
	cfg.MaxOutputBytes = cfg.EffectiveMaxOutputBytes()
	cfg.MaxScriptBytes = cfg.EffectiveMaxScriptBytes()
	data, _ := json.Marshal(cfg)
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

// checkEnrollment runs while the observed root is still held. Only an
// explicit enable may create the initial pin. Changes to an existing pin
// require the local re-enrollment action.
func checkEnrollment(mode enrollmentMode, observed workDirPin, load func() (workDirPin, error), save func(workDirPin) error) (bool, *workDirError) {
	if mode != replacePin {
		pinned, err := load()
		switch {
		case err == nil:
			switch {
			case pinned.Generation != observed.Generation:
				return false, rejectWorkDir("enrollment", "config_generation_changed", unavailableWorkDir, true, nil)
			case pinned.VolumeGUID != observed.VolumeGUID || pinned.Identity != observed.Identity:
				return false, rejectWorkDir("enrollment", "root_identity_changed", unavailableWorkDir, true, nil)
			}
			return true, nil
		case !errors.Is(err, os.ErrNotExist):
			return false, rejectWorkDir("enrollment", "pin_read_failed", unavailableWorkDir, true, err)
		case mode == previewEnrollment:
			return false, nil
		case mode == verifyPin:
			return false, rejectWorkDir("enrollment", "pin_missing", unavailableWorkDir, true, nil)
		}
	}
	if err := save(observed); err != nil {
		var failure *workDirError
		if errors.As(err, &failure) {
			return false, failure
		}
		return false, rejectWorkDir("enrollment", "pin_write_failed", unavailableWorkDir, true, err)
	}
	return true, nil
}

func validateComponent(name string) error {
	if name == "" || strings.HasSuffix(name, ".") || strings.HasSuffix(name, " ") || strings.ContainsAny(name, `<>:"/\|?*`) {
		return errors.New("invalid path component")
	}
	for _, r := range name {
		if r < 32 {
			return errors.New("invalid path character")
		}
	}
	stem, _, _ := strings.Cut(name, ".")
	stem = strings.ToUpper(strings.TrimRight(stem, " "))
	switch stem {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return errors.New("reserved device name")
	}
	for _, prefix := range []string{"COM", "LPT"} {
		if suffix, ok := strings.CutPrefix(stem, prefix); ok && slices.Contains([]string{"1", "2", "3", "4", "5", "6", "7", "8", "9", "¹", "²", "³"}, suffix) {
			return errors.New("reserved device name")
		}
	}
	return nil
}

func splitWorkDir(s string) ([]string, error) {
	if s == "" {
		return nil, nil
	}
	parts := strings.Split(strings.ReplaceAll(s, "/", `\`), `\`)
	for _, part := range parts {
		if err := validateComponent(part); err != nil {
			return nil, err
		}
	}
	return parts, nil
}

func parseConfiguredWorkDir(s string) (string, []string, error) {
	s = strings.ReplaceAll(s, "/", `\`)
	if len(s) < 4 || s[1:3] != `:\` || !((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) {
		return "", nil, errors.New("expected an absolute drive-letter path below the volume root")
	}
	parts, err := splitWorkDir(s[3:])
	return strings.ToUpper(s[:3]), parts, err
}

type finalWorkDir struct {
	guid  string
	parts []string
}

func parseFinalWorkDir(path string) (finalWorkDir, error) {
	const namespace = `\\?\Volume{`
	if len(path) < len(namespace)+38 || !strings.EqualFold(path[:len(namespace)], namespace) {
		return finalWorkDir{}, errors.New("expected a volume GUID path")
	}
	guid, suffix, ok := strings.Cut(path[len(namespace):], `}\`)
	if !ok || len(guid) != 36 {
		return finalWorkDir{}, errors.New("invalid volume GUID")
	}
	for i, c := range guid {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return finalWorkDir{}, errors.New("invalid volume GUID")
			}
		default:
			if !strings.ContainsRune("0123456789abcdefABCDEF", c) {
				return finalWorkDir{}, errors.New("invalid volume GUID")
			}
		}
	}
	parts, err := splitWorkDir(suffix)
	if err == nil && strings.Contains(suffix, "/") {
		err = errors.New("unexpected separator in final path")
	}
	return finalWorkDir{guid: strings.ToLower(guid), parts: parts}, err
}

func (p finalWorkDir) contains(child finalWorkDir) bool {
	return p.guid == child.guid && len(child.parts) >= len(p.parts) && slices.Equal(p.parts, child.parts[:len(p.parts)])
}

func checkedNTWorkDirPath(volumeNT, leafNT string, leaf finalWorkDir) (string, error) {
	device, ok := strings.CutSuffix(volumeNT, `\`)
	number, direct := strings.CutPrefix(device, `\Device\HarddiskVolume`)
	if !ok || !direct || number == "" || strings.Trim(number, "0123456789") != "" ||
		leafNT != volumeNT+strings.Join(leaf.parts, `\`) {
		return "", errors.New("NT volume or suffix did not match the verified GUID path")
	}
	path := `\\?\GLOBALROOT` + leafNT
	if len(utf16.Encode([]rune(path)))+2 > 260 {
		return "", errors.New("launch path exceeds the current-directory limit")
	}
	return path, nil
}

func checkedDOSLaunchPath(finalDOS string, leaf finalWorkDir, driveMount func(string) (string, error)) (string, error) {
	// The normalized DOS form from GetFinalPathNameByHandleW has an extended
	// prefix. PowerShell needs the ordinary absolute drive-letter form.
	path, ok := strings.CutPrefix(finalDOS, `\\?\`)
	if !ok || strings.Contains(path, "/") {
		return "", errors.New("expected a normalized DOS path")
	}
	drive, parts, err := parseConfiguredWorkDir(path)
	if err != nil {
		return "", err
	}
	// Both handle queries return normalized components, including the actual
	// case and long names. Require exact component equality.
	if !slices.Equal(parts, leaf.parts) {
		return "", errors.New("DOS suffix did not match the verified GUID path")
	}
	if len(utf16.Encode([]rune(path)))+2 > 260 {
		return "", errors.New("launch path exceeds the current-directory limit")
	}
	mount, err := driveMount(drive)
	if err != nil {
		return "", err
	}
	volume, err := parseFinalWorkDir(mount)
	if err != nil || len(volume.parts) != 0 || volume.guid != leaf.guid {
		return "", errors.New("DOS drive did not match the verified volume GUID")
	}
	return path, nil
}

type directoryAttributes struct {
	directory     bool
	reparse       bool
	deletePending bool
	caseSensitive bool
}

func (a directoryAttributes) rejection() string {
	switch {
	case a.reparse:
		return "reparse_point"
	case !a.directory:
		return "not_directory"
	case a.deletePending:
		return "delete_pending"
	case a.caseSensitive:
		return "case_sensitive_directory"
	default:
		return ""
	}
}

type workDirACL struct {
	owner     string
	hasDACL   bool
	protected bool
	entries   []workDirACE
}

type workDirACE struct {
	sid                                  string
	mask                                 uint32
	known, allow, inherited, inheritOnly bool
}

const directoryMutation = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000 | 0x10000000 | 0x40000000

func evaluateWorkDirACL(policy string, inScope bool, operator string, acl workDirACL) ([]WorkDirFinding, bool) {
	if policy == config.WorkDirEnforce && !inScope {
		return nil, false
	}
	trusted := func(sid string) bool {
		return (sid != "" && sid == operator) || sid == "S-1-5-18" || sid == "S-1-5-32-544"
	}
	var findings []WorkDirFinding
	if !trusted(acl.owner) {
		findings = append(findings, WorkDirFinding{Reason: "untrusted_owner", SID: acl.owner})
	}
	if !acl.hasDACL {
		findings = append(findings, WorkDirFinding{Reason: "missing_or_null_dacl"})
	}
	if !acl.protected {
		findings = append(findings, WorkDirFinding{Reason: "unprotected_dacl"})
	}
	for _, ace := range acl.entries {
		reason := ""
		switch {
		case !ace.known:
			reason = "unsupported_ace"
		case ace.allow && !ace.inheritOnly && ace.mask&directoryMutation != 0 && (ace.inherited || !trusted(ace.sid)):
			reason = "mutation_grant"
		}
		if reason != "" {
			findings = append(findings, WorkDirFinding{Reason: reason, SID: ace.sid, Mask: ace.mask, Inherited: ace.inherited})
		}
	}
	for i := range findings {
		findings[i].InScope = inScope
	}
	return findings, policy == config.WorkDirEnforce && len(findings) != 0
}
