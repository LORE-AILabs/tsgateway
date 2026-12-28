package shell

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/LORE-AILabs/tsgateway/internal/config"
	"github.com/LORE-AILabs/tsgateway/internal/httputil"
)

const workDirTestVolume = `\\?\Volume{abcdef01-2345-6789-abcd-ef0123456789}\`

func TestFinalWorkDirContainment(t *testing.T) {
	root, err := parseFinalWorkDir(workDirTestVolume + "Work Workspace")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, request, final string
		want                 bool
	}{
		{"exact", `Work Workspace`, workDirTestVolume + "Work Workspace", true},
		{"descendant", `Work Workspace\Tools`, workDirTestVolume + `Work Workspace\Tools`, true},
		{"sibling", `Work WorkspaceOther`, workDirTestVolume + "Work WorkspaceOther", false},
		{"case_variant_resolved", `wOrK WORKSPACE`, `\\?\Volume{ABCDEF01-2345-6789-ABCD-EF0123456789}\Work Workspace`, true},
		{"short_alias_resolved", `WORKWO~1`, workDirTestVolume + "Work Workspace", true},
		{"unresolved_alias", `WORKWO~1`, workDirTestVolume + "WORKWO~1", false},
		{"noncanonical_case", `work workspace`, workDirTestVolume + "work workspace", false},
		{"other_volume", `Work Workspace`, `\\?\Volume{11111111-2345-6789-abcd-ef0123456789}\Work Workspace`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Requests are looked up by handle; the containment check receives
			// the normalized result, including for case and 8.3 aliases.
			if _, err := splitWorkDir(tc.request); err != nil {
				t.Fatal(err)
			}
			child, err := parseFinalWorkDir(tc.final)
			if err != nil {
				t.Fatal(err)
			}
			if got := root.contains(child); got != tc.want {
				t.Fatalf("contains(%q) = %t, want %t", tc.final, got, tc.want)
			}
		})
	}
	path, err := checkedNTWorkDirPath(`\Device\HarddiskVolume4\`, `\Device\HarddiskVolume4\Work Workspace`, root)
	if err != nil || path != `\\?\GLOBALROOT\Device\HarddiskVolume4\Work Workspace` {
		t.Fatalf("NT verification path %q: %v", path, err)
	}
	if _, err := checkedNTWorkDirPath(`\Device\HarddiskVolume4\`, `\Device\HarddiskVolume5\Work Workspace`, root); err == nil {
		t.Fatal("accepted a different NT volume")
	}
}

func TestCheckedDOSLaunchPath(t *testing.T) {
	const leaf = workDirTestVolume + `Work Workspace\Tools`
	const matchingDOS = `\\?\D:\Work Workspace\Tools`
	const upperVolume = `\\?\Volume{ABCDEF01-2345-6789-ABCD-EF0123456789}\`
	const otherVolume = `\\?\Volume{11111111-2345-6789-abcd-ef0123456789}\`
	const longDOS = `\\?\D:\`
	longSuffix := strings.Repeat("😀", 127) + `\Tools`
	for _, tc := range []struct {
		name, finalGUID, finalDOS, mount, want string
	}{
		{"matching_suffix", leaf, matchingDOS, workDirTestVolume, `D:\Work Workspace\Tools`},
		{"different_suffix", leaf, `\\?\D:\Work Workspace\Other`, workDirTestVolume, ""},
		{"prefix_sibling", leaf, matchingDOS + "Other", workDirTestVolume, ""},
		{"longer_suffix", leaf, matchingDOS + `\Other`, workDirTestVolume, ""},
		{"normalized_case", leaf, `\\?\d:\Work Workspace\Tools`, upperVolume, `d:\Work Workspace\Tools`},
		// A request using an 8.3 alias yields the same long name in both handle queries.
		{"normalized_short_alias", workDirTestVolume + `Work Workspace`, `\\?\D:\Work Workspace`, workDirTestVolume, `D:\Work Workspace`},
		{"unresolved_short_alias", leaf, `\\?\D:\WORKWO~1\Tools`, workDirTestVolume, ""},
		{"noncanonical_case", leaf, `\\?\D:\WORK WORKSPACE\Tools`, workDirTestVolume, ""},
		{"volume_mismatch", leaf, matchingDOS, otherVolume, ""},
		{"unresolved_drive", leaf, matchingDOS, "", ""},
		{"mount_not_volume_root", leaf, matchingDOS, workDirTestVolume + `Other`, ""},
		{"unc_path", leaf, `\\?\UNC\server\share\Work Workspace\Tools`, workDirTestVolume, ""},
		{"relative_drive_path", leaf, `\\?\D:Work Workspace\Tools`, workDirTestVolume, ""},
		{"unexpected_separator", leaf, `\\?\D:\Work Workspace/Tools`, workDirTestVolume, ""},
		{"too_long_in_utf16", workDirTestVolume + longSuffix, longDOS + longSuffix, workDirTestVolume, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verified, err := parseFinalWorkDir(tc.finalGUID)
			if err != nil {
				t.Fatal(err)
			}
			got, err := checkedDOSLaunchPath(tc.finalDOS, verified, func(drive string) (string, error) {
				if drive != `D:\` {
					t.Errorf("looked up drive %q, want D:\\", drive)
				}
				if tc.mount == "" {
					return "", os.ErrNotExist
				}
				return tc.mount, nil
			})
			if got != tc.want || (err == nil) != (tc.want != "") {
				t.Fatalf("got path %q, error %v, want path %q", got, err, tc.want)
			}
		})
	}
}

func TestWorkDirComponents(t *testing.T) {
	for _, path := range []string{
		`..\sub`, `sub/../other`, `sub/.. /other`, `sub/./other`, `sub/other.`, `sub/other `,
		`aux.txt`, `con .data`, `NUL`, `COM¹.log`, `LPT9`, `file:stream`, "file\x00tail",
		`/absolute`, `C:\absolute`, `\\?\GLOBALROOT\Device`,
	} {
		t.Run(path, func(t *testing.T) {
			if _, err := splitWorkDir(path); err == nil {
				t.Errorf("accepted %q", path)
			}
		})
	}
	for _, path := range []string{`D:\`, `D:\work `, `D:\a\..\Muse`, `\\server\share\Muse`, `\\?\D:\work`} {
		if _, _, err := parseConfiguredWorkDir(path); err == nil {
			t.Errorf("accepted configured root %q", path)
		}
	}
	for _, tc := range []struct {
		attributes directoryAttributes
		want       string
	}{
		{directoryAttributes{directory: true, reparse: true}, "reparse_point"},
		{directoryAttributes{}, "not_directory"},
		{directoryAttributes{directory: true, deletePending: true}, "delete_pending"},
		{directoryAttributes{directory: true, caseSensitive: true}, "case_sensitive_directory"},
		{directoryAttributes{directory: true}, ""},
	} {
		if got := tc.attributes.rejection(); got != tc.want {
			t.Errorf("rejection(%+v) = %q, want %q", tc.attributes, got, tc.want)
		}
	}
}

func TestWorkDirACLPolicy(t *testing.T) {
	const operator = "S-1-5-21-1-2-3-2000"
	acl := workDirACL{owner: operator, hasDACL: true, protected: true,
		entries: []workDirACE{{sid: "S-1-5-11", known: true, allow: true, mask: 0x40}}}
	for _, tc := range []struct {
		policy           string
		inScope, blocked bool
		findings         int
	}{
		{config.WorkDirReport, true, false, 1},
		{config.WorkDirReport, false, false, 1},
		{config.WorkDirEnforce, true, true, 1},
		{config.WorkDirEnforce, false, false, 0},
	} {
		findings, blocked := evaluateWorkDirACL(tc.policy, tc.inScope, operator, acl)
		if blocked != tc.blocked || len(findings) != tc.findings {
			t.Fatalf("%s scope=%t: findings=%+v blocked=%t", tc.policy, tc.inScope, findings, blocked)
		}
		if len(findings) != 0 && (findings[0].Reason != "mutation_grant" || findings[0].InScope != tc.inScope) {
			t.Fatalf("unexpected finding %+v", findings[0])
		}
	}
	acl.entries[0].sid = operator
	if findings, blocked := evaluateWorkDirACL(config.WorkDirEnforce, true, operator, acl); blocked || len(findings) != 0 {
		t.Fatalf("explicit operator access was rejected: %+v", findings)
	}
	acl.entries[0].inherited = true
	if findings, blocked := evaluateWorkDirACL(config.WorkDirEnforce, true, operator, acl); !blocked || len(findings) != 1 {
		t.Fatalf("inherited mutation was accepted: %+v", findings)
	}
}

func TestWorkDirEnrollment(t *testing.T) {
	cfg := config.DefaultShellConfig()
	observed := workDirPin{VolumeGUID: "abcdef01-2345-6789-abcd-ef0123456789",
		Identity: fileIdentity{VolumeSerial: 101, FileID: [16]byte{42}}, Generation: workDirGeneration(cfg)}
	var stored workDirPin
	saves := 0
	load := func() (workDirPin, error) {
		if saves == 0 {
			return workDirPin{}, os.ErrNotExist
		}
		return stored, nil
	}
	save := func(pin workDirPin) error {
		stored = pin
		saves++
		return nil
	}
	if ok, fail := checkEnrollment(verifyPin, observed, load, save); ok || fail == nil || fail.reason != "pin_missing" || saves != 0 {
		t.Fatalf("startup allowed or created a missing pin: ok=%t failure=%+v saves=%d", ok, fail, saves)
	}
	if ok, fail := checkEnrollment(enrollMissing, observed, load, save); !ok || fail != nil || stored != observed || saves != 1 {
		t.Fatalf("first enable did not persist the observed pin: ok=%t failure=%+v pin=%+v", ok, fail, stored)
	}
	changed := observed
	changed.Identity.FileID[0]++
	if ok, fail := checkEnrollment(enrollMissing, changed, load, save); ok || fail == nil || fail.code != unavailableWorkDir || fail.reason != "root_identity_changed" || saves != 1 {
		t.Fatalf("accepted or replaced an identity mismatch: ok=%t failure=%+v saves=%d", ok, fail, saves)
	}
	changed = observed
	cfg.WorkDirGeneration = "new-local-generation"
	changed.Generation = workDirGeneration(cfg)
	if ok, fail := checkEnrollment(enrollMissing, changed, load, save); ok || fail == nil || fail.reason != "config_generation_changed" || saves != 1 {
		t.Fatalf("accepted a different generation: ok=%t failure=%+v saves=%d", ok, fail, saves)
	}
	if ok, fail := checkEnrollment(replacePin, changed, load, save); !ok || fail != nil || saves != 2 || stored != changed {
		t.Fatalf("local re-enrollment failed: ok=%t failure=%+v pin=%+v", ok, fail, stored)
	}
}

type workDirAdmissionBackend struct {
	*fakeBackend
	validate func(enrollmentMode, commitWorkDirPin) (WorkDirStatus, *workDirError)
}

func (b *workDirAdmissionBackend) validateWorkDir(_ config.ShellConfig, mode enrollmentMode, commit commitWorkDirPin) (WorkDirStatus, *workDirError) {
	return b.validate(mode, commit)
}

func TestWorkDirEnrollmentRejectsStaleWrite(t *testing.T) {
	cfg := config.DefaultShellConfig()
	cfg.Enabled = true
	backend := &workDirAdmissionBackend{fakeBackend: newFakeBackend()}
	r, err := NewRunner(cfg, t.TempDir(), backend)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	backend.validate = func(_ enrollmentMode, commit commitWorkDirPin) (WorkDirStatus, *workDirError) {
		if err := r.SetAdmitting(false); err != nil {
			t.Fatal(err)
		}
		var failure *workDirError
		err := commit(func() error {
			t.Fatal("stale enable wrote a pin after admission was closed")
			return nil
		})
		if !errors.As(err, &failure) || failure.reason != "admission_changed" {
			t.Fatalf("unexpected stale enrollment error: %v", err)
		}
		return WorkDirStatus{}, failure
	}
	requireShellError(t, r.VerifyWorkDirForEnable(ExecMeta{}, r.AdmissionEpoch(), true), http.StatusServiceUnavailable, unavailableWorkDir)
}

func TestWorkDirRootFailureRequiresLocalVerification(t *testing.T) {
	cfg := config.DefaultShellConfig()
	cfg.Enabled = true
	backend := &workDirAdmissionBackend{fakeBackend: newFakeBackend()}
	r, err := NewRunner(cfg, t.TempDir(), backend)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	backend.validate = func(mode enrollmentMode, _ commitWorkDirPin) (WorkDirStatus, *workDirError) {
		if mode != verifyPin {
			t.Fatal("remote approval tried to clear a failure requiring local verification")
		}
		return WorkDirStatus{Enrolled: true}, rejectWorkDir("root_acl", "acl_policy_failed", unavailableWorkDir, true, nil)
	}
	r.VerifyWorkDirAtStartup()
	requireShellError(t, r.VerifyWorkDirForEnable(ExecMeta{}, r.AdmissionEpoch(), false), http.StatusServiceUnavailable, unavailableWorkDir)
	backend.validate = func(_ enrollmentMode, _ commitWorkDirPin) (WorkDirStatus, *workDirError) {
		return WorkDirStatus{Enrolled: true}, nil
	}
	if err := r.VerifyWorkDirForEnable(ExecMeta{}, r.AdmissionEpoch(), true); err != nil {
		t.Fatalf("local verification failed: %v", err)
	}
	if err := r.WorkDirAdmissionError(); err != nil {
		t.Fatalf("local verification did not clear the workdir block: %v", err)
	}
}

func TestWorkDirRunnerFailureTaxonomy(t *testing.T) {
	for _, tc := range []struct {
		name, code              string
		status                  int
		root, async, background bool
	}{
		{"sync_invalid", invalidWorkDir, http.StatusBadRequest, false, false, false},
		{"sync_root_unavailable", unavailableWorkDir, http.StatusServiceUnavailable, true, false, false},
		{"background_sharing_conflict", unavailableWorkDir, http.StatusServiceUnavailable, false, false, true},
		{"background_invalid", invalidWorkDir, http.StatusBadRequest, false, false, true},
		{"async_invalid", invalidWorkDir, 0, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.DefaultShellConfig()
			cfg.Enabled, cfg.RunAsUser, cfg.WorkingDir = true, "muse", t.TempDir()
			backend := newFakeBackend()
			backend.startFn = func(_ config.ShellConfig, _ LaunchDirectory, _ string) (*StartedProcess, error) {
				return nil, rejectWorkDir("component_open", "test_refusal", tc.code, tc.root, nil)
			}
			r, err := NewRunner(cfg, t.TempDir(), backend)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			events := make(chan WorkDirAudit, 1)
			r.SetWorkDirAuditHook(func(event WorkDirAudit, _ ExecMeta) { events <- event })
			job, err := r.Exec(context.Background(), ExecRequest{Script: "test", Async: tc.async, Background: tc.background},
				ExecMeta{ApprovalRequestID: "approval", ApproverLabel: "operator"})
			var api *httputil.ApiError
			if tc.async {
				if err != nil || job.ID == "" {
					t.Fatalf("async job was not accepted: %+v, %v", job, err)
				}
			} else if !errors.As(err, &api) || api.Code != tc.code || api.Status != tc.status {
				t.Fatalf("got %+v, want %d %s", err, tc.status, tc.code)
			}
			var event WorkDirAudit
			select {
			case event = <-events:
			case <-time.After(2 * time.Second):
				t.Fatal("missing workdir rejection audit")
			}
			if event.JobID == "" || event.ApprovalRequestID != "approval" || event.Failure.Code != tc.code {
				t.Fatalf("audit event mismatch: %+v", event)
			}
			if tc.async {
				deadline := time.Now().Add(2 * time.Second)
				for job.Status != "failed" && time.Now().Before(deadline) {
					time.Sleep(time.Millisecond)
					job, _ = r.GetJob(job.ID)
				}
			}
			if !tc.background && (job.Status != "failed" || job.PID != 0 || job.ExitCode != nil || job.Error != tc.code) {
				t.Fatalf("failed job contains unexpected result: %+v", job)
			}
			if entry, ok := r.Transcripts().Get(event.JobID); !ok || !entry.Completed || entry.Error != tc.code {
				t.Fatalf("failed launch transcript mismatch: %+v", entry)
			}
			if blocked := r.WorkDirAdmissionError() != nil; blocked != tc.root {
				t.Fatalf("admission blocked=%t, want %t", blocked, tc.root)
			}
		})
	}
}
