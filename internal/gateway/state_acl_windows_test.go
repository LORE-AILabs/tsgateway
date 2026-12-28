//go:build windows

package gateway

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LORE-AILabs/tsgateway/internal/audit"
	"github.com/LORE-AILabs/tsgateway/internal/auth"
	"github.com/LORE-AILabs/tsgateway/internal/config"
	"github.com/LORE-AILabs/tsgateway/internal/fsutil"
	"github.com/LORE-AILabs/tsgateway/internal/httputil"
	"golang.org/x/sys/windows"
)

func TestWindowsStateDirRejectsDirectShellUserACE(t *testing.T) {
	operator, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	host, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	// Exercise the documented local account when installed. CI can still
	// exercise a real directory DACL without provisioning a Windows user.
	shellSID := "S-1-5-21-1-2-3-1002"
	sid, _, _, err := windows.LookupSID("", host+`\muse-shell`)
	if err == nil {
		shellSID = sid.String()
	} else if errors.Is(err, windows.ERROR_NONE_MAPPED) {
		t.Log("muse-shell is not installed, using a synthetic user SID")
	} else {
		t.Fatal(err)
	}

	root := t.TempDir()
	paths := config.BuildPaths(root, filepath.Join(root, config.LegacyAppName))
	if err := fsutil.EnsurePrivateDir(paths.StateDir); err != nil {
		t.Fatal(err)
	}
	authMgr, _, err := auth.NewManager(paths.MasterTokenFile, paths.ScopedTokensFile, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	log, err := audit.Open(paths.AuditLogFile)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	cfg := config.DefaultGatewayConfig()
	cfg.Shell.Enabled = true
	cfg.Shell.RunAsUser = `.\muse-shell`
	cfg.Shell.WorkingDir = t.TempDir()
	mgr, err := NewManagerWithShellBackend(paths, cfg, authMgr, log, &stubShellBackend{})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	req, _, err := mgr.RequestShellAccess("test", "", "test", "")
	if err != nil {
		t.Fatal(err)
	}

	// Grant only FILE_DELETE_CHILD, directly and without inheritance.
	sddl := fmt.Sprintf("D:P(A;;FA;;;%s)(A;;FA;;;SY)(A;;0x40;;;%s)", operator.User.Sid.String(), shellSID)
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	const info = windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION
	if err := windows.SetNamedSecurityInfo(paths.StateDir, windows.SE_FILE_OBJECT, info, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	if err := fsutil.EnsurePrivateDir(paths.StateDir); err == nil || !strings.Contains(err.Error(), shellSID) {
		t.Fatalf("unsafe existing DACL: got %v, want rejection of %s", err, shellSID)
	}
	if _, _, err := auth.NewManager(paths.MasterTokenFile, paths.ScopedTokensFile, nil, false); err == nil || !strings.Contains(err.Error(), shellSID) {
		t.Fatalf("loading tokens from unsafe state: %v", err)
	}
	checkRejected := func(err error) {
		t.Helper()
		var apiErr *httputil.ApiError
		if !errors.As(err, &apiErr) || apiErr.Code != "shell_state_unavailable" || mgr.ShellEnabled() {
			t.Fatalf("expected /shell to stay disabled due to unsafe state, got %v", err)
		}
	}
	_, err = mgr.ToggleShellDetailed(true)
	checkRejected(err)
	_, err = mgr.ApproveShellRequest(req.ID, "approver", "")
	checkRejected(err)
	_, err = mgr.toggleShell(true, approvalStartup)
	checkRejected(err)

	t.Setenv("TAILSCALE_GATEWAY_STATE", "")
	dest := config.BuildPaths(root, filepath.Join(root, config.AppName))
	if err := dest.MigrateState(); err == nil || !strings.Contains(err.Error(), shellSID) {
		t.Fatalf("migration from unsafe state: %v", err)
	}
}
