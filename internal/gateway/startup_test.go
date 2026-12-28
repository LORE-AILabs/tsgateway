package gateway

import (
	"errors"
	"testing"

	"github.com/LORE-AILabs/tsgateway/internal/audit"
	"github.com/LORE-AILabs/tsgateway/internal/auth"
	"github.com/LORE-AILabs/tsgateway/internal/config"
	"github.com/LORE-AILabs/tsgateway/internal/httputil"
	"github.com/LORE-AILabs/tsgateway/internal/shell"
)

type enrolledShellBackend struct{ stubShellBackend }

func (b *enrolledShellBackend) VerifyStandardUser(cfg config.ShellConfig) shell.UserCheckResult {
	check := b.stubShellBackend.VerifyStandardUser(cfg)
	check.WorkDir = &shell.WorkDirStatus{Enrolled: true}
	return check
}

func TestSelfRestartSkipsShellAutoEnable(t *testing.T) {
	paths := config.BuildPaths(t.TempDir(), t.TempDir())
	cfg := config.DefaultGatewayConfig()
	cfg.Shell.Enabled = true
	cfg.Shell.RunAsUser = `.\muse-shell`
	cfg.Shell.WorkingDir = t.TempDir()
	authMgr, _, err := auth.NewManager(paths.MasterTokenFile, paths.ScopedTokensFile, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	log, err := audit.Open(paths.AuditLogFile)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	settings := config.StartupSettings{AutoEnableShell: true, AutoEnableManage: true}
	if err := config.SaveStartupSettings(paths.StartupFile, settings); err != nil {
		t.Fatal(err)
	}

	for _, stop := range []string{"panic", "disable"} {
		t.Run(stop, func(t *testing.T) {
			parent, err := NewManagerWithShellBackend(paths, cfg, authMgr, log, &enrolledShellBackend{})
			if err != nil {
				t.Fatal(err)
			}
			if !parent.ShellEnabled() {
				t.Error("expected validated shell auto-enable on normal startup")
			}
			if stop == "panic" {
				parent.PanicOffExperimental()
			} else {
				parent.DisableShellAccess("approver", "")
			}
			if parent.ShellEnabled() {
				t.Error("explicit stop left /shell enabled")
			}
			parent.Close()

			child, err := NewManagerWithOptions(paths, cfg, authMgr, log, ManagerOptions{
				SelfRestart:  true,
				ShellBackend: &enrolledShellBackend{},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer child.Close()
			if child.ShellEnabled() {
				t.Fatal("self-restart reopened /shell without approval")
			}
			_, err = child.ExecShell(t.Context(), shell.ExecRequest{Script: "whoami"}, shell.ExecMeta{})
			var apiErr *httputil.ApiError
			if !errors.As(err, &apiErr) || apiErr.Code != "shell_disabled" {
				t.Fatalf("expected closed shell admission, got %v", err)
			}
			if !child.RemoteConfigEnabled() {
				t.Fatal("self-restart suppressed independent /manage auto-enable")
			}
			if _, _, err := child.ToggleShell(true); err != nil || !child.ShellEnabled() {
				t.Fatalf("fresh local enable failed: %v", err)
			}
			if got, err := config.LoadStartupSettings(paths.StartupFile); err != nil || got != settings {
				t.Fatalf("startup settings changed: %+v, %v", got, err)
			}
		})
	}
}
