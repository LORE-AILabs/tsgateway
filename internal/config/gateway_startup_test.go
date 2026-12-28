package config

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestGatewayConfigRequiresObjectAndNonblankUsers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gateway.json")
	for _, raw := range []string{
		" \nnull\t",
		`[]`,
		`{"security":{"allowed_tailscale_users":[" \t "]}}`,
		`{"security":{"approver_tailscale_users":["alice","\u3000"]}}`,
		`{"security":{"allowed_tailscale_users":[""]}}`,
		`{"security":{"approver_tailscale_users":[null]}}`,
	} {
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadGatewayConfig(path); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	if err := os.WriteFile(path, []byte(`{"security":{"allowed_tailscale_users":[" alice "],"approver_tailscale_users":[]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadGatewayConfig(path)
	if err != nil || len(cfg.Security.AllowedTailscaleUsers) != 1 || cfg.Security.AllowedTailscaleUsers[0] != "alice" {
		t.Fatalf("valid allowlists: %+v, %v", cfg.Security, err)
	}
}

func TestStateLockPerDirectoryAndRelease(t *testing.T) {
	p := BuildPaths(t.TempDir(), filepath.Join(t.TempDir(), "state"))
	lock, err := p.LockState()
	if err != nil {
		t.Fatal(err)
	}
	other := BuildPaths(p.RootDir, filepath.Join(t.TempDir(), "state"))
	second, err := other.LockState()
	if err != nil {
		lock.Close()
		t.Fatalf("independent state directory: %v", err)
	}
	defer second.Close()
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	next, err := p.LockState()
	if err != nil {
		t.Fatalf("reacquire after shutdown: %v", err)
	}
	next.Close()
}

func TestGatewayStartupFirstRunAndConfigLoss(t *testing.T) {
	p := BuildPaths(t.TempDir(), filepath.Join(t.TempDir(), "state"))
	lock, err := p.LockState()
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := os.WriteFile(p.AppLogFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := p.LoadGatewayConfigForStartup()
	if err != nil || cfg.Port != DefaultGatewayConfig().Port || cfg.Shell.Enabled {
		t.Fatalf("first run: %+v, %v", cfg, err)
	}
	if err := os.WriteFile(p.MasterTokenFile, []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := p.LoadGatewayConfigForStartup(); err != nil {
		t.Fatalf("restart after first run: %v", err)
	}
	moved := BuildPaths(t.TempDir(), p.StateDir)
	if _, err := moved.LoadGatewayConfigForStartup(); err == nil {
		t.Fatal("accepted a new executable root without gateway.json")
	}
}

func TestGatewayStartupMissingConfigWithExistingState(t *testing.T) {
	for _, name := range []string{"token", "tokens.json", "shell.json", "startup.json", "legacy-approval-shell"} {
		t.Run(name, func(t *testing.T) {
			p := BuildPaths(t.TempDir(), t.TempDir())
			path := filepath.Join(p.StateDir, name)
			const data = `{"auto_enable_manage":true,"auto_enable_shell":true}`
			if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := p.LoadGatewayConfigForStartup(); err == nil || !strings.Contains(err.Error(), "gateway.json") {
				t.Fatalf("missing gateway.json with %s: %v", name, err)
			}
			if _, err := os.Stat(p.ConfigFile); !os.IsNotExist(err) {
				t.Fatalf("unexpected config initialization: %v", err)
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != data {
				t.Fatalf("state changed: %q, %v", got, err)
			}
		})
	}
}

func writeGatewayConfig(t *testing.T, p Paths, raw string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p.ConfigFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.ConfigFile, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
}

func requireLocalReview(t *testing.T, p Paths) string {
	t.Helper()
	_, err := p.LoadGatewayConfigForStartup()
	if err == nil {
		t.Fatal("accepted gateway configuration without local review")
	}
	confirmation := regexp.MustCompile(`confirm [0-9a-f]{64}`).FindString(err.Error())
	if confirmation == "" || !strings.Contains(err.Error(), gatewayPolicyName) {
		t.Fatalf("missing local review instructions: %v", err)
	}
	return confirmation
}

func TestGatewayStartupConfigDiscovery(t *testing.T) {
	t.Setenv("TAILSCALE_GATEWAY_ROOT", "")
	t.Setenv("TAILSCALE_GATEWAY_STATE", t.TempDir())
	parent := t.TempDir()
	dist := filepath.Join(parent, "dist")
	exe := filepath.Join(dist, "tsgateway.exe")
	const restricted = `{"security":{"allowed_tailscale_users":["alice"]}}`
	writeGatewayConfig(t, BuildPaths(dist, ""), restricted)
	writeGatewayConfig(t, BuildPaths(parent, ""), `{}`)
	p := resolvePaths(exe)
	if p.RootDir != dist {
		t.Fatalf("initial root = %s", p.RootDir)
	}
	if _, err := p.LoadGatewayConfigForStartup(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(p.ConfigFile); err != nil {
		t.Fatal(err)
	}
	fallback := resolvePaths(exe)
	if fallback.RootDir != parent || fallback.StateDir != p.StateDir {
		t.Fatalf("unexpected fallback: %+v", fallback)
	}
	requireLocalReview(t, fallback)
	writeGatewayConfig(t, fallback, restricted)
	requireLocalReview(t, fallback)
	writeGatewayConfig(t, p, restricted)
	if _, err := resolvePaths(exe).LoadGatewayConfigForStartup(); err != nil {
		t.Fatalf("restored original configuration: %v", err)
	}
}

func TestGatewayStartupAllowlistsOnly(t *testing.T) {
	for _, key := range []string{"allowed_tailscale_users", "approver_tailscale_users"} {
		t.Run(key, func(t *testing.T) {
			p := BuildPaths(t.TempDir(), t.TempDir())
			writeGatewayConfig(t, p, fmt.Sprintf(`{"security":{"%s":["alice"]}}`, key))
			if _, err := p.LoadGatewayConfigForStartup(); err != nil {
				t.Fatal(err)
			}
			for _, users := range []string{`[]`, `["bob"]`, `["alice","bob"]`} {
				writeGatewayConfig(t, p, fmt.Sprintf(`{"security":{"%s":%s}}`, key, users))
				requireLocalReview(t, p)
			}
			writeGatewayConfig(t, p, fmt.Sprintf(`{"port":18790,"security":{"%s":[" alice "]}}`, key))
			if _, err := p.LoadGatewayConfigForStartup(); err != nil {
				t.Fatalf("equivalent policy: %v", err)
			}
		})
	}
}

func TestGatewayStartupPinsLegacyDeadline(t *testing.T) {
	for _, year := range []int{2000, 2100} {
		t.Run(fmt.Sprint(year), func(t *testing.T) {
			p := BuildPaths(t.TempDir(), t.TempDir())
			writeGatewayConfig(t, p, fmt.Sprintf(`{"legacy_approval_until":"%d-01-01T00:00:00Z"}`, year))
			cfg, err := p.LoadGatewayConfigForStartup()
			if err != nil {
				t.Fatal(err)
			}
			for _, service := range []string{"manage", "shell"} {
				if !cfg.LegacyApprovalRetired(service, *cfg.LegacyApprovalUntil) {
					t.Fatalf("legacy %s still active at deadline", service)
				}
			}
			for _, raw := range []string{`{}`, `{"legacy_approval_until":"2200-01-01T00:00:00Z"}`} {
				writeGatewayConfig(t, p, raw)
				requireLocalReview(t, p)
			}
		})
	}
}

func TestGatewayStartupUpgradeRequiresBoundConfirmation(t *testing.T) {
	p := BuildPaths(t.TempDir(), t.TempDir())
	writeGatewayConfig(t, p, `{}`)
	if err := os.WriteFile(p.MasterTokenFile, []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	confirmation := requireLocalReview(t, p)
	path := filepath.Join(p.StateDir, gatewayPolicyName)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("silently adopted policy: %v", err)
	}
	if err := os.WriteFile(path, []byte(confirmation+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	other := BuildPaths(t.TempDir(), p.StateDir)
	writeGatewayConfig(t, other, `{}`)
	requireLocalReview(t, other)
	writeGatewayConfig(t, p, `{"security":{"legacy_approval":{"shell":"allow"}}}`)
	requireLocalReview(t, p)
	writeGatewayConfig(t, p, `{}`)
	for range 2 {
		if _, err := p.LoadGatewayConfigForStartup(); err != nil {
			t.Fatalf("confirmed upgrade: %v", err)
		}
	}
	if data, err := os.ReadFile(path); err != nil || strings.Contains(string(data), confirmation) {
		t.Fatalf("confirmation not consumed: %s, %v", data, err)
	}
}

func TestGatewayStartupLostPolicy(t *testing.T) {
	for _, name := range []string{gatewayPolicyName, "legacy-approval-manage", "legacy-approval-shell"} {
		t.Run(name, func(t *testing.T) {
			p := BuildPaths(t.TempDir(), t.TempDir())
			writeGatewayConfig(t, p, `{"security":{"legacy_approval":{"manage":"verified_only","shell":"verified_only"}}}`)
			if _, err := p.LoadGatewayConfigForStartup(); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(p.StateDir, name)); err != nil {
				t.Fatal(err)
			}
			requireLocalReview(t, p)
			writeGatewayConfig(t, p, `{}`)
			if _, err := p.LoadGatewayConfigForStartup(); err == nil {
				t.Fatal("accepted downgrade with missing policy")
			}
		})
	}
}

func TestGatewayStartupRejectedPolicyLeavesScopesIntact(t *testing.T) {
	p := BuildPaths(t.TempDir(), t.TempDir())
	const original = `{"security":{"legacy_approval":{"shell":"verified_only"}}}`
	writeGatewayConfig(t, p, original)
	if _, err := p.LoadGatewayConfigForStartup(); err != nil {
		t.Fatal(err)
	}
	writeGatewayConfig(t, p, `{"security":{"legacy_approval":{"manage":"verified_only"}}}`)
	if _, err := p.LoadGatewayConfigForStartup(); err == nil {
		t.Fatal("accepted shell rollback")
	}
	writeGatewayConfig(t, p, original)
	if _, err := p.LoadGatewayConfigForStartup(); err != nil {
		t.Fatalf("rejected change pinned manage: %v", err)
	}
	for _, name := range []string{"legacy-approval-shell", gatewayPolicyName} {
		path := filepath.Join(p.StateDir, name)
		if err := os.WriteFile(path, []byte("truncated"), 0o600); err != nil {
			t.Fatal(err)
		}
		confirmation := requireLocalReview(t, p)
		if err := os.WriteFile(filepath.Join(p.StateDir, gatewayPolicyName), []byte(confirmation), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := p.LoadGatewayConfigForStartup(); err != nil {
			t.Fatalf("confirmed repair of %s: %v", name, err)
		}
	}
}

func TestVerifiedOnlyRequiresLocalRollback(t *testing.T) {
	for _, service := range []string{"manage", "shell"} {
		t.Run(service, func(t *testing.T) {
			state := t.TempDir()
			p := BuildPaths(t.TempDir(), state)
			load := func(raw string) (GatewayConfig, error) {
				writeGatewayConfig(t, p, raw)
				return p.LoadGatewayConfigForStartup()
			}
			verified := fmt.Sprintf(`{"security":{"legacy_approval":{"%s":"verified_only"}}}`, service)
			allow := fmt.Sprintf(`{"security":{"legacy_approval":{"%s":"allow"}}}`, service)
			if _, err := load(allow); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				cfg, err := load(verified)
				if err != nil || !cfg.LegacyApprovalRetired(service, time.Now()) {
					t.Fatalf("verified_only: %v", err)
				}
			}
			for _, raw := range []string{`{}`, allow} {
				if _, err := load(raw); err == nil {
					t.Errorf("accepted downgrade via gateway.json alone: %s", raw)
				}
			}
			path := filepath.Join(state, "legacy-approval-"+service)
			if err := os.WriteFile(path, []byte("allow\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := load(`{}`); err == nil {
				t.Fatal("accepted rollback without explicit allow in gateway.json")
			}
			cfg, err := load(allow)
			if err != nil || cfg.LegacyApprovalRetired(service, time.Now()) {
				t.Fatalf("explicit local rollback: %v", err)
			}
			if _, err := load(verified); err != nil {
				t.Fatal(err)
			}
			if _, err := load(allow); err == nil {
				t.Fatal("reused prior rollback after returning to verified_only")
			}
		})
	}
}
