package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestShellOverrideErrorsDisableShellAndDiscardChanges(t *testing.T) {
	base := DefaultShellConfig()
	base.Enabled, base.RunAsUser = true, `.\dedicated`
	dir := t.TempDir()
	path := filepath.Join(dir, "shell.json")
	if got, err := LoadShellConfigOverride(path, base); got != base || err != nil {
		t.Fatalf("missing shell override: config=%+v error=%v", got, err)
	}
	fallback := base
	fallback.Enabled = false
	if got, err := LoadShellConfigOverride(dir, base); got != fallback || err == nil {
		t.Fatalf("unreadable shell override: config=%+v error=%v", got, err)
	}
	for _, raw := range []string{
		`{"run_as_user":"discard","enabled":true,"unknown":1}`,
		`{"run_as_user":"discard","enabled":true,"request_ttl_minutes":99999}`,
		`{"run_as_user":"discard","enabled":`,
		`null`,
	} {
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := LoadShellConfigOverride(path, base); got != fallback || err == nil {
			t.Fatalf("%s: config=%+v error=%v", raw, got, err)
		}
	}
	if err := os.WriteFile(path, []byte(`{"command_timeout_seconds":77}`), 0o600); err != nil {
		t.Fatal(err)
	}
	want := base
	want.CommandTimeoutSeconds = 77
	if got, err := LoadShellConfigOverride(path, base); got != want || err != nil {
		t.Fatalf("valid shell override: config=%+v error=%v", got, err)
	}
}

func TestValidateStrictJSONRejectsDuplicates(t *testing.T) {
	if err := ValidateStrictJSON([]byte(`{"a":1,"b":2}`)); err != nil {
		t.Fatalf("valid JSON rejected: %v", err)
	}
	if err := ValidateStrictJSON([]byte(`{"a":1,"a":2}`)); err == nil {
		t.Fatal("duplicate key should be rejected")
	}
	if err := ValidateStrictJSON([]byte(`{"nested":{"x":1,"x":2}}`)); err == nil {
		t.Fatal("nested duplicate key should be rejected")
	}
	if err := ValidateStrictJSON([]byte(`{"a":1} trailing`)); err == nil {
		t.Fatal("trailing token should be rejected")
	}
}

func TestLoadGatewayConfigIgnoresRetiredFieldsAndRejectsUnknown(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "gateway.json")

	// Legacy gateway.json containing retired comfyui & experimental fields must still load cleanly.
	legacy := `{
  "port": 18789,
  "comfyui": {
    "port": 8189,
    "startup_policy": "always_off",
    "output_dir": "D:\\ComfyUI\\output"
  },
  "security": {
    "exclusive_experimental_mode": true,
    "default_experimental_ttl_minutes": 60,
    "default_experimental_idle_minutes": 30,
    "manage_request_ttl_minutes": 12,
    "max_concurrent_http": 64
  }
}`
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadGatewayConfig(path)
	if err != nil {
		t.Fatalf("legacy gateway.json should load cleanly: %v", err)
	}
	if cfg.Port != 18789 || cfg.Security.ManageRequestTTLMinutes != 12 {
		t.Fatalf("unexpected loaded config: %+v", cfg)
	}

	// Truly unknown fields must still be rejected.
	unknown := `{"port": 18789, "unexpected_key": true}`
	if err := os.WriteFile(path, []byte(unknown), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadGatewayConfig(path); err == nil {
		t.Fatal("unknown top-level field should be rejected")
	}

	unknownSec := `{"port": 18789, "security": {"unknown_sec_key": 1}}`
	if err := os.WriteFile(path, []byte(unknownSec), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadGatewayConfig(path); err == nil {
		t.Fatal("unknown security field should be rejected")
	}
}

func TestDefaultApprovalRequestTTLIs15Minutes(t *testing.T) {
	dir := t.TempDir()

	// 1. A first run without gateway.json defaults to 15 minutes for both manage and shell.
	missingCfg, err := BuildPaths(dir, t.TempDir()).LoadGatewayConfigForStartup()
	if err != nil {
		t.Fatalf("missing gateway.json: %v", err)
	}
	if got := missingCfg.Security.EffectiveManageRequestTTL(); got != 15 {
		t.Fatalf("default manage TTL = %d, want 15", got)
	}
	if got := missingCfg.Shell.EffectiveRequestTTLMinutes(); got != 15 {
		t.Fatalf("default shell TTL = %d, want 15", got)
	}

	// 2. Existing gateway.json without explicit TTL keys defaults both to 15 minutes.
	noTTLPath := filepath.Join(dir, "no-ttl.json")
	if err := os.WriteFile(noTTLPath, []byte(`{"port":18789,"security":{"max_concurrent_http":64},"shell":{"enabled":false}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	noTTLCfg, err := LoadGatewayConfig(noTTLPath)
	if err != nil {
		t.Fatalf("no-ttl gateway.json: %v", err)
	}
	if got := noTTLCfg.Security.EffectiveManageRequestTTL(); got != 15 {
		t.Fatalf("omitted manage TTL = %d, want 15", got)
	}
	if got := noTTLCfg.Shell.EffectiveRequestTTLMinutes(); got != 15 {
		t.Fatalf("omitted shell TTL = %d, want 15", got)
	}

	// 3. Explicit 0 uses effective default 15 minutes; explicit positive override is preserved.
	zeroTTLPath := filepath.Join(dir, "zero-ttl.json")
	if err := os.WriteFile(zeroTTLPath, []byte(`{"port":18789,"security":{"manage_request_ttl_minutes":0,"max_concurrent_http":64},"shell":{"request_ttl_minutes":0}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	zeroCfg, err := LoadGatewayConfig(zeroTTLPath)
	if err != nil {
		t.Fatalf("zero-ttl gateway.json: %v", err)
	}
	if got := zeroCfg.Security.EffectiveManageRequestTTL(); got != 15 {
		t.Fatalf("zero manage TTL = %d, want 15", got)
	}
	if got := zeroCfg.Shell.EffectiveRequestTTLMinutes(); got != 15 {
		t.Fatalf("zero shell TTL = %d, want 15", got)
	}

	overridePath := filepath.Join(dir, "override-ttl.json")
	if err := os.WriteFile(overridePath, []byte(`{"port":18789,"security":{"manage_request_ttl_minutes":20,"max_concurrent_http":64},"shell":{"request_ttl_minutes":25}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	overrideCfg, err := LoadGatewayConfig(overridePath)
	if err != nil {
		t.Fatalf("override-ttl gateway.json: %v", err)
	}
	if got := overrideCfg.Security.EffectiveManageRequestTTL(); got != 20 {
		t.Fatalf("override manage TTL = %d, want 20", got)
	}
	if got := overrideCfg.Shell.EffectiveRequestTTLMinutes(); got != 25 {
		t.Fatalf("override shell TTL = %d, want 25", got)
	}
}
