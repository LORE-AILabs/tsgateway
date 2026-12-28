package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/LORE-AILabs/tsgateway/internal/fsutil"
)

// GatewayConfig is loaded from config/gateway.json.
type GatewayConfig struct {
	Port                     int                    `json:"port"`
	Security                 SecurityConfig         `json:"security"`
	Shell                    ShellConfig            `json:"shell,omitempty"`
	LegacyApprovalUntil      *time.Time             `json:"legacy_approval_until,omitempty"`
	ApprovalAttestedListener ApprovalAttestedConfig `json:"approval_attested_listener,omitzero"`
	ApprovalIngress          ApprovalIngressConfig  `json:"approval_ingress,omitzero"`
}

// ShellConfig configures the opt-in /shell PowerShell endpoint (dedicated standard user, no active TTL window).
type ShellConfig struct {
	Enabled                 bool   `json:"enabled"`
	RunAsUser               string `json:"run_as_user"`
	CredentialTarget        string `json:"credential_target,omitempty"`
	WorkingDir              string `json:"working_dir"`
	WorkDirPolicy           string `json:"workdir_policy,omitempty"`
	WorkDirGeneration       string `json:"workdir_generation,omitempty"` // assigned on local config changes
	ShellBinary             string `json:"shell_binary,omitempty"`
	RequestTTLMinutes       int    `json:"request_ttl_minutes,omitempty"`
	CommandTimeoutSeconds   int    `json:"command_timeout_seconds,omitempty"`
	MaxBackgroundProcesses  int    `json:"max_background_processes,omitempty"`
	MaxOutputBytes          int    `json:"max_output_bytes,omitempty"`
	MaxScriptBytes          int    `json:"max_script_bytes,omitempty"`
	TranscriptRetentionDays int    `json:"transcript_retention_days,omitempty"`
}

// Report leaves ACLs and ownership entirely under operator control. The
// accepted compensating controls are /shell disable, Panic OFF and Job Object
// termination. Enforce also requires the configured root and descendants to
// pass the ACL policy. Both modes require directory identity and integrity.
const (
	WorkDirReport  = "report"
	WorkDirEnforce = "enforce"

	// DefaultManageRequestTTLMinutes is the default expiration for pending /manage approval requests.
	DefaultManageRequestTTLMinutes = 15
	// DefaultShellRequestTTLMinutes is the default expiration for pending /shell approval requests.
	DefaultShellRequestTTLMinutes = 15
)

func (s ShellConfig) EffectiveWorkDirPolicy() string {
	if s.WorkDirPolicy == "" {
		return WorkDirReport
	}
	return s.WorkDirPolicy
}

const (
	DefaultCredentialTarget = AppName + ":ShellUser"
	LegacyCredentialTarget = LegacyAppName + ":ShellUser"
)

func (s ShellConfig) EffectiveCredentialTarget() string {
	if strings.EqualFold(strings.TrimSpace(s.CredentialTarget), LegacyCredentialTarget) {
		return DefaultCredentialTarget
	}
	if strings.TrimSpace(s.CredentialTarget) != "" {
		return strings.TrimSpace(s.CredentialTarget)
	}
	return DefaultCredentialTarget
}

func (s ShellConfig) EffectiveShellBinary() string {
	b := strings.ToLower(strings.TrimSpace(s.ShellBinary))
	if b == "" {
		return "powershell.exe"
	}
	return b
}

func (s ShellConfig) EffectiveRequestTTLMinutes() int {
	if s.RequestTTLMinutes <= 0 {
		return DefaultShellRequestTTLMinutes
	}
	return s.RequestTTLMinutes
}

func (s ShellConfig) EffectiveCommandTimeoutSeconds() int {
	if s.CommandTimeoutSeconds <= 0 {
		return 60
	}
	return s.CommandTimeoutSeconds
}

func (s ShellConfig) EffectiveMaxBackgroundProcesses() int {
	if s.MaxBackgroundProcesses <= 0 {
		return 8
	}
	return s.MaxBackgroundProcesses
}

func (s ShellConfig) EffectiveMaxOutputBytes() int {
	if s.MaxOutputBytes <= 0 {
		return 1024 * 1024
	}
	return s.MaxOutputBytes
}

func (s ShellConfig) EffectiveMaxScriptBytes() int {
	if s.MaxScriptBytes <= 0 {
		return 64 * 1024
	}
	return s.MaxScriptBytes
}

func (s ShellConfig) EffectiveTranscriptRetentionDays() int {
	if s.TranscriptRetentionDays <= 0 {
		return 90
	}
	return s.TranscriptRetentionDays
}

// Validate checks bounds and allowlists on ShellConfig.
func (s *ShellConfig) Validate() error {
	s.RunAsUser = strings.TrimSpace(s.RunAsUser)
	s.CredentialTarget = strings.TrimSpace(s.CredentialTarget)
	if s.CredentialTarget != "" {
		s.CredentialTarget = s.EffectiveCredentialTarget()
	}
	s.WorkDirPolicy = s.EffectiveWorkDirPolicy()
	if s.WorkDirPolicy != WorkDirReport && s.WorkDirPolicy != WorkDirEnforce {
		return fmt.Errorf("shell.workdir_policy must be report or enforce")
	}
	bin := s.EffectiveShellBinary()
	if bin != "powershell.exe" && bin != "pwsh.exe" {
		return fmt.Errorf("shell.shell_binary must be powershell.exe or pwsh.exe (got %q)", s.ShellBinary)
	}
	if s.ShellBinary != "" {
		s.ShellBinary = bin
	}
	if s.RequestTTLMinutes < 0 || s.RequestTTLMinutes > 30 {
		return fmt.Errorf("shell.request_ttl_minutes must be 0..30")
	}
	if s.CommandTimeoutSeconds < 0 || s.CommandTimeoutSeconds > 600 {
		return fmt.Errorf("shell.command_timeout_seconds must be 0..600")
	}
	if s.MaxBackgroundProcesses < 0 || s.MaxBackgroundProcesses > 16 {
		return fmt.Errorf("shell.max_background_processes must be 0..16")
	}
	if s.MaxOutputBytes != 0 && (s.MaxOutputBytes < 4096 || s.MaxOutputBytes > 4*1024*1024) {
		return fmt.Errorf("shell.max_output_bytes must be 4096..4194304")
	}
	if s.MaxScriptBytes != 0 && (s.MaxScriptBytes < 1024 || s.MaxScriptBytes > 256*1024) {
		return fmt.Errorf("shell.max_script_bytes must be 1024..262144")
	}
	if s.TranscriptRetentionDays < 0 || s.TranscriptRetentionDays > 3650 {
		return fmt.Errorf("shell.transcript_retention_days must be 0..3650")
	}
	return nil
}

// DefaultShellConfig returns safe opt-in defaults for /shell (disabled by default).
func DefaultShellConfig() ShellConfig {
	return ShellConfig{
		Enabled:                 false,
		RunAsUser:               "",
		CredentialTarget:        DefaultCredentialTarget,
		WorkingDir:              "",
		WorkDirPolicy:           WorkDirReport,
		ShellBinary:             "powershell.exe",
		RequestTTLMinutes:       DefaultShellRequestTTLMinutes,
		CommandTimeoutSeconds:   60,
		MaxBackgroundProcesses:  8,
		MaxOutputBytes:          1024 * 1024,
		MaxScriptBytes:          64 * 1024,
		TranscriptRetentionDays: 90,
	}
}

// SecurityConfig controls gateway-wide safety rails.
type SecurityConfig struct {
	// RemoteConfigTTLMinutes is retained for backward compatibility with existing gateway.json files;
	// /manage no longer uses an automatic active time window (explicit disable / Panic OFF only).
	RemoteConfigTTLMinutes  int                  `json:"remote_config_ttl_minutes,omitempty"`
	ManageRequestTTLMinutes int                  `json:"manage_request_ttl_minutes,omitempty"`
	MaxConcurrentHTTP       int                  `json:"max_concurrent_http"`
	AllowedTailscaleUsers   []string             `json:"allowed_tailscale_users"`
	ApproverTailscaleUsers  []string             `json:"approver_tailscale_users,omitempty"`
	VerifiedApprovers       []VerifiedApprover   `json:"verified_approvers,omitempty"`
	LegacyApproval          LegacyApprovalConfig `json:"legacy_approval,omitzero"`
}

// EffectiveManageRequestTTL returns the pending request expiration in minutes for /manage approvals (default 15).
func (s SecurityConfig) EffectiveManageRequestTTL() int {
	if s.ManageRequestTTLMinutes <= 0 {
		return DefaultManageRequestTTLMinutes
	}
	return s.ManageRequestTTLMinutes
}

// DefaultGatewayConfig returns safe defaults matching the existing deployment.
func DefaultGatewayConfig() GatewayConfig {
	return GatewayConfig{
		Port: 18789,
		Security: SecurityConfig{
			RemoteConfigTTLMinutes:  0,
			ManageRequestTTLMinutes: DefaultManageRequestTTLMinutes,
			MaxConcurrentHTTP:       64,
			AllowedTailscaleUsers:   []string{},
			ApproverTailscaleUsers:  []string{},
		},
		Shell: DefaultShellConfig(),
	}
}

// stripRetiredGatewayFields removes known pre-Phase-2 fields (comfyui and experimental timer keys)
// so existing gateway.json files upgrade cleanly while unknown fields remain strictly rejected.
func stripRetiredGatewayFields(raw []byte) ([]byte, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return raw, nil
	}
	delete(top, "comfyui")
	if secRaw, ok := top["security"]; ok {
		var sec map[string]json.RawMessage
		if err := json.Unmarshal(secRaw, &sec); err == nil && sec != nil {
			delete(sec, "exclusive_experimental_mode")
			delete(sec, "default_experimental_ttl_minutes")
			delete(sec, "default_experimental_idle_minutes")
			cleanedSec, err := json.Marshal(sec)
			if err != nil {
				return nil, err
			}
			top["security"] = cleanedSec
		}
	}
	return json.Marshal(top)
}

// LoadGatewayConfig requires a configuration file. Only gateway startup can
// determine whether a missing file is safe to initialize.
func LoadGatewayConfig(path string) (GatewayConfig, error) {
	cfg := DefaultGatewayConfig()
	raw, err := os.ReadFile(path)
	if err != nil {
		return GatewayConfig{}, fmt.Errorf("read gateway.json: %w", err)
	}
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}) // tolerate UTF-8 BOM
	if err := ValidateStrictJSON(raw); err != nil {
		return cfg, fmt.Errorf("gateway.json: %w", err)
	}
	if bytes.TrimSpace(raw)[0] != '{' {
		return cfg, errors.New("gateway.json must contain an object")
	}
	cleaned, err := stripRetiredGatewayFields(raw)
	if err != nil {
		return cfg, fmt.Errorf("normalize gateway.json: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(cleaned))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("decode gateway.json: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return cfg, fmt.Errorf("validate gateway.json: %w", err)
	}
	return cfg, nil
}

// LoadShellConfigOverride loads optional local-only shell.json overrides (configured via local Admin UI).
func LoadShellConfigOverride(path string, base ShellConfig) (ShellConfig, error) {
	fallback := base
	fallback.Enabled = false
	raw, err := fsutil.ReadPrivateFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return base, nil
		}
		return fallback, fmt.Errorf("read shell.json: %w", err)
	}
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	if err := ValidateStrictJSON(raw); err != nil {
		return fallback, fmt.Errorf("shell.json: %w", err)
	}
	if bytes.TrimSpace(raw)[0] != '{' {
		return fallback, errors.New("shell.json must contain an object")
	}
	cfg := base
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return fallback, fmt.Errorf("decode shell.json: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return fallback, fmt.Errorf("validate shell.json: %w", err)
	}
	return cfg, nil
}

// SaveShellConfigOverride atomically writes local-only shell.json with owner-only ACLs.
func SaveShellConfigOverride(path string, cfg ShellConfig) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return fsutil.WriteFileAtomic(path, data, true)
}

// Validate checks bounds on GatewayConfig.
func (c *GatewayConfig) Validate() error {
	if c.Port < 1 || c.Port > 65535 {
		return fmt.Errorf("port must be 1..65535 (got %d)", c.Port)
	}
	if c.Security.RemoteConfigTTLMinutes < 0 || c.Security.RemoteConfigTTLMinutes > 240 {
		return fmt.Errorf("security.remote_config_ttl_minutes must be 0..240")
	}
	if c.Security.ManageRequestTTLMinutes < 0 || c.Security.ManageRequestTTLMinutes > 60 {
		return fmt.Errorf("security.manage_request_ttl_minutes must be 0..60")
	}
	if c.Security.MaxConcurrentHTTP < 4 || c.Security.MaxConcurrentHTTP > 512 {
		return fmt.Errorf("security.max_concurrent_http must be 4..512")
	}
	for i, u := range c.Security.AllowedTailscaleUsers {
		c.Security.AllowedTailscaleUsers[i] = strings.TrimSpace(u)
		if c.Security.AllowedTailscaleUsers[i] == "" {
			return fmt.Errorf("security.allowed_tailscale_users[%d] must not be blank", i)
		}
	}
	for i, u := range c.Security.ApproverTailscaleUsers {
		c.Security.ApproverTailscaleUsers[i] = strings.TrimSpace(u)
		if c.Security.ApproverTailscaleUsers[i] == "" {
			return fmt.Errorf("security.approver_tailscale_users[%d] must not be blank", i)
		}
	}
	if err := c.Shell.Validate(); err != nil {
		return err
	}
	return c.validateApproval()
}
