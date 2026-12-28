package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/LORE-AILabs/tsgateway/internal/fsutil"
)

const (
	stateLockName     = "gateway.lock"
	gatewayPolicyName = "gateway-policy.json"
)

// LockState must follow MigrateState, which needs the destination to be absent.
// Keep the file open through shutdown. Never unlink it, so concurrent opens
// always contend for the same lock, even after an unclean exit.
func (p Paths) LockState() (*os.File, error) {
	if err := fsutil.EnsurePrivateDir(p.StateDir); err != nil {
		return nil, err
	}
	path := filepath.Join(p.StateDir, stateLockName)
	f, err := fsutil.OpenPrivateFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY)
	if os.IsExist(err) {
		f, err = fsutil.OpenPrivateFile(path, os.O_RDONLY)
	}
	if err != nil {
		return nil, err
	}
	if err := lockStateFile(f); err != nil {
		f.Close()
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}
	return f, nil
}

// LoadGatewayConfigForStartup checks the installation against private state
// before any tokens, startup preferences or listeners are initialized.
func (p Paths) LoadGatewayConfigForStartup() (GatewayConfig, error) {
	firstRun, err := p.firstGatewayRun()
	if err != nil {
		return GatewayConfig{}, err
	}
	cfg, err := LoadGatewayConfig(p.ConfigFile)
	if errors.Is(err, os.ErrNotExist) {
		if !firstRun {
			return GatewayConfig{}, errors.New("gateway.json is missing with existing gateway state; restore the original configuration before starting")
		}
		if err := p.initializeGatewayConfig(); err != nil {
			return GatewayConfig{}, err
		}
		cfg, err = LoadGatewayConfig(p.ConfigFile)
	}
	if err != nil {
		return GatewayConfig{}, err
	}
	if err := p.checkGatewayPolicy(cfg, firstRun); err != nil {
		return GatewayConfig{}, err
	}
	return cfg, nil
}

func (p Paths) firstGatewayRun() (bool, error) {
	entries, err := os.ReadDir(p.StateDir)
	if err != nil && !os.IsNotExist(err) {
		return false, fmt.Errorf("check gateway state: %w", err)
	}
	for _, entry := range entries {
		// The lock and startup log are created even on the very first run.
		if entry.Name() != stateLockName && entry.Name() != filepath.Base(p.AppLogFile) {
			return false, nil
		}
	}
	return true, nil
}

func (p Paths) initializeGatewayConfig() error {
	// Persist first-run defaults so the next launch can require the file.
	// Never replace a configuration installed concurrently.
	if err := os.MkdirAll(filepath.Dir(p.ConfigFile), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(p.ConfigFile, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteString("{}\n")
	return errors.Join(err, f.Close())
}

// Pin the validated policy, including future deadlines: the overlap can end
// while the gateway is running or stopped. The two scope modes have their own
// private records so verified_only can still be adopted independently.
func (p Paths) checkGatewayPolicy(cfg GatewayConfig, firstRun bool) error {
	source, err := filepath.Abs(p.ConfigFile)
	if err != nil {
		return err
	}
	modes := cfg.Security.LegacyApproval
	cfg.Security.LegacyApproval = LegacyApprovalConfig{}
	policy, err := json.Marshal(struct {
		Version  int                    `json:"version"`
		Source   string                 `json:"source"`
		Security SecurityConfig         `json:"security"`
		Until    *time.Time             `json:"legacy_approval_until"`
		Listener ApprovalAttestedConfig `json:"approval_attested_listener"`
	}{1, source, cfg.Security, cfg.LegacyApprovalUntil, cfg.ApprovalAttestedListener})
	if err != nil {
		return err
	}
	path := filepath.Join(p.StateDir, gatewayPolicyName)
	saved, err := fsutil.ReadPrivateFile(path)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("read gateway policy: %w", err)
	}
	// A local confirmation is specific to this source, policy and both modes.
	// Replace it with the normal record only after the scope checks succeed.
	digest := sha256.Sum256(fmt.Appendf(nil, "%s\n%s\n%s", policy, modes.Manage, modes.Shell))
	confirmation := fmt.Sprintf("confirm %x", digest)
	initialize := (firstRun && os.IsNotExist(err)) || strings.TrimSpace(string(saved)) == confirmation
	var missing error
	if !initialize {
		missing = fmt.Errorf("gateway policy changed or incomplete; restore the previous files or, after local review of %q, write %q to %q", source, confirmation, path)
		if !bytes.Equal(bytes.TrimSpace(saved), policy) {
			return missing
		}
	}
	if err := p.checkLegacyApprovals(modes, missing); err != nil {
		return err
	}
	if initialize {
		return fsutil.WriteFileAtomic(path, append(policy, '\n'), true)
	}
	return nil
}

// Record both scopes even when unrestricted, so a lost record is never
// mistaken for a scope that has always allowed legacy approval.
func (p Paths) checkLegacyApprovals(modes LegacyApprovalConfig, missing error) error {
	updates := make(map[string]LegacyApprovalMode)
	for _, scope := range []struct {
		service string
		mode    LegacyApprovalMode
	}{{"manage", modes.Manage}, {"shell", modes.Shell}} {
		path := filepath.Join(p.StateDir, "legacy-approval-"+scope.service)
		data, err := fsutil.ReadPrivateFile(path)
		if err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("read %s approval policy: %w", scope.service, err)
		}
		saved := LegacyApprovalMode(strings.TrimSpace(string(data)))
		switch {
		case missing != nil && saved != "default" && saved != LegacyApprovalAllow && saved != LegacyApprovalVerifiedOnly:
			return missing
		case scope.mode == LegacyApprovalVerifiedOnly:
			if saved != scope.mode {
				updates[path] = scope.mode
			}
		case os.IsNotExist(err):
			updates[path] = "default"
		case saved == "default" || (saved == LegacyApprovalAllow && scope.mode == LegacyApprovalAllow):
			continue
		default:
			return fmt.Errorf("security.legacy_approval.%s requires verified_only; restoring legacy approval requires explicit allow in both gateway.json and %s", scope.service, path)
		}
	}
	// Check both scopes before recording either choice.
	for path, mode := range updates {
		if err := fsutil.WriteFileAtomic(path, []byte(string(mode)+"\n"), true); err != nil {
			return err
		}
	}
	return nil
}
