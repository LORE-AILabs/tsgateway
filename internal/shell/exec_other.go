//go:build !windows

package shell

import (
	"context"
	"errors"

	"github.com/LORE-AILabs/tsgateway/internal/config"
)

type unsupportedBackend struct{}

// NewDefaultBackend returns a fail-closed stub backend on non-Windows platforms.
func NewDefaultBackend(_ string) Backend { return unsupportedBackend{} }

func (unsupportedBackend) VerifyStandardUser(cfg config.ShellConfig) UserCheckResult {
	return UserCheckResult{
		OK:        false,
		RunAsUser: cfg.RunAsUser,
		Detail:    "/shell の実プロセス実行は Windows 専用です（専用標準ユーザー隔離のため）",
	}
}

func (unsupportedBackend) SaveCredentials(target, username, password string) error {
	return errors.New("Windows Credential Manager is only available on Windows")
}

func (unsupportedBackend) DeleteCredentials(target string) error {
	return errors.New("Windows Credential Manager is only available on Windows")
}

func (unsupportedBackend) HasCredentials(target string) (bool, string) {
	return false, ""
}

func (unsupportedBackend) StartPowerShell(ctx context.Context, cfg config.ShellConfig, workDir LaunchDirectory, script string) (*StartedProcess, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return nil, errors.New("/shell PowerShell execution is only supported on Windows")
}

func (unsupportedBackend) validateWorkDir(cfg config.ShellConfig, _ enrollmentMode, _ commitWorkDirPin) (WorkDirStatus, *workDirError) {
	return WorkDirStatus{Root: cfg.WorkingDir, Policy: cfg.EffectiveWorkDirPolicy()},
		rejectWorkDir("platform", "windows_required", unavailableWorkDir, true, nil)
}
