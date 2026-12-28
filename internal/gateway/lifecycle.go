package gateway

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/LORE-AILabs/tsgateway/internal/audit"
	"github.com/LORE-AILabs/tsgateway/internal/auth"
	"github.com/LORE-AILabs/tsgateway/internal/config"
	"github.com/LORE-AILabs/tsgateway/internal/fsutil"
	"github.com/LORE-AILabs/tsgateway/internal/httputil"
	"github.com/LORE-AILabs/tsgateway/internal/shell"
	"github.com/LORE-AILabs/tsgateway/internal/sysinfo"
)

// ShellRuntimeStatus summarizes the isolated /shell gate and standard-user execution state (never exposed to /manage).
type ShellRuntimeStatus struct {
	BackendFailed        bool                `json:"backend_failed,omitempty"`
	ApprovalSource       string              `json:"approval_source,omitempty"`
	ActiveTransfers      int                 `json:"active_transfers"`
	Configured           bool                `json:"configured"`
	Config               config.ShellConfig  `json:"config"`
	HasCredentials       bool                `json:"has_credentials"`
	CredentialUser       string              `json:"credential_user,omitempty"`
	HasExecToken         bool                `json:"has_exec_token"`
	HasApproverToken     bool                `json:"has_approver_token"`
	Enabled              bool                `json:"enabled"`
	EnabledAt            *time.Time          `json:"enabled_at,omitempty"`
	ApprovedBy           string              `json:"approved_by,omitempty"`
	ActiveExecCount      int                 `json:"active_exec_count"`
	BackgroundCount      int                 `json:"background_count"`
	StartingCount        int                 `json:"starting_count,omitempty"`
	UnconfirmedStopCount int                 `json:"unconfirmed_stop_count"`
	RemainingJobIDs      []string            `json:"remaining_job_ids"`
	TerminationRetrying  bool                `json:"termination_retrying,omitempty"`
	LastStopError        string              `json:"last_stop_error,omitempty"`
	PendingRequest       *ApprovalRequest    `json:"pending_request,omitempty"`
	LoadError            string              `json:"load_error,omitempty"`
	WorkDir              shell.WorkDirStatus `json:"workdir"`
}

// Snapshot is the complete state rendered by Tray and Admin UI.
type Snapshot struct {
	StorageFailure             string              `json:"storage_failure,omitempty"`
	RemoteConfigApprovalSource string              `json:"remote_config_approval_source,omitempty"`
	GatewayPort                int                 `json:"gateway_port"`
	RemoteConfigEnabled        bool                `json:"remote_config_enabled"`
	RemoteConfigEnabledAt      *time.Time          `json:"remote_config_enabled_at,omitempty"`
	RemoteConfigApprovedBy     string              `json:"remote_config_approved_by,omitempty"`
	ManageRequestTTLMinutes    int                 `json:"manage_request_ttl_minutes"`
	PendingManageRequest       *ApprovalRequest    `json:"pending_manage_request,omitempty"`
	Shell                      *ShellRuntimeStatus `json:"shell,omitempty"`
	HostInfo                   sysinfo.Info        `json:"host_info"`
}

// Manager coordinates gateway approval gates, /shell execution, self-restart, and runtime state.
type Manager struct {
	ready                    bool // protected by mu
	mu                       sync.RWMutex
	shellStateMu             sync.RWMutex // serializes shellGate <-> shellRunner admitting transitions
	shellReenrolling         bool         // guarded by shellStateMu
	paths                    config.Paths
	cfg                      config.GatewayConfig
	auth                     *auth.Manager
	audit                    *audit.Logger
	hostInfo                 sysinfo.Info
	manageGate               *approvalGate
	shellGate                *approvalGate
	shellRunner              *shell.Runner
	shellLoadErr             string
	internalReserved         map[int]bool
	onNotify                 func(title, msg string)
	onStateChange            func()
	version                  string
	startedAt                time.Time
	restartMu                sync.Mutex
	restartPending           bool
	restartShutdownTriggered bool
	restartHooks             RestartHooks
}

// NewManager initializes the /manage gate, /shell runner, and runtime state.
func NewManager(
	paths config.Paths,
	cfg config.GatewayConfig,
	authMgr *auth.Manager,
	auditLog *audit.Logger,
) (*Manager, error) {
	return NewManagerWithOptions(paths, cfg, authMgr, auditLog, ManagerOptions{})
}

// NewManagerWithShellBackend initializes Manager with an injectable shell.Backend (nil uses native OS default).
func NewManagerWithShellBackend(
	paths config.Paths,
	cfg config.GatewayConfig,
	authMgr *auth.Manager,
	auditLog *audit.Logger,
	shellBackend shell.Backend,
) (*Manager, error) {
	return NewManagerWithOptions(paths, cfg, authMgr, auditLog, ManagerOptions{ShellBackend: shellBackend})
}

// ManagerOptions describes the process startup context.
type ManagerOptions struct {
	SelfRestart  bool // Successor of /manage/restart or /system/restart.
	ShellBackend shell.Backend
}

// NewManagerWithOptions initializes the gates before any listener can use them.
func NewManagerWithOptions(
	paths config.Paths,
	cfg config.GatewayConfig,
	authMgr *auth.Manager,
	auditLog *audit.Logger,
	opts ManagerOptions,
) (*Manager, error) {
	if err := fsutil.EnsurePrivateDir(paths.StateDir); err != nil {
		return nil, fmt.Errorf("init gateway state dir: %w", err)
	}

	shellCfg, shellCfgErr := config.LoadShellConfigOverride(paths.ShellConfigFile, cfg.Shell)
	shellErrStr := ""
	if shellCfgErr != nil {
		shellErrStr = shellCfgErr.Error()
		auditLog.Record(audit.Event{Kind: "config", Service: "shell", Action: "shell_config_load_failed", Detail: shellErrStr})
	}
	shellBackend := opts.ShellBackend
	if shellBackend == nil {
		shellBackend = shell.NewDefaultBackend(paths.ShellWorkDirPinFile)
	}
	shellRunner, err := shell.NewRunner(shellCfg, paths.ShellTranscriptDir, shellBackend)
	if err != nil {
		return nil, fmt.Errorf("init shell runner: %w", err)
	}
	shellRunner.SetProtectedStateDir(paths.StateDir)
	// Admission stays closed until a validated gate transition.
	_ = shellRunner.SetAdmitting(false)

	m := &Manager{
		paths:            paths,
		cfg:              cfg,
		auth:             authMgr,
		audit:            auditLog,
		hostInfo:         sysinfo.Collect(),
		manageGate:       newApprovalGate("manage", time.Duration(cfg.Security.EffectiveManageRequestTTL())*time.Minute),
		shellGate:        newApprovalGate("shell", time.Duration(shellCfg.EffectiveRequestTTLMinutes())*time.Minute),
		shellRunner:      shellRunner,
		shellLoadErr:     shellErrStr,
		internalReserved: make(map[int]bool),
		version:          "dev",
		startedAt:        time.Now().UTC(),
	}
	m.shellRunner.SetHooks(
		func() { m.emitChange() },
		func(jobID string) {
			m.audit.Record(audit.Event{
				Kind:    "lifecycle",
				Service: "shell",
				Action:  "shell_stop_recovered",
				Detail:  jobID,
			})
		},
	)
	m.shellRunner.SetWorkDirAuditHook(func(event shell.WorkDirAudit, meta shell.ExecMeta) {
		action := "shell_workdir_diagnostics"
		if event.Failure != nil {
			action = "shell_workdir_rejected"
		}
		m.audit.Record(audit.Event{Kind: "shell", Service: "shell", Action: action,
			TokenLabel: meta.CallerLabel, TailscaleUser: meta.TailscaleUser, ShellWorkDir: &event})
	})
	m.shellRunner.SetUploadCleanupAuditHook(func(id, reason string) {
		m.audit.Record(audit.Event{
			Kind: "shell", Service: "shell", Action: "shell_file_upload_cleanup_failed",
			Detail: fmt.Sprintf("upload_id=%s reason=%s", id, reason),
		})
	})
	m.initializeGates(opts.SelfRestart)
	if removed := m.shellRunner.CleanupOrphanedUploads(); removed > 0 {
		m.audit.Record(audit.Event{
			Kind:    "lifecycle",
			Service: "shell",
			Action:  "shell_orphaned_uploads_cleaned",
			Detail:  fmt.Sprintf("removed=%d", removed),
		})
	}

	if cfg.ApprovalAttestedListener.Enabled {
		m.AddInternalReservedPort(cfg.ApprovalAttestedListener.Port)
	}

	return m, nil
}

func (m *Manager) SetHooks(onNotify func(title, msg string), onStateChange func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onNotify = onNotify
	m.onStateChange = onStateChange
}

func (m *Manager) notify(title, msg string) {
	m.mu.RLock()
	fn := m.onNotify
	m.mu.RUnlock()
	if fn != nil {
		fn(title, msg)
	}
}

func (m *Manager) emitChange() {
	m.mu.RLock()
	fn := m.onStateChange
	m.mu.RUnlock()
	if fn != nil {
		fn()
	}
}

// AddInternalReservedPort registers a runtime-bound loopback port (such as the local Admin UI
// ephemeral port or dynamic Gateway listen port) without disclosing it in public /manage/status responses.
func (m *Manager) AddInternalReservedPort(port int) {
	if port <= 0 {
		return
	}
	m.mu.Lock()
	m.internalReserved[port] = true
	m.mu.Unlock()
}

func (m *Manager) publicReservedPorts() map[int]bool {
	out := map[int]bool{config.LegacyServePort: true}
	if m.cfg.Port > 0 {
		out[m.cfg.Port] = true
	}
	return out
}

func (m *Manager) Paths() config.Paths { return m.paths }

func (m *Manager) GatewayConfig() config.GatewayConfig { return m.cfg }

func (m *Manager) Auth() *auth.Manager { return m.auth }

func (m *Manager) Audit() *audit.Logger { return m.audit }

func (m *Manager) recordExpiredManageRequest(exp *ApprovalRequest) {
	if exp == nil {
		return
	}
	m.audit.Record(audit.Event{
		Kind:    "lifecycle",
		Service: "manage",
		Action:  "manage_request_expired",
		Detail:  exp.ID,
	})
}

// RemoteConfigEnabled reports whether Muse remote provisioning (/manage/*) is currently open.
func (m *Manager) RemoteConfigEnabled() bool {
	return m.manageGate.Enabled()
}

// ToggleRemoteConfig opens or closes the /manage/* provisioning API directly from the local PC (no active TTL window).
func (m *Manager) ToggleRemoteConfig(enable bool) error {
	return m.toggleManage(enable, approvalLocal)
}

func (m *Manager) toggleManage(enable bool, source string) error {
	_, resolvedPending, expired := m.manageGate.SetLocalEnabled(enable, source, time.Now())
	if source == approvalStartup {
		return nil
	}
	m.recordExpiredManageRequest(expired)

	if resolvedPending != nil {
		act := "manage_request_canceled"
		if enable {
			act = "manage_request_approved"
		}
		m.audit.Record(audit.Event{
			Kind:           "lifecycle",
			Service:        "manage",
			Action:         act,
			TokenLabel:     "local",
			ApprovalSource: resolvedPending.ApprovalSource,
			ApprovalID:     resolvedPending.ID,
			RequesterID:    resolvedPending.RequesterID,
			Detail:         resolvedPending.ID,
		})
	}
	action := "remote_config_disabled"
	if enable {
		action = "remote_config_enabled"
	}
	m.audit.Record(audit.Event{Kind: "lifecycle", Service: "manage", Action: action, TokenLabel: "local"})
	m.emitChange()
	return nil
}

// RequestManageAccess creates a pending /manage enablement request (or reports already_enabled / already_pending).
func (m *Manager) RequestManageAccess(reason, requester, tsUser string) (ApprovalRequest, string, error) {
	return m.requestManageAccess(reason, requester, auth.Principal{TailscaleUser: tsUser})
}

func (m *Manager) requestManageAccess(reason, requester string, p auth.Principal) (ApprovalRequest, string, error) {
	tsUser := p.TailscaleUser
	req, outcome, expired, err := m.manageGate.CreateRequest(reason, "", requester, time.Now(), p)
	m.recordExpiredManageRequest(expired)
	if err != nil {
		return ApprovalRequest{}, "", err
	}
	if outcome == approvalOutcomeCreated {
		m.audit.Record(audit.Event{
			Kind:          "lifecycle",
			Service:       "manage",
			Action:        "manage_request_created",
			TokenLabel:    req.RequesterLabel,
			TokenID:       req.RequesterID,
			ApprovalID:    req.ID,
			TailscaleUser: tsUser,
			Detail:        fmt.Sprintf("%s: %s", req.ID, req.Reason),
		})
		m.notify("Muse 設定受付 (/manage) の承認リクエスト", fmt.Sprintf("認証: %s (%s) / 申告名: %s / ゲート全体: %s", req.RequesterLabel, req.RequesterID, req.Requester, req.Reason))
		m.emitChange()
	} else if expired != nil {
		m.emitChange()
	}
	return req, outcome, nil
}

// LookupManageRequest retrieves a pending or recent /manage approval request by ID.
func (m *Manager) LookupManageRequest(id string) (ApprovalRequest, bool) {
	req, ok, expired := m.manageGate.LookupRequest(id, time.Now())
	if expired != nil {
		m.recordExpiredManageRequest(expired)
		m.emitChange()
	}
	return req, ok
}

// PendingManageRequests returns active pending /manage requests along with current gate state.
func (m *Manager) PendingManageRequests() ([]ApprovalRequest, bool, *time.Time, string, string) {
	enabled, enabledAt, approvedBy, source, pending, expired := m.manageGate.Status(time.Now())
	if expired != nil {
		m.recordExpiredManageRequest(expired)
		m.emitChange()
	}
	var enabledAtPtr *time.Time
	if enabled && !enabledAt.IsZero() {
		t := enabledAt
		enabledAtPtr = &t
	}
	if pending == nil {
		return []ApprovalRequest{}, enabled, enabledAtPtr, approvedBy, source
	}
	return []ApprovalRequest{*pending}, enabled, enabledAtPtr, approvedBy, source
}

// ApproveManageRequest consumes a pending /manage request and enables /manage until explicitly disabled.
func (m *Manager) ApproveManageRequest(requestID, approver, tsUser string) (ApprovalRequest, error) {
	return m.approveManageRequest(requestID, approver, tsUser, approvalLocal)
}

func (m *Manager) approveManageRequest(requestID, approver, tsUser, source string) (ApprovalRequest, error) {
	resolved, expired, err := m.manageGate.Approve(requestID, approver, time.Now(), source)
	m.recordExpiredManageRequest(expired)
	if err != nil {
		if expired != nil {
			m.emitChange()
		}
		return ApprovalRequest{}, err
	}
	m.audit.Record(audit.Event{
		Kind:           "lifecycle",
		Service:        "manage",
		Action:         "manage_request_approved",
		TokenLabel:     approver,
		ApprovalID:     resolved.ID,
		ApprovalSource: resolved.ApprovalSource,
		RequesterID:    resolved.RequesterID,
		TailscaleUser:  tsUser,
		Detail:         resolved.ID,
	})
	m.audit.Record(audit.Event{
		Kind:          "lifecycle",
		Service:       "manage",
		Action:        "remote_config_enabled",
		TokenLabel:    approver,
		TailscaleUser: tsUser,
		Detail:        "approved:" + resolved.ID,
	})
	m.notify("Muse 設定受付 (/manage) を承認しました", fmt.Sprintf("承認元: %s（明示停止まで有効）", resolved.ResolvedBy))
	m.emitChange()
	return resolved, nil
}

// RejectManageRequest explicitly rejects a pending /manage request without enabling the gate.
func (m *Manager) RejectManageRequest(requestID, approver, tsUser, reason string) (ApprovalRequest, error) {
	resolved, expired, err := m.manageGate.Reject(requestID, approver, reason, time.Now())
	m.recordExpiredManageRequest(expired)
	if err != nil {
		if expired != nil {
			m.emitChange()
		}
		return ApprovalRequest{}, err
	}
	detail := resolved.ID
	if resolved.RejectReason != "" {
		detail += ": " + resolved.RejectReason
	}
	m.audit.Record(audit.Event{
		Kind:          "lifecycle",
		Service:       "manage",
		Action:        "manage_request_rejected",
		TokenLabel:    approver,
		TailscaleUser: tsUser,
		Detail:        detail,
	})
	m.notify("Muse 設定受付 (/manage) を却下しました", fmt.Sprintf("却下元: %s", resolved.ResolvedBy))
	m.emitChange()
	return resolved, nil
}

// DisableManageAccess immediately disables /manage and cancels any pending request (Layer 1 emergency stop).
func (m *Manager) DisableManageAccess(actor, tsUser string) (wasEnabled bool, canceledPending bool) {
	var canceled *ApprovalRequest
	var expired *ApprovalRequest
	wasEnabled, canceled, expired = m.manageGate.Disable(actor, time.Now())
	m.recordExpiredManageRequest(expired)
	if canceled != nil {
		canceledPending = true
		m.audit.Record(audit.Event{
			Kind:          "lifecycle",
			Service:       "manage",
			Action:        "manage_request_canceled",
			TokenLabel:    actor,
			TailscaleUser: tsUser,
			Detail:        canceled.ID,
		})
	}
	m.audit.Record(audit.Event{
		Kind:          "lifecycle",
		Service:       "manage",
		Action:        "remote_config_disabled",
		TokenLabel:    actor,
		TailscaleUser: tsUser,
		Detail:        fmt.Sprintf("was_enabled=%t", wasEnabled),
	})
	if wasEnabled || canceledPending {
		m.notify("Muse 設定受付 (/manage) を即時停止しました", fmt.Sprintf("操作元: %s", actor))
	}
	if wasEnabled || canceledPending || expired != nil {
		m.emitChange()
	}
	return wasEnabled, canceledPending
}

// NotifyRemoteChange logs and surfaces a Tray balloon when Muse changes configuration.
func (m *Manager) NotifyRemoteChange(title, detail string) {
	m.notify(title, detail)
	m.emitChange()
}

// Shell returns the isolated /shell PowerShell runner.
func (m *Manager) Shell() *shell.Runner { return m.shellRunner }

func (m *Manager) recordExpiredShellRequest(exp *ApprovalRequest) {
	if exp == nil {
		return
	}
	m.audit.Record(audit.Event{
		Kind:    "lifecycle",
		Service: "shell",
		Action:  "shell_request_expired",
		Detail:  exp.ID,
	})
}

// ShellEnabled reports whether /shell command execution is currently enabled.
func (m *Manager) ShellEnabled() bool {
	m.shellStateMu.RLock()
	defer m.shellStateMu.RUnlock()
	return m.shellGate.Enabled()
}

// ActiveShellApprovalContext returns the current approval request ID and approver label for transcript attribution.
func (m *Manager) ActiveShellApprovalContext() (string, string) {
	m.shellStateMu.RLock()
	defer m.shellStateMu.RUnlock()
	return m.shellGate.ActiveMeta()
}

func (m *Manager) shellExecutionStatus() (enabled bool, requestID, approver, source string, tracking shell.StopTrackingStatus) {
	m.shellStateMu.RLock()
	defer m.shellStateMu.RUnlock()
	g := m.shellGate
	g.mu.Lock()
	enabled, requestID, approver, source = g.enabled, g.activeRequestID, g.approvedBy, g.source
	g.mu.Unlock()
	return enabled, requestID, approver, source, m.shellRunner.StatusSnapshot()
}

// ToggleShell enables or disables /shell directly from the local PC (disabling kills all active/background Job Objects).
func (m *Manager) ToggleShell(enable bool) (killedExecs int, killedBg int, err error) {
	res, err := m.ToggleShellDetailed(enable)
	return res.ConfirmedExecs, res.ConfirmedBg, err
}

// ToggleShellDetailed enables or disables /shell from the local PC, returning confirmed vs remaining termination details on disable.
func (m *Manager) ToggleShellDetailed(enable bool) (shell.KillAllResult, error) {
	return m.toggleShell(enable, approvalLocal)
}

func (m *Manager) verifyShellEnable(meta shell.ExecMeta, epoch uint64, source string) error {
	if err := fsutil.VerifyPrivateDir(m.paths.StateDir); err != nil {
		return httputil.NewError(http.StatusServiceUnavailable, "shell_state_unavailable", "Cannot verify gateway state directory security.")
	}
	if source == approvalStartup {
		return m.shellRunner.VerifyStartupEnable(meta, epoch)
	}
	return m.shellRunner.VerifyWorkDirForEnable(meta, epoch, source == approvalLocal)
}

func (m *Manager) toggleShell(enable bool, source string) (shell.KillAllResult, error) {
	now := time.Now()
	var (
		resolvedPending *ApprovalRequest
		expired         *ApprovalRequest
		killRes         shell.KillAllResult
	)

	if enable {
		m.shellStateMu.Lock()
		if m.shellReenrolling {
			m.shellStateMu.Unlock()
			return shell.KillAllResult{}, httputil.NewError(http.StatusServiceUnavailable, "shell_workdir_unavailable", "Local workdir re-enrollment is in progress.")
		}
		if cfg := m.shellRunner.Config(); !cfg.Enabled {
			m.shellStateMu.Unlock()
			if strings.TrimSpace(cfg.RunAsUser) != "" && strings.TrimSpace(cfg.WorkingDir) != "" {
				return shell.KillAllResult{}, errors.New("/shell の明示オプトインが OFF のままです。「ローカルシェル (/shell)」タブの Step 3 でオプトインを有効化してください。")
			}
			return shell.KillAllResult{}, errors.New("/shell が未設定です。「ローカルシェル (/shell)」タブで Step 1〜3（専用標準ユーザー・資格情報・オプトイン有効化）を完了してください。")
		}
		if st := m.shellRunner.StatusSnapshot(); st.UnconfirmedStopCount > 0 {
			m.shellStateMu.Unlock()
			return shell.KillAllResult{}, fmt.Errorf("前回停止した /shell プロセス %d 件の終了確認が完了していません（自動再試行中）。終了確認後に再度有効化してください。", st.UnconfirmedStopCount)
		}
		epoch := m.shellRunner.AdmissionEpoch()
		_, _, _, _, pending, expiredBefore := m.shellGate.Status(now)
		m.shellStateMu.Unlock()
		m.recordExpiredShellRequest(expiredBefore)
		meta := shell.ExecMeta{ApproverLabel: source, CallerLabel: source}
		if pending != nil {
			meta.ApprovalRequestID = pending.ID
		}
		if err := m.verifyShellEnable(meta, epoch, source); err != nil {
			m.emitChange()
			return shell.KillAllResult{}, err
		}
		m.shellStateMu.Lock()
		if err := m.shellRunner.SetAdmittingIfCurrent(epoch); err != nil {
			m.shellStateMu.Unlock()
			return shell.KillAllResult{}, err
		}
		_, resolvedPending, expired = m.shellGate.SetLocalEnabled(true, source, time.Now())
		m.shellStateMu.Unlock()
		if source == approvalStartup {
			return killRes, nil
		}
		m.recordExpiredShellRequest(expired)
	} else {
		m.shellStateMu.Lock()
		finishStop := m.shellRunner.BeginDisableAndKillAll("local_disable", 0)
		_, resolvedPending, expired = m.shellGate.SetLocalEnabled(false, approvalLocal, now)
		m.shellStateMu.Unlock()
		killRes = finishStop()
		m.recordExpiredShellRequest(expired)
	}

	if resolvedPending != nil {
		act := "shell_request_canceled"
		if enable {
			act = "shell_request_approved"
		}
		m.audit.Record(audit.Event{
			Kind:           "lifecycle",
			Service:        "shell",
			Action:         act,
			TokenLabel:     "local",
			ApprovalSource: resolvedPending.ApprovalSource,
			ApprovalID:     resolvedPending.ID,
			RequesterID:    resolvedPending.RequesterID,
			Detail:         resolvedPending.ID,
		})
	}
	action := "shell_disabled"
	detail := fmt.Sprintf(
		"killed_execs=%d killed_bg=%d canceled_starting=%d remaining_execs=%d remaining_bg=%d all_terminated=%t",
		killRes.ConfirmedExecs, killRes.ConfirmedBg, killRes.CanceledStarting, killRes.RemainingExecs, killRes.RemainingBg, killRes.AllTerminated,
	)
	if enable {
		action = "shell_enabled"
		detail = "local"
	}
	m.audit.Record(audit.Event{Kind: "lifecycle", Service: "shell", Action: action, TokenLabel: "local", Detail: detail})
	if !enable && !killRes.AllTerminated {
		m.audit.Record(audit.Event{
			Kind:       "lifecycle",
			Service:    "shell",
			Action:     "shell_stop_incomplete",
			TokenLabel: "local",
			Detail:     fmt.Sprintf("remaining=%v transfers=%d errors=%v", killRes.RemainingJobIDs, killRes.RemainingTransfers, killRes.Errors),
		})
		m.notify("⚠ /shell ジョブまたは転送の停止未確認", fmt.Sprintf("ゲート閉鎖済み。終了未確認のジョブ %d 件、転送処理 %d 件。", len(killRes.RemainingJobIDs), killRes.RemainingTransfers))
	}
	m.emitChange()
	return killRes, nil
}

// RequestShellAccess creates a pending /shell approval request (requires opt-in shell.enabled=true).
func (m *Manager) RequestShellAccess(reason, plannedSummary, requester, tsUser string) (ApprovalRequest, string, error) {
	return m.requestShellAccess(reason, plannedSummary, requester, auth.Principal{TailscaleUser: tsUser})
}

func (m *Manager) requestShellAccess(reason, plannedSummary, requester string, p auth.Principal) (ApprovalRequest, string, error) {
	tsUser := p.TailscaleUser
	m.shellStateMu.RLock()
	if !m.shellRunner.Config().Enabled {
		m.shellStateMu.RUnlock()
		return ApprovalRequest{}, "", httputil.NewError(
			http.StatusServiceUnavailable,
			"shell_not_configured",
			"/shell is disabled in gateway configuration. Enable and configure it from the local Admin UI first.",
		)
	}
	req, outcome, expired, err := m.shellGate.CreateRequest(reason, plannedSummary, requester, time.Now(), p)
	m.shellStateMu.RUnlock()
	m.recordExpiredShellRequest(expired)
	if err != nil {
		return ApprovalRequest{}, "", err
	}
	if outcome == approvalOutcomeCreated {
		m.audit.Record(audit.Event{
			Kind:          "lifecycle",
			Service:       "shell",
			Action:        "shell_request_created",
			TokenLabel:    req.RequesterLabel,
			TokenID:       req.RequesterID,
			ApprovalID:    req.ID,
			TailscaleUser: tsUser,
			Detail:        fmt.Sprintf("%s: %s", req.ID, req.Reason),
		})
		m.notify("⚠ ローカル PC シェル (/shell) の承認リクエスト", fmt.Sprintf("認証: %s (%s) / 申告名: %s / ゲート全体: %s", req.RequesterLabel, req.RequesterID, req.Requester, req.Reason))
		m.emitChange()
	} else if expired != nil {
		m.emitChange()
	}
	return req, outcome, nil
}

// LookupShellRequest retrieves a pending or recent /shell approval request by ID.
func (m *Manager) LookupShellRequest(id string) (ApprovalRequest, bool) {
	req, ok, expired := m.shellGate.LookupRequest(id, time.Now())
	if expired != nil {
		m.recordExpiredShellRequest(expired)
		m.emitChange()
	}
	return req, ok
}

// PendingShellRequests returns active pending /shell requests along with current /shell gate state.
func (m *Manager) PendingShellRequests() ([]ApprovalRequest, bool, *time.Time, string, string) {
	m.shellStateMu.RLock()
	enabled, enabledAt, approvedBy, source, pending, expired := m.shellGate.Status(time.Now())
	m.shellStateMu.RUnlock()
	if expired != nil {
		m.recordExpiredShellRequest(expired)
		m.emitChange()
	}
	var enabledAtPtr *time.Time
	if enabled && !enabledAt.IsZero() {
		t := enabledAt
		enabledAtPtr = &t
	}
	if pending == nil {
		return []ApprovalRequest{}, enabled, enabledAtPtr, approvedBy, source
	}
	return []ApprovalRequest{*pending}, enabled, enabledAtPtr, approvedBy, source
}

// ApproveShellRequest consumes a pending /shell request by request_id (no confirm_code, no active TTL).
// Refuses enabling while any previous emergency stop has unconfirmed processes still terminating.
func (m *Manager) ApproveShellRequest(requestID, approver, tsUser string) (ApprovalRequest, error) {
	return m.approveShellRequest(requestID, approver, tsUser, approvalBearer)
}

// ApproveShellRequestLocally handles approval from trusted local Admin and tray controls.
func (m *Manager) ApproveShellRequestLocally(requestID, approver string) (ApprovalRequest, error) {
	return m.approveShellRequest(requestID, approver, "", approvalLocal)
}

func (m *Manager) approveShellRequest(requestID, approver, tsUser, source string) (ApprovalRequest, error) {
	m.shellStateMu.Lock()
	if m.shellReenrolling {
		m.shellStateMu.Unlock()
		return ApprovalRequest{}, httputil.NewError(http.StatusServiceUnavailable, "shell_workdir_unavailable", "Local workdir re-enrollment is in progress.")
	}
	if !m.shellRunner.Config().Enabled {
		m.shellStateMu.Unlock()
		return ApprovalRequest{}, httputil.NewError(http.StatusServiceUnavailable, "shell_not_configured", "/shell is disabled in configuration.")
	}
	if st := m.shellRunner.StatusSnapshot(); st.UnconfirmedStopCount > 0 {
		m.shellStateMu.Unlock()
		return ApprovalRequest{}, httputil.NewError(
			http.StatusConflict,
			"shell_recovery_in_progress",
			fmt.Sprintf("Cannot enable /shell while %d previously stopped process(es) have not yet been confirmed terminated.", st.UnconfirmedStopCount),
		)
	}
	epoch := m.shellRunner.AdmissionEpoch()
	expiredBefore, err := m.shellGate.checkPending(requestID, time.Now())
	m.shellStateMu.Unlock()
	m.recordExpiredShellRequest(expiredBefore)
	if err != nil {
		if expiredBefore != nil {
			m.emitChange()
		}
		return ApprovalRequest{}, err
	}
	if err := m.verifyShellEnable(shell.ExecMeta{
		ApprovalRequestID: requestID, ApproverLabel: approver, CallerLabel: approver, TailscaleUser: tsUser,
	}, epoch, source); err != nil {
		m.emitChange()
		return ApprovalRequest{}, err
	}
	m.shellStateMu.Lock()
	resolved, expired, err := m.shellGate.Approve(requestID, approver, time.Now(), source)
	if err != nil {
		m.shellStateMu.Unlock()
		m.recordExpiredShellRequest(expired)
		if expired != nil {
			m.emitChange()
		}
		return ApprovalRequest{}, err
	}
	if admitErr := m.shellRunner.SetAdmittingIfCurrent(epoch); admitErr != nil {
		_, _, _ = m.shellGate.Disable("approve_rollback", time.Now())
		m.shellStateMu.Unlock()
		m.recordExpiredShellRequest(expired)
		m.emitChange()
		return ApprovalRequest{}, admitErr
	}
	m.shellStateMu.Unlock()
	m.recordExpiredShellRequest(expired)

	m.audit.Record(audit.Event{
		Kind:           "lifecycle",
		Service:        "shell",
		Action:         "shell_request_approved",
		TokenLabel:     approver,
		ApprovalID:     resolved.ID,
		ApprovalSource: resolved.ApprovalSource,
		RequesterID:    resolved.RequesterID,
		TailscaleUser:  tsUser,
		Detail:         resolved.ID,
	})
	m.audit.Record(audit.Event{
		Kind:          "lifecycle",
		Service:       "shell",
		Action:        "shell_enabled",
		TokenLabel:    approver,
		TailscaleUser: tsUser,
		Detail:        "approved:" + resolved.ID,
	})
	m.notify("⚠ ローカル PC シェル (/shell) が ON になりました", fmt.Sprintf("承認元: %s（明示停止・Panic OFF まで有効）", resolved.ResolvedBy))
	m.emitChange()
	return resolved, nil
}

// RejectShellRequest rejects a pending /shell request without enabling the gate.
func (m *Manager) RejectShellRequest(requestID, approver, tsUser, reason string) (ApprovalRequest, error) {
	resolved, expired, err := m.shellGate.Reject(requestID, approver, reason, time.Now())
	m.recordExpiredShellRequest(expired)
	if err != nil {
		if expired != nil {
			m.emitChange()
		}
		return ApprovalRequest{}, err
	}
	detail := resolved.ID
	if resolved.RejectReason != "" {
		detail += ": " + resolved.RejectReason
	}
	m.audit.Record(audit.Event{
		Kind:          "lifecycle",
		Service:       "shell",
		Action:        "shell_request_rejected",
		TokenLabel:    approver,
		TailscaleUser: tsUser,
		Detail:        detail,
	})
	m.notify("ローカル PC シェル (/shell) リクエストを却下しました", fmt.Sprintf("却下元: %s", resolved.ResolvedBy))
	m.emitChange()
	return resolved, nil
}

// DisableShellAccess immediately closes /shell, cancels pending requests, and kills ALL active & background Job Objects (Layer 1 emergency stop).
func (m *Manager) DisableShellAccess(actor, tsUser string) (wasEnabled bool, canceledPending bool, killedExecs int, killedBg int) {
	wasEnabled, canceledPending, res := m.DisableShellAccessDetailed(actor, tsUser)
	return wasEnabled, canceledPending, res.ConfirmedExecs, res.ConfirmedBg
}

// DisableShellAccessDetailed immediately closes /shell and runner admission, cancels pending requests and in-flight launches,
// kills all active & background Job Objects, and returns full confirmed vs remaining termination accounting.
func (m *Manager) DisableShellAccessDetailed(actor, tsUser string) (wasEnabled bool, canceledPending bool, res shell.KillAllResult) {
	var canceled *ApprovalRequest
	var expired *ApprovalRequest

	m.shellStateMu.Lock()
	finishStop := m.shellRunner.BeginDisableAndKillAll("remote_disable", 0)
	wasEnabled, canceled, expired = m.shellGate.Disable(actor, time.Now())
	m.shellStateMu.Unlock()

	res = finishStop()
	m.recordExpiredShellRequest(expired)
	if canceled != nil {
		canceledPending = true
		m.audit.Record(audit.Event{
			Kind:          "lifecycle",
			Service:       "shell",
			Action:        "shell_request_canceled",
			TokenLabel:    actor,
			TailscaleUser: tsUser,
			Detail:        canceled.ID,
		})
	}
	m.audit.Record(audit.Event{
		Kind:          "lifecycle",
		Service:       "shell",
		Action:        "shell_disabled",
		TokenLabel:    actor,
		TailscaleUser: tsUser,
		Detail: fmt.Sprintf(
			"was_enabled=%t killed_execs=%d killed_bg=%d canceled_starting=%d remaining_execs=%d remaining_bg=%d all_terminated=%t",
			wasEnabled, res.ConfirmedExecs, res.ConfirmedBg, res.CanceledStarting, res.RemainingExecs, res.RemainingBg, res.AllTerminated,
		),
	})
	if !res.AllTerminated {
		m.audit.Record(audit.Event{
			Kind:          "lifecycle",
			Service:       "shell",
			Action:        "shell_stop_incomplete",
			TokenLabel:    actor,
			TailscaleUser: tsUser,
			Detail:        fmt.Sprintf("remaining=%v transfers=%d errors=%v", res.RemainingJobIDs, res.RemainingTransfers, res.Errors),
		})
		m.notify("⚠ /shell 緊急停止: ジョブまたは転送の停止未確認", fmt.Sprintf("操作元: %s / ゲート閉鎖済・終了未確認のジョブ %d 件、転送処理 %d 件", actor, len(res.RemainingJobIDs), res.RemainingTransfers))
	} else if wasEnabled || canceledPending || res.ConfirmedExecs > 0 || res.ConfirmedBg > 0 || res.CanceledStarting > 0 {
		m.notify("ローカル PC シェル (/shell) を緊急停止しました", fmt.Sprintf("操作元: %s / 強制終了: 実行中%d・常駐%d", actor, res.ConfirmedExecs, res.ConfirmedBg))
	}
	if wasEnabled || canceledPending || res.ConfirmedExecs > 0 || res.ConfirmedBg > 0 || res.CanceledStarting > 0 || !res.AllTerminated || expired != nil {
		m.emitChange()
	}
	return wasEnabled, canceledPending, res
}

// ExecShell runs a PowerShell script via the isolated runner and records metadata in audit.jsonl.
func (m *Manager) ExecShell(ctx context.Context, req shell.ExecRequest, meta shell.ExecMeta) (shell.JobRecord, error) {
	job, err := m.shellRunner.Exec(ctx, req, meta)
	if err != nil && job.ID == "" {
		m.audit.Record(audit.Event{
			Kind:          "shell",
			Service:       "shell",
			Action:        "shell_exec_rejected",
			TokenLabel:    meta.CallerLabel,
			TokenID:       meta.PrincipalID,
			ApprovalID:    meta.ApprovalRequestID,
			TailscaleUser: meta.TailscaleUser,
			Detail:        err.Error(),
		})
		return job, err
	}
	if job.Replayed {
		return job, nil
	}
	action := "shell_exec"
	if req.Background {
		action = "shell_background_started"
	}
	detail := fmt.Sprintf("exec_id=%s status=%s pid=%d transcript=%s", job.ID, job.Status, job.PID, job.TranscriptFile)
	if err != nil {
		detail += " err=" + err.Error()
	}
	m.audit.Record(audit.Event{
		Kind:          "shell",
		Service:       "shell",
		Action:        action,
		TokenLabel:    meta.CallerLabel,
		TokenID:       meta.PrincipalID,
		ApprovalID:    meta.ApprovalRequestID,
		TailscaleUser: meta.TailscaleUser,
		Detail:        detail,
	})
	m.emitChange()
	return job, err
}

// StopShellJob terminates a specific running command or background process (entire Job Object tree),
// waits for termination confirmation up to waitTimeout, and records an audit event if stopped.
func (m *Manager) StopShellJob(ctx context.Context, id, actor, tsUser string, waitTimeout time.Duration) shell.StopResult {
	res := m.shellRunner.StopJob(ctx, id, "stop:"+actor, waitTimeout)
	m.auditShellStop(res, actor, tsUser)
	return res
}

// StopShellProcess targets a background process.
func (m *Manager) StopShellProcess(ctx context.Context, id, actor, tsUser string, waitTimeout time.Duration) shell.StopResult {
	res := m.shellRunner.StopBackgroundJob(ctx, id, "stop:"+actor, waitTimeout)
	m.auditShellStop(res, actor, tsUser)
	return res
}

// InitShellUpload creates a resumable upload session under the enrolled /shell root and records an audit event.
func (m *Manager) InitShellUpload(req shell.UploadInitRequest, actor, tsUser string) (shell.UploadSessionInfo, error) {
	info, err := m.shellRunner.InitUpload(req)
	if err != nil {
		return shell.UploadSessionInfo{}, err
	}
	m.audit.Record(audit.Event{
		Kind:          "shell",
		Service:       "shell",
		Action:        "shell_file_upload_started",
		TokenLabel:    actor,
		TailscaleUser: tsUser,
		Detail:        fmt.Sprintf("upload_id=%s path=%s size=%d sha256=%s", info.UploadID, info.Path, info.Size, info.SHA256),
	})
	return info, nil
}

// CommitShellUpload validates and atomically places an uploaded file under the enrolled /shell root.
func (m *Manager) CommitShellUpload(uploadID, actor, tsUser string) (shell.UploadCommitResult, error) {
	res, err := m.shellRunner.CommitUpload(uploadID)
	if err != nil {
		return shell.UploadCommitResult{}, err
	}
	m.audit.Record(audit.Event{
		Kind:          "shell",
		Service:       "shell",
		Action:        "shell_file_upload_committed",
		TokenLabel:    actor,
		TailscaleUser: tsUser,
		Detail:        fmt.Sprintf("upload_id=%s path=%s size=%d sha256=%s", res.UploadID, res.Path, res.Size, res.SHA256),
	})
	return res, nil
}

// AbortShellUpload cancels an active upload session, deletes its staging file, and records an audit event.
func (m *Manager) AbortShellUpload(uploadID, actor, tsUser string) (string, error) {
	relPath, err := m.shellRunner.AbortUpload(uploadID)
	if err != nil {
		return "", err
	}
	m.audit.Record(audit.Event{
		Kind:          "shell",
		Service:       "shell",
		Action:        "shell_file_upload_aborted",
		TokenLabel:    actor,
		TailscaleUser: tsUser,
		Detail:        fmt.Sprintf("upload_id=%s path=%s", uploadID, relPath),
	})
	return relPath, nil
}

// DownloadShellFileChunk reads a verified byte slice of a file under the enrolled /shell root and records an audit event.
func (m *Manager) DownloadShellFileChunk(relPath string, offset, length int64, actor, tsUser string) (shell.FileDownloadChunk, error) {
	chunk, err := m.shellRunner.DownloadFileChunk(relPath, offset, length)
	if err != nil {
		return shell.FileDownloadChunk{}, err
	}
	m.audit.Record(audit.Event{
		Kind:          "shell",
		Service:       "shell",
		Action:        "shell_file_download",
		TokenLabel:    actor,
		TailscaleUser: tsUser,
		Detail:        fmt.Sprintf("path=%s size=%d offset=%d returned=%d sha256=%s", chunk.Path, chunk.Size, chunk.Offset, chunk.ReturnedBytes, chunk.ChunkSHA256),
	})
	return chunk, nil
}

func (m *Manager) auditShellStop(res shell.StopResult, actor, tsUser string) {
	if res.Killed {
		detail := fmt.Sprintf("id=%s terminated=%t", res.ID, res.Terminated)
		if res.KillError != "" {
			detail += " err=" + res.KillError
		}
		m.audit.Record(audit.Event{
			Kind:          "shell",
			Service:       "shell",
			Action:        "shell_process_stopped",
			TokenLabel:    actor,
			TailscaleUser: tsUser,
			Detail:        detail,
		})
		m.emitChange()
	}
}

// KillShellJob terminates a specific running command or background process by ID and waits briefly for confirmation.
func (m *Manager) KillShellJob(id, actor, tsUser string) bool {
	return m.StopShellJob(context.Background(), id, actor, tsUser, 5*time.Second).Killed
}

// KillAllShellProcesses terminates all active /shell commands and background processes from local Admin UI.
func (m *Manager) KillAllShellProcesses(actor string) (int, int) {
	res := m.KillAllShellProcessesDetailed(actor)
	return res.ConfirmedExecs, res.ConfirmedBg
}

// KillAllShellProcessesDetailed terminates all active /shell commands and background processes from local Admin UI,
// returning confirmed vs remaining termination details.
func (m *Manager) KillAllShellProcessesDetailed(actor string) shell.KillAllResult {
	res := m.shellRunner.KillAllDetailed("local_kill_all", 0)
	m.audit.Record(audit.Event{
		Kind:       "shell",
		Service:    "shell",
		Action:     "shell_kill_all",
		TokenLabel: actor,
		Detail: fmt.Sprintf(
			"killed_execs=%d killed_bg=%d remaining_execs=%d remaining_bg=%d all_terminated=%t",
			res.ConfirmedExecs, res.ConfirmedBg, res.RemainingExecs, res.RemainingBg, res.AllTerminated,
		),
	})
	if !res.AllTerminated {
		m.audit.Record(audit.Event{
			Kind:       "shell",
			Service:    "shell",
			Action:     "shell_stop_incomplete",
			TokenLabel: actor,
			Detail:     fmt.Sprintf("remaining=%v transfers=%d errors=%v", res.RemainingJobIDs, res.RemainingTransfers, res.Errors),
		})
	}
	m.emitChange()
	return res
}

// SaveShellConfig persists local-only shell.json (callable ONLY from local Admin UI, never from /manage).
func (m *Manager) SaveShellConfig(cfg config.ShellConfig) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if cfg.Enabled && (strings.TrimSpace(cfg.RunAsUser) == "" || strings.TrimSpace(cfg.WorkingDir) == "") {
		return errors.New("/shell をオプトイン有効化するには、先に実行ユーザー (run_as_user) と作業ディレクトリ (working_dir) を入力してください。")
	}
	m.shellStateMu.Lock()
	prev := m.shellRunner.Config()
	cfg.MaxOutputBytes = cfg.EffectiveMaxOutputBytes()
	cfg.MaxScriptBytes = cfg.EffectiveMaxScriptBytes()
	cfg.WorkDirGeneration = prev.WorkDirGeneration
	changed := cfg != prev
	if changed {
		var generation [16]byte
		if _, err := rand.Read(generation[:]); err != nil {
			m.shellStateMu.Unlock()
			return err
		}
		cfg.WorkDirGeneration = hex.EncodeToString(generation[:])
	}
	if err := m.shellRunner.SaveConfig(cfg, func() error { return config.SaveShellConfigOverride(m.paths.ShellConfigFile, cfg) }); err != nil {
		m.shellStateMu.Unlock()
		return err
	}
	var canceled, expired *ApprovalRequest
	if changed {
		_, canceled, expired = m.shellGate.Disable("local_config_changed", time.Now())
	}
	m.shellGate.mu.Lock()
	m.shellGate.requestTTL = time.Duration(cfg.EffectiveRequestTTLMinutes()) * time.Minute
	m.shellGate.mu.Unlock()
	m.shellStateMu.Unlock()
	m.recordExpiredShellRequest(expired)
	if canceled != nil {
		m.audit.Record(audit.Event{Kind: "lifecycle", Service: "shell", Action: "shell_request_canceled",
			TokenLabel: "local", Detail: canceled.ID + " (config changed)"})
	}

	m.mu.Lock()
	m.shellLoadErr = ""
	m.mu.Unlock()

	if !cfg.Enabled {
		_, _, _, _ = m.DisableShellAccess("local_config_disabled", "")
	}
	m.audit.Record(audit.Event{
		Kind:       "config",
		Service:    "shell",
		Action:     "shell_config_saved",
		TokenLabel: "local",
		Detail:     fmt.Sprintf("enabled=%t user=%s", cfg.Enabled, cfg.RunAsUser),
	})
	m.emitChange()
	return nil
}

// ReenrollShellWorkDir replaces the pin only on explicit local request while
// the gate is OFF and all previous launches and jobs have settled.
func (m *Manager) ReenrollShellWorkDir() error {
	m.shellStateMu.Lock()
	status := m.shellRunner.StatusSnapshot()
	if m.shellReenrolling || m.shellGate.Enabled() || status.ActiveTransfers+status.StartingCount+status.ActiveExecCount+status.BackgroundCount+status.UnconfirmedStopCount > 0 {
		m.shellStateMu.Unlock()
		return httputil.NewError(http.StatusConflict, "shell_disable_required", "Disable /shell and wait for all jobs to stop before re-enrolling.")
	}
	m.shellReenrolling = true
	_ = m.shellRunner.SetAdmitting(false)
	epoch := m.shellRunner.AdmissionEpoch()
	m.shellStateMu.Unlock()
	err := m.shellRunner.ReenrollWorkDir(epoch)
	m.shellStateMu.Lock()
	m.shellReenrolling = false
	m.shellStateMu.Unlock()
	m.emitChange()
	return err
}

// PanicOffExperimental immediately closes /manage and /shell, cancels all pending approval requests
// and in-flight launches, and forcefully terminates all /shell Job Objects (Layer 2 emergency stop).
func (m *Manager) PanicOffExperimental() shell.KillAllResult {
	now := time.Now()
	wasRemote, canceledManage, expiredManage := m.manageGate.Disable("panic_off", now)
	m.recordExpiredManageRequest(expiredManage)

	m.shellStateMu.Lock()
	finishShellStop := m.shellRunner.BeginDisableAndKillAll("panic_off", 0)
	wasShell, canceledShell, expiredShell := m.shellGate.Disable("panic_off", now)
	m.shellStateMu.Unlock()

	shellRes := finishShellStop()
	m.recordExpiredShellRequest(expiredShell)

	if wasRemote {
		m.audit.Record(audit.Event{Kind: "lifecycle", Service: "manage", Action: "remote_config_panic_off"})
	}
	if canceledManage != nil {
		m.audit.Record(audit.Event{Kind: "lifecycle", Service: "manage", Action: "manage_request_canceled", TokenLabel: "panic_off", Detail: canceledManage.ID})
	}
	if wasShell || shellRes.ConfirmedExecs > 0 || shellRes.ConfirmedBg > 0 || shellRes.CanceledStarting > 0 || !shellRes.AllTerminated {
		m.audit.Record(audit.Event{
			Kind:    "lifecycle",
			Service: "shell",
			Action:  "shell_panic_off",
			Detail: fmt.Sprintf(
				"was_enabled=%t killed_execs=%d killed_bg=%d canceled_starting=%d remaining_execs=%d remaining_bg=%d all_terminated=%t",
				wasShell, shellRes.ConfirmedExecs, shellRes.ConfirmedBg, shellRes.CanceledStarting, shellRes.RemainingExecs, shellRes.RemainingBg, shellRes.AllTerminated,
			),
		})
	}
	if !shellRes.AllTerminated {
		m.audit.Record(audit.Event{
			Kind:       "lifecycle",
			Service:    "shell",
			Action:     "shell_stop_incomplete",
			TokenLabel: "panic_off",
			Detail:     fmt.Sprintf("remaining=%v transfers=%d errors=%v", shellRes.RemainingJobIDs, shellRes.RemainingTransfers, shellRes.Errors),
		})
		m.notify("⚠ Panic OFF: /shell ジョブまたは転送の停止未確認", fmt.Sprintf("ゲート閉鎖済み。終了未確認のジョブ %d 件、転送処理 %d 件。", len(shellRes.RemainingJobIDs), shellRes.RemainingTransfers))
	}
	if canceledShell != nil {
		m.audit.Record(audit.Event{Kind: "lifecycle", Service: "shell", Action: "shell_request_canceled", TokenLabel: "panic_off", Detail: canceledShell.ID})
	}
	if wasRemote || canceledManage != nil || expiredManage != nil || wasShell || canceledShell != nil || expiredShell != nil || shellRes.ConfirmedExecs > 0 || shellRes.ConfirmedBg > 0 || shellRes.CanceledStarting > 0 || !shellRes.AllTerminated {
		m.emitChange()
	}
	return shellRes
}

// Snapshot returns the full safe runtime status for Tray and Admin UI.
func (m *Manager) Snapshot() Snapshot {
	now := time.Now()
	remoteEnabled, remoteEnabledAt, remoteApprovedBy, remoteSource, pendingManage, expiredManage := m.manageGate.Status(now)
	m.recordExpiredManageRequest(expiredManage)

	var remoteEnabledAtPtr *time.Time
	if remoteEnabled && !remoteEnabledAt.IsZero() {
		t := remoteEnabledAt
		remoteEnabledAtPtr = &t
	}

	m.shellStateMu.RLock()
	shellEnabled, shellEnabledAt, shellApprovedBy, shellSource, pendingShell, expiredShell := m.shellGate.Status(now)
	shellStatus := m.shellRunner.StatusSnapshot()
	workDirStatus := m.shellRunner.WorkDirStatus()
	m.shellStateMu.RUnlock()
	m.recordExpiredShellRequest(expiredShell)
	var shellEnabledAtPtr *time.Time
	if shellEnabled && !shellEnabledAt.IsZero() {
		t := shellEnabledAt
		shellEnabledAtPtr = &t
	}
	shellCfg := m.shellRunner.Config()
	shellHasCred, shellCredUser := m.shellRunner.HasCredentials()

	m.mu.RLock()
	defer m.mu.RUnlock()
	return Snapshot{
		StorageFailure:             fsutil.LastStorageFailure(),
		GatewayPort:                m.cfg.Port,
		RemoteConfigEnabled:        remoteEnabled,
		RemoteConfigEnabledAt:      remoteEnabledAtPtr,
		RemoteConfigApprovedBy:     remoteApprovedBy,
		RemoteConfigApprovalSource: remoteSource,
		ManageRequestTTLMinutes:    m.cfg.Security.EffectiveManageRequestTTL(),
		PendingManageRequest:       pendingManage,
		Shell: &ShellRuntimeStatus{
			Configured:           m.shellRunner.IsConfigured(),
			Config:               shellCfg,
			HasCredentials:       shellHasCred,
			CredentialUser:       shellCredUser,
			HasExecToken:         m.auth.CountActiveStrictScope("shell") > 0,
			HasApproverToken:     m.auth.CountActiveStrictScope("approve:shell") > 0,
			Enabled:              shellEnabled,
			EnabledAt:            shellEnabledAtPtr,
			ApprovedBy:           shellApprovedBy,
			ApprovalSource:       shellSource,
			ActiveTransfers:      shellStatus.ActiveTransfers,
			ActiveExecCount:      shellStatus.ActiveExecCount,
			BackgroundCount:      shellStatus.BackgroundCount,
			StartingCount:        shellStatus.StartingCount,
			BackendFailed:        shellStatus.BackendFailed,
			UnconfirmedStopCount: shellStatus.UnconfirmedStopCount,
			RemainingJobIDs:      shellStatus.RemainingJobIDs,
			TerminationRetrying:  shellStatus.TerminationRetrying,
			LastStopError:        shellStatus.LastStopError,
			PendingRequest:       pendingShell,
			LoadError:            m.shellLoadErr,
			WorkDir:              workDirStatus,
		},
		HostInfo: m.hostInfo,
	}
}

// RunMonitorTick executes one sweep of stale approval-request expiry.
func (m *Manager) RunMonitorTick(_ context.Context) {
	now := time.Now()

	// Expire stale pending approval requests (active /manage and /shell remain ON until explicit disable / Panic OFF).
	expiredManageReq := m.manageGate.SweepExpiredRequests(now)
	m.recordExpiredManageRequest(expiredManageReq)
	expiredShellReq := m.shellGate.SweepExpiredRequests(now)
	m.recordExpiredShellRequest(expiredShellReq)

	if expiredManageReq != nil || expiredShellReq != nil {
		m.emitChange()
	}
}

// StartMonitor launches the background 5-second safety sweep until ctx is cancelled.
func (m *Manager) StartMonitor(ctx context.Context) {
	go func() {
		m.RunMonitorTick(ctx)
		prune := time.NewTicker(time.Hour)
		defer prune.Stop()
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-prune.C:
				if store := m.shellRunner.Transcripts(); store != nil {
					store.PruneOld(m.shellRunner.Config().EffectiveTranscriptRetentionDays())
				}
			case <-ticker.C:
				m.RunMonitorTick(ctx)
			}
		}
	}()
}

// Close terminates all /shell Job Objects and retry loops cleanly.
func (m *Manager) Close() { m.CloseDetailed() }

func (m *Manager) CloseDetailed() shell.KillAllResult {
	if m.shellRunner != nil {
		return m.shellRunner.Close()
	}
	return shell.KillAllResult{AllTerminated: true}
}
