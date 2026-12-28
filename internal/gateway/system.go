package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/LORE-AILabs/tsgateway/internal/audit"
	"github.com/LORE-AILabs/tsgateway/internal/auth"
	"github.com/LORE-AILabs/tsgateway/internal/config"
	"github.com/LORE-AILabs/tsgateway/internal/httputil"
	"github.com/LORE-AILabs/tsgateway/internal/shell"
)

// SystemInfo describes the running Gateway process identity and build version.
type SystemInfo struct {
	Ready     bool      `json:"ready"`
	Version   string    `json:"version"`
	PID       int       `json:"pid"`
	StartedAt time.Time `json:"started_at"`
}

// RestartSpawnResult captures details returned by the successor-process spawner.
type RestartSpawnResult struct {
	PID       int          `json:"pid"`
	Breakaway bool         `json:"breakaway,omitempty"`
	Cancel    func() error `json:"-"`
}

// RestartHooks injects OS-level successor spawning and graceful shutdown callbacks
// (mirroring Manager.SetHooks so tests can mock both without spawning/stopping real processes).
type RestartHooks struct {
	Spawn    func() (RestartSpawnResult, error)
	Shutdown func()
}

// RestartBusyDetail summarizes active work blocking a non-forced restart.
type RestartBusyDetail struct {
	ShellActiveExecCount      int      `json:"shell_active_exec_count"`
	ShellBackgroundCount      int      `json:"shell_background_count"`
	ShellStartingCount        int      `json:"shell_starting_count"`
	ShellUnconfirmedStopCount int      `json:"shell_unconfirmed_stop_count"`
	Reasons                   []string `json:"reasons"`
}

// RestartResult is returned when a self-restart has been accepted and the successor spawned.
type RestartResult struct {
	Status    string       `json:"status"`
	PID       int          `json:"pid"`
	ChildPID  int          `json:"child_pid"`
	Force     bool         `json:"force"`
	Breakaway bool         `json:"breakaway,omitempty"`
	Cancel    func() error `json:"-"`
}

// SetVersion sets the build version reported by GET /system/info.
func (m *Manager) SetVersion(version string) {
	v := strings.TrimSpace(version)
	if v == "" {
		return
	}
	m.mu.Lock()
	m.version = v
	m.mu.Unlock()
}

// SetRestartHooks wires the OS-level successor spawner and graceful shutdown callback.
func (m *Manager) SetRestartHooks(hooks RestartHooks) {
	m.restartMu.Lock()
	m.restartHooks = hooks
	m.restartMu.Unlock()
}

// SetReady publishes startup and shutdown transitions to PID-aware clients.
func (m *Manager) SetReady(ready bool) { m.mu.Lock(); m.ready = ready; m.mu.Unlock() }

func (m *Manager) SystemInfo() SystemInfo {
	m.mu.RLock()
	v := m.version
	started := m.startedAt
	ready := m.ready
	m.mu.RUnlock()
	if v == "" {
		v = "dev"
	}
	return SystemInfo{
		Version:   v,
		PID:       os.Getpid(),
		StartedAt: started,
		Ready:     ready,
	}
}

// RestartBusyCheck inspects active /shell jobs that guard against unsafe restart.
func (m *Manager) RestartBusyCheck() (RestartBusyDetail, bool) {
	return m.RestartBusyCheckContext(context.Background())
}

// RestartBusyCheckContext inspects active /shell jobs using the supplied context.
func (m *Manager) RestartBusyCheckContext(_ context.Context) (RestartBusyDetail, bool) {
	var (
		hasShell  bool
		shellSnap shell.StopTrackingStatus
	)
	if m.shellRunner != nil {
		hasShell = true
		shellSnap = m.shellRunner.StatusSnapshot()
	}
	return m.evaluateBusyDetail(hasShell, shellSnap)
}

func (m *Manager) evaluateBusyDetail(
	hasShell bool,
	shellSnap shell.StopTrackingStatus,
) (RestartBusyDetail, bool) {
	var detail RestartBusyDetail

	if hasShell {
		detail.ShellActiveExecCount = shellSnap.ActiveExecCount
		detail.ShellBackgroundCount = shellSnap.BackgroundCount
		detail.ShellStartingCount = shellSnap.StartingCount
		detail.ShellUnconfirmedStopCount = shellSnap.UnconfirmedStopCount
		if shellSnap.ActiveExecCount > 0 {
			detail.Reasons = append(detail.Reasons, "shell_active_exec")
		}
		if shellSnap.BackgroundCount > 0 {
			detail.Reasons = append(detail.Reasons, "shell_background_job")
		}
		if shellSnap.ActiveTransfers > 0 {
			detail.Reasons = append(detail.Reasons, "shell_file_transfer")
		}
		if shellSnap.StartingCount > 0 {
			detail.Reasons = append(detail.Reasons, "shell_starting_job")
		}
		if shellSnap.UnconfirmedStopCount > 0 {
			detail.Reasons = append(detail.Reasons, "shell_unconfirmed_stop")
		}
	}

	return detail, len(detail.Reasons) > 0
}

func (m *Manager) abortRestartPending() {
	m.restartMu.Lock()
	m.restartPending = false
	if m.shellRunner != nil {
		m.shellRunner.EndRestartDrain()
	}
	m.restartMu.Unlock()
}

// RequestRestart validates restart preconditions, atomically closes new job admission,
// prevents concurrent/duplicate restarts, spawns the successor process first, and
// records audit logs. On busy rejection or spawn failure, admission reopens and the
// current process remains running so future requests may retry.
func (m *Manager) RequestRestart(ctx context.Context, force bool, actor, tsUser string) (RestartResult, *RestartBusyDetail, error) {
	return m.requestRestart(ctx, force, actor, tsUser, nil)
}

func (m *Manager) requestRestart(ctx context.Context, force bool, actor, tsUser string, manageEpoch *uint64) (RestartResult, *RestartBusyDetail, error) {
	m.restartMu.Lock()
	if m.restartPending {
		m.restartMu.Unlock()
		m.audit.Record(audit.Event{
			Kind:          "lifecycle",
			Service:       "system",
			Action:        "restart_rejected",
			TokenLabel:    actor,
			TailscaleUser: tsUser,
			Detail:        "reason=restart_in_progress",
		})
		return RestartResult{}, nil, httputil.NewError(
			http.StatusConflict,
			"restart_in_progress",
			"A gateway restart is already in progress.",
		)
	}
	hooks := m.restartHooks
	if hooks.Spawn == nil || hooks.Shutdown == nil {
		m.restartMu.Unlock()
		return RestartResult{}, nil, httputil.NewError(
			http.StatusServiceUnavailable,
			"restart_unavailable",
			"Self-restart handler is not configured.",
		)
	}

	// Atomically mark restart pending and close new /shell job admissions
	// while snapshotting locally tracked active/in-flight work.
	if manageEpoch != nil {
		g := m.manageGate
		g.mu.Lock()
		if !g.enabled || g.generation != *manageEpoch {
			g.mu.Unlock()
			m.restartMu.Unlock()
			return RestartResult{}, nil, httputil.NewError(http.StatusServiceUnavailable, "remote_config_disabled", "Management approval changed.")
		}
		m.restartPending = true
		g.mu.Unlock()
	} else {
		m.restartPending = true
	}
	var (
		hasShell  bool
		shellSnap shell.StopTrackingStatus
	)
	if m.shellRunner != nil {
		hasShell = true
		shellSnap = m.shellRunner.BeginRestartDrain()
	}
	m.restartMu.Unlock()

	if !force {
		if busy, isBusy := m.evaluateBusyDetail(hasShell, shellSnap); isBusy {
			m.abortRestartPending()
			m.audit.Record(audit.Event{
				Kind:          "lifecycle",
				Service:       "system",
				Action:        "restart_rejected",
				TokenLabel:    actor,
				TailscaleUser: tsUser,
				Detail:        fmt.Sprintf("reason=gateway_busy causes=%s", strings.Join(busy.Reasons, ",")),
			})
			return RestartResult{}, &busy, httputil.NewError(
				http.StatusConflict,
				"gateway_busy",
				"Gateway has active jobs; pass {\"force\": true} to override.",
			)
		}
	}

	spawned, err := hooks.Spawn()
	if err != nil {
		m.abortRestartPending()
		m.audit.Record(audit.Event{
			Kind:          "lifecycle",
			Service:       "system",
			Action:        "restart_spawn_failed",
			TokenLabel:    actor,
			TailscaleUser: tsUser,
			Detail:        fmt.Sprintf("force=%t err=%s", force, err.Error()),
		})
		return RestartResult{}, nil, httputil.NewError(
			http.StatusInternalServerError,
			"restart_spawn_failed",
			"Failed to spawn successor gateway process.",
		)
	}

	m.audit.Record(audit.Event{
		Kind:          "lifecycle",
		Service:       "system",
		Action:        "restart_requested",
		TokenLabel:    actor,
		TailscaleUser: tsUser,
		Detail:        fmt.Sprintf("force=%t pid=%d child_pid=%d breakaway=%t", force, os.Getpid(), spawned.PID, spawned.Breakaway),
	})

	return RestartResult{
		Status:    "restarting",
		PID:       os.Getpid(),
		ChildPID:  spawned.PID,
		Force:     force,
		Breakaway: spawned.Breakaway,
		Cancel:    spawned.Cancel,
	}, nil, nil
}

// CancelPendingRestart aborts an accepted restart when local HTTP response delivery
// (write or flush) fails before shutdown commits. It terminates the prepared successor
// (if a Cancel hook was supplied), clears restartPending, reopens job admission, and
// records an audit event so the current process stays alive.
func (m *Manager) CancelPendingRestart(childPID int, cancelFn func() error, actor, tsUser string, deliveryErr error) {
	var cancelErr error
	if cancelFn != nil {
		cancelErr = cancelFn()
	}
	m.abortRestartPending()
	detail := fmt.Sprintf("child_pid=%d err=%v", childPID, deliveryErr)
	if cancelErr != nil {
		detail += fmt.Sprintf(" cancel_err=%v", cancelErr)
	}
	m.audit.Record(audit.Event{
		Kind:          "lifecycle",
		Service:       "system",
		Action:        "restart_delivery_failed",
		TokenLabel:    actor,
		TailscaleUser: tsUser,
		Detail:        detail,
	})
}

// TriggerRestartShutdown invokes the injected graceful shutdown callback at most once
// after an accepted POST /system/restart response has been written.
func (m *Manager) TriggerRestartShutdown() {
	m.restartMu.Lock()
	var fn func()
	if m.restartPending && !m.restartShutdownTriggered && m.restartHooks.Shutdown != nil {
		m.restartShutdownTriggered = true
		fn = m.restartHooks.Shutdown
	}
	m.restartMu.Unlock()
	if fn != nil {
		fn()
	}
}

func (s *Server) serveSystem(w http.ResponseWriter, r *http.Request, principal auth.Principal) (int, string, string, bool) {
	switch r.URL.Path {
	case "/system/info":
		if r.Method != http.MethodGet {
			status, code := httputil.WriteError(w, httputil.NewError(http.StatusMethodNotAllowed, "method_not_allowed", ""))
			return status, code, "", false
		}
		info := s.mgr.SystemInfo()
		httputil.WriteJSON(w, http.StatusOK, info)
		return http.StatusOK, "", "", false

	case "/system/restart":
		return s.executeRestartRequest(w, r, principal, nil)

	default:
		status, code := httputil.WriteError(w, httputil.NewError(http.StatusNotFound, "route_not_found", ""))
		return status, code, "", false
	}
}

func (s *Server) executeRestartRequest(w http.ResponseWriter, r *http.Request, principal auth.Principal, manageEpoch *uint64) (int, string, string, bool) {
	if r.Method != http.MethodPost {
		status, code := httputil.WriteError(w, httputil.NewError(http.StatusMethodNotAllowed, "method_not_allowed", ""))
		return status, code, "", false
	}
	force, err := decodeRestartBody(w, r)
	if err != nil {
		status, code := httputil.WriteError(w, err)
		return status, code, "", false
	}
	res, busy, err := s.mgr.requestRestart(r.Context(), force, principal.Label, principal.TailscaleUser, manageEpoch)
	if err != nil {
		if busy != nil {
			var apiErr *httputil.ApiError
			detail := ""
			if errors.As(err, &apiErr) {
				detail = apiErr.Detail
			}
			httputil.WriteJSON(w, http.StatusConflict, map[string]any{
				"error":  "gateway_busy",
				"detail": detail,
				"busy":   busy,
			})
			return http.StatusConflict, "gateway_busy", "causes=" + strings.Join(busy.Reasons, ","), false
		}
		status, code := httputil.WriteError(w, err)
		return status, code, "", false
	}
	w.Header().Set("Connection", "close")
	writeErr := httputil.WriteJSONErr(w, http.StatusAccepted, map[string]any{
		"ok":              true,
		"status":          res.Status,
		"successor_ready": false,
		"pid":             res.PID,
		"child_pid":       res.ChildPID,
		"force":           res.Force,
		"breakaway":       res.Breakaway,
	})
	var flushErr error
	if writeErr == nil {
		flushErr = flushRestartResponse(w)
	}
	if writeErr != nil || flushErr != nil {
		deliveryErr := writeErr
		if deliveryErr == nil {
			deliveryErr = flushErr
		}
		s.mgr.CancelPendingRestart(res.ChildPID, res.Cancel, principal.Label, principal.TailscaleUser, deliveryErr)
		return http.StatusAccepted, "restart_response_delivery_failed", fmt.Sprintf("child_pid=%d err=%v", res.ChildPID, deliveryErr), false
	}
	return http.StatusAccepted, "", fmt.Sprintf("force=%t child_pid=%d", res.Force, res.ChildPID), true
}

func flushRestartResponse(w http.ResponseWriter) error {
	rc := http.NewResponseController(w)
	err := rc.Flush()
	if errors.Is(err, http.ErrNotSupported) {
		return nil
	}
	return err
}

func decodeRestartBody(w http.ResponseWriter, r *http.Request) (bool, error) {
	raw, err := httputil.ReadBodyBytes(w, r, maxManageBody, false)
	if err != nil {
		return false, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return false, nil
	}
	if err := config.ValidateStrictJSON(trimmed); err != nil {
		return false, httputil.NewError(http.StatusBadRequest, "invalid_json", err.Error())
	}
	// Strictly require a JSON object (rejects top-level null, arrays, and primitives).
	if trimmed[0] != '{' {
		return false, httputil.NewError(http.StatusBadRequest, "invalid_input", "Request body must be a JSON object.")
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return false, httputil.NewError(http.StatusBadRequest, "invalid_input", err.Error())
	}
	force := false
	for k, v := range obj {
		// Exact case-sensitive schema: only lowercase "force" is permitted.
		if k != "force" {
			return false, httputil.NewError(http.StatusBadRequest, "invalid_input", fmt.Sprintf("unknown field %q", k))
		}
		vt := bytes.TrimSpace(v)
		switch {
		case bytes.Equal(vt, []byte("true")):
			force = true
		case bytes.Equal(vt, []byte("false")):
			force = false
		default:
			return false, httputil.NewError(http.StatusBadRequest, "invalid_input", "force must be a boolean (true or false).")
		}
	}
	return force, nil
}
