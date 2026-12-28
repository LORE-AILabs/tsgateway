package admin

import (
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/LORE-AILabs/tsgateway/internal/audit"
	"github.com/LORE-AILabs/tsgateway/internal/autostart"
	"github.com/LORE-AILabs/tsgateway/internal/config"
	"github.com/LORE-AILabs/tsgateway/internal/httputil"
)

const maxAdminBody = 256 * 1024

func (s *Server) serveAPI(w http.ResponseWriter, r *http.Request, session *adminSession) {
	switch r.URL.Path {
	case "/api/session":
		if r.Method != http.MethodGet {
			httputil.WriteJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
			return
		}
		httputil.WriteJSON(w, http.StatusOK, map[string]any{
			"csrf_token":          session.csrf,
			"version":             s.version,
			"autostart_supported": autostart.Supported(),
			"autostart_enabled":   autostart.Enabled(),
			"state_dir":           s.mgr.Paths().StateDir,
		})

	case logoutPath:
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeAdminError(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		cookie := adminCookie()
		cookie.Expires = time.Unix(0, 0).UTC()
		cookie.MaxAge = -1
		http.SetCookie(w, cookie)
		w.WriteHeader(http.StatusNoContent)

	case "/api/status":
		if r.Method != http.MethodGet {
			httputil.WriteJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
			return
		}
		httputil.WriteJSON(w, http.StatusOK, map[string]any{
			"snapshot":            s.mgr.Snapshot(),
			"autostart_supported": autostart.Supported(),
			"autostart_enabled":   autostart.Enabled(),
			"version":             s.version,
			"token_readiness": map[string]int{
				"manage_approver": s.mgr.Auth().CountActiveStrictScope("approve:manage"),
				"shell_approver":  s.mgr.Auth().CountActiveStrictScope("approve:shell"),
				"shell_exec":      s.mgr.Auth().CountActiveStrictScope("shell"),
			},
		})

	case "/api/remote-config/toggle":
		var req struct {
			Enabled bool `json:"enabled"`
		}
		if !decodeAdminJSON(w, r, &req) {
			return
		}
		if err := s.mgr.ToggleRemoteConfig(req.Enabled); err != nil {
			httputil.WriteJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		httputil.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "snapshot": s.mgr.Snapshot()})

	case "/api/remote-config/approve":
		var req struct {
			RequestID string `json:"request_id"`
		}
		if !decodeAdminJSON(w, r, &req) {
			return
		}
		resolved, err := s.mgr.ApproveManageRequest(req.RequestID, "local", "")
		if err != nil {
			httputil.WriteJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		httputil.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "request": resolved, "snapshot": s.mgr.Snapshot()})

	case "/api/remote-config/reject":
		var req struct {
			RequestID string `json:"request_id"`
			Reason    string `json:"reason"`
		}
		if !decodeAdminJSON(w, r, &req) {
			return
		}
		resolved, err := s.mgr.RejectManageRequest(req.RequestID, "local", "", req.Reason)
		if err != nil {
			httputil.WriteJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		httputil.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "request": resolved, "snapshot": s.mgr.Snapshot()})

	case "/api/shell/toggle":
		var req struct {
			Enabled bool `json:"enabled"`
		}
		if !decodeAdminJSON(w, r, &req) {
			return
		}
		res, err := s.mgr.ToggleShellDetailed(req.Enabled)
		if err != nil {
			var apiErr *httputil.ApiError
			if errors.As(err, &apiErr) && apiErr.Code == "shell_workdir_unavailable" {
				httputil.WriteJSON(w, apiErr.Status, map[string]any{"error": apiErr.Code, "detail": apiErr.Detail, "snapshot": s.mgr.Snapshot()})
			} else {
				httputil.WriteJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "snapshot": s.mgr.Snapshot()})
			}
			return
		}
		httputil.WriteJSON(w, http.StatusOK, map[string]any{
			"ok":                   req.Enabled || res.AllTerminated,
			"all_terminated":       req.Enabled || res.AllTerminated,
			"killed_execs":         res.ConfirmedExecs,
			"killed_bg":            res.ConfirmedBg,
			"remaining_exec_count": res.RemainingExecs,
			"remaining_bg_count":   res.RemainingBg,
			"remaining_job_ids":    res.RemainingJobIDs,
			"remaining_transfers":  res.RemainingTransfers,
			"termination_retrying": s.mgr.Shell().StatusSnapshot().TerminationRetrying,
			"errors":               res.Errors,
			"snapshot":             s.mgr.Snapshot(),
		})

	case "/api/shell/approve":
		var req struct {
			RequestID string `json:"request_id"`
		}
		if !decodeAdminJSON(w, r, &req) {
			return
		}
		resolved, err := s.mgr.ApproveShellRequestLocally(req.RequestID, "local")
		if err != nil {
			var apiErr *httputil.ApiError
			if errors.As(err, &apiErr) && apiErr.Code == "shell_workdir_unavailable" {
				httputil.WriteJSON(w, apiErr.Status, map[string]any{"error": apiErr.Code, "detail": apiErr.Detail, "snapshot": s.mgr.Snapshot()})
			} else {
				httputil.WriteJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			}
			return
		}
		httputil.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "request": resolved, "snapshot": s.mgr.Snapshot()})

	case "/api/shell/reject":
		var req struct {
			RequestID string `json:"request_id"`
			Reason    string `json:"reason"`
		}
		if !decodeAdminJSON(w, r, &req) {
			return
		}
		resolved, err := s.mgr.RejectShellRequest(req.RequestID, "local", "", req.Reason)
		if err != nil {
			httputil.WriteJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		httputil.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "request": resolved, "snapshot": s.mgr.Snapshot()})

	case "/api/shell/kill-all":
		if r.Method != http.MethodPost {
			httputil.WriteJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
			return
		}
		res := s.mgr.KillAllShellProcessesDetailed("local")
		httputil.WriteJSON(w, http.StatusOK, map[string]any{
			"ok":                   res.AllTerminated,
			"all_terminated":       res.AllTerminated,
			"killed_execs":         res.ConfirmedExecs,
			"killed_bg":            res.ConfirmedBg,
			"remaining_exec_count": res.RemainingExecs,
			"remaining_bg_count":   res.RemainingBg,
			"remaining_job_ids":    res.RemainingJobIDs,
			"remaining_transfers":  res.RemainingTransfers,
			"termination_retrying": s.mgr.Shell().StatusSnapshot().TerminationRetrying,
			"errors":               res.Errors,
			"snapshot":             s.mgr.Snapshot(),
		})

	case "/api/shell/processes/kill":
		var req struct {
			ID string `json:"id"`
		}
		if !decodeAdminJSON(w, r, &req) {
			return
		}
		id, err := httputil.ValidateUUID(strings.TrimSpace(req.ID))
		if err != nil {
			httputil.WriteJSON(w, http.StatusBadRequest, map[string]any{"error": "プロセス ID (UUID) が不正です"})
			return
		}
		res := s.mgr.StopShellProcess(r.Context(), id, "local", "", 10*time.Second)
		if !res.Found {
			httputil.WriteJSON(w, http.StatusNotFound, map[string]any{"error": "指定されたプロセスが見つかりません", "snapshot": s.mgr.Snapshot()})
			return
		}
		if !res.Terminated && res.KillError != "" {
			httputil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "プロセスの停止に失敗しました: " + res.KillError, "snapshot": s.mgr.Snapshot()})
			return
		}
		if !res.Terminated {
			httputil.WriteJSON(w, http.StatusGatewayTimeout, map[string]any{"error": "プロセスの終了確認がタイムアウトしました", "snapshot": s.mgr.Snapshot()})
			return
		}
		httputil.WriteJSON(w, http.StatusOK, map[string]any{
			"ok":              true,
			"killed":          res.Killed,
			"terminated":      res.Terminated,
			"already_stopped": res.AlreadyStopped,
			"snapshot":        s.mgr.Snapshot(),
		})

	case "/api/shell/config":
		if r.Method == http.MethodGet {
			hasCred, credUser := s.mgr.Shell().HasCredentials()
			execCnt := s.mgr.Auth().CountActiveStrictScope("shell")
			approverCnt := s.mgr.Auth().CountActiveStrictScope("approve:shell")
			httputil.WriteJSON(w, http.StatusOK, map[string]any{
				"config":               s.mgr.Shell().Config(),
				"workdir":              s.mgr.Shell().WorkDirStatus(),
				"has_credentials":      hasCred,
				"credential_user":      credUser,
				"has_exec_token":       execCnt > 0,
				"has_approver_token":   approverCnt > 0,
				"exec_token_count":     execCnt,
				"approver_token_count": approverCnt,
				"transcript_dir":       s.mgr.Paths().ShellTranscriptDir,
			})
			return
		}
		cfg := s.mgr.Shell().Config()
		if !decodeAdminJSON(w, r, &cfg) {
			return
		}
		if err := s.mgr.SaveShellConfig(cfg); err != nil {
			httputil.WriteJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		httputil.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "config": s.mgr.Shell().Config(), "snapshot": s.mgr.Snapshot()})

	case "/api/shell/credentials":
		var req struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if !decodeAdminJSON(w, r, &req) {
			return
		}
		if err := s.mgr.Shell().SaveCredentials(req.Username, req.Password); err != nil {
			httputil.WriteJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		s.mgr.Audit().Record(audit.Event{Kind: "admin", Service: "shell", Action: "shell_credentials_saved"})
		check := s.mgr.Shell().VerifyStandardUser()
		httputil.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "verification": check, "snapshot": s.mgr.Snapshot()})

	case "/api/shell/credentials/delete":
		if r.Method != http.MethodPost {
			httputil.WriteJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
			return
		}
		if err := s.mgr.Shell().DeleteCredentials(); err != nil {
			httputil.WriteJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		s.mgr.Audit().Record(audit.Event{Kind: "admin", Service: "shell", Action: "shell_credentials_deleted"})
		httputil.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "snapshot": s.mgr.Snapshot()})

	case "/api/shell/verify-user":
		if r.Method != http.MethodPost {
			httputil.WriteJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
			return
		}
		check := s.mgr.Shell().VerifyStandardUser()
		httputil.WriteJSON(w, http.StatusOK, map[string]any{"ok": check.OK, "verification": check, "snapshot": s.mgr.Snapshot()})

	case "/api/shell/workdir/reenroll":
		if r.Method != http.MethodPost {
			httputil.WriteJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
			return
		}
		if err := s.mgr.ReenrollShellWorkDir(); err != nil {
			var apiErr *httputil.ApiError
			if errors.As(err, &apiErr) {
				httputil.WriteJSON(w, apiErr.Status, map[string]any{"error": apiErr.Code, "detail": apiErr.Detail, "snapshot": s.mgr.Snapshot()})
				return
			}
			httputil.WriteError(w, err)
			return
		}
		httputil.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "snapshot": s.mgr.Snapshot()})

	case "/api/shell/transcripts":
		if r.Method != http.MethodGet {
			httputil.WriteJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
			return
		}
		q := r.URL.Query()
		if id := strings.TrimSpace(q.Get("id")); id != "" {
			rec, ok := s.mgr.Shell().Transcripts().Get(id)
			if !ok {
				httputil.WriteJSON(w, http.StatusNotFound, map[string]any{"error": "transcript_not_found"})
				return
			}
			httputil.WriteJSON(w, http.StatusOK, map[string]any{"record": rec})
			return
		}
		limit, _ := strconv.Atoi(q.Get("limit"))
		if limit <= 0 {
			limit = 50
		}
		records := s.mgr.Shell().Transcripts().Recent(limit)
		for i := range records {
			rec := &records[i]
			rec.Stdout, rec.Stderr = "", ""
			if script := []rune(rec.Script); len(script) > 120 {
				rec.Script = string(script[:120]) + "…"
			}
		}
		httputil.WriteJSON(w, http.StatusOK, map[string]any{
			"records":        records,
			"processes":      s.mgr.Shell().ListProcesses(),
			"transcript_dir": s.mgr.Paths().ShellTranscriptDir,
		})

	case "/api/experimental/panic-off":
		if r.Method != http.MethodPost {
			httputil.WriteJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
			return
		}
		httputil.IgnoreRequestBody(w, r)
		res := s.mgr.PanicOffExperimental()
		snap := s.mgr.Snapshot()
		httputil.WriteJSON(w, http.StatusOK, map[string]any{
			"ok":                   res.AllTerminated,
			"all_terminated":       res.AllTerminated,
			"remaining_job_ids":    res.RemainingJobIDs,
			"killed_execs":         res.ConfirmedExecs,
			"killed_bg":            res.ConfirmedBg,
			"remaining_transfers":  res.RemainingTransfers,
			"termination_retrying": snap.Shell.TerminationRetrying,
			"errors":               res.Errors, "snapshot": snap,
		})

	case "/api/tokens":
		if r.Method != http.MethodGet {
			httputil.WriteJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
			return
		}
		httputil.WriteJSON(w, http.StatusOK, map[string]any{
			"master_path":      s.mgr.Auth().MasterPath(),
			"master_recovered": s.mgr.Auth().MasterRecovered(),
			"scoped":           s.mgr.Auth().ListScoped(),
		})

	case "/api/tokens/master/rotate":
		var req struct {
			Custom string `json:"custom"`
		}
		if !decodeAdminJSON(w, r, &req) {
			return
		}
		tok, err := s.mgr.Auth().RotateMaster(req.Custom)
		if err != nil {
			httputil.WriteJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		s.mgr.Audit().Record(audit.Event{Kind: "admin", Action: "master_token_rotated"})
		httputil.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "master_token": tok})

	case "/api/tokens/scoped/create":
		var req struct {
			Label    string   `json:"label"`
			Scopes   []string `json:"scopes"`
			TTLHours *int     `json:"ttl_hours"`
		}
		if !decodeAdminJSON(w, r, &req) {
			return
		}
		if req.TTLHours == nil {
			writeAdminError(w, http.StatusBadRequest, "invalid_ttl_hours")
			return
		}
		ttl, ok := tokenTTL(*req.TTLHours)
		if !ok {
			writeAdminError(w, http.StatusBadRequest, "invalid_ttl_hours")
			return
		}
		rec, plain, err := s.mgr.Auth().CreateScoped(req.Label, req.Scopes, ttl)
		if err != nil {
			httputil.WriteJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		s.mgr.Audit().Record(audit.Event{Kind: "admin", Action: "scoped_token_created", Detail: rec.Label})
		httputil.WriteJSON(w, http.StatusOK, map[string]any{
			"ok":        true,
			"record":    rec,
			"plaintext": plain,
			"snapshot":  s.mgr.Snapshot(),
			"token_readiness": map[string]int{
				"manage_approver": s.mgr.Auth().CountActiveStrictScope("approve:manage"),
				"shell_approver":  s.mgr.Auth().CountActiveStrictScope("approve:shell"),
				"shell_exec":      s.mgr.Auth().CountActiveStrictScope("shell"),
			},
		})

	case "/api/tokens/scoped/revoke":
		var req struct {
			ID     string `json:"id"`
			Remove bool   `json:"remove"`
		}
		if !decodeAdminJSON(w, r, &req) {
			return
		}
		if err := s.mgr.Auth().RevokeScoped(req.ID, req.Remove); err != nil {
			httputil.WriteJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		s.mgr.Audit().Record(audit.Event{Kind: "admin", Action: "scoped_token_revoked", Detail: req.ID})
		httputil.WriteJSON(w, http.StatusOK, map[string]any{
			"ok":       true,
			"scoped":   s.mgr.Auth().ListScoped(),
			"snapshot": s.mgr.Snapshot(),
			"token_readiness": map[string]int{
				"manage_approver": s.mgr.Auth().CountActiveStrictScope("approve:manage"),
				"shell_approver":  s.mgr.Auth().CountActiveStrictScope("approve:shell"),
				"shell_exec":      s.mgr.Auth().CountActiveStrictScope("shell"),
			},
		})

	case "/api/audit":
		if r.Method != http.MethodGet {
			httputil.WriteJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
			return
		}
		q := r.URL.Query()
		limit, _ := strconv.Atoi(q.Get("limit"))
		if limit <= 0 {
			limit = 200
		}
		events := s.mgr.Audit().Recent(limit, q.Get("kind"), q.Get("service"))
		httputil.WriteJSON(w, http.StatusOK, map[string]any{"events": events})

	case "/api/startup":
		path := s.mgr.Paths().StartupFile
		switch r.Method {
		case http.MethodGet:
			settings, err := config.LoadStartupSettings(path)
			if err != nil {
				writeAdminError(w, http.StatusInternalServerError, "startup_settings_load_failed")
				return
			}
			httputil.WriteJSON(w, http.StatusOK, settings)
		case http.MethodPost:
			raw, err := httputil.ReadBodyBytes(w, r, maxAdminBody, true)
			if err != nil {
				httputil.WriteError(w, err)
				return
			}
			settings, err := config.ParseStartupSettings(raw)
			if err != nil {
				writeAdminError(w, http.StatusBadRequest, "invalid_startup_settings")
				return
			}
			if err := config.SaveStartupSettings(path, settings); err != nil {
				writeAdminError(w, http.StatusInternalServerError, "startup_settings_save_failed")
				return
			}
			s.mgr.Audit().Record(audit.Event{
				Kind: "admin", Action: "startup_settings_changed",
				Detail: "auto_enable_shell=" + strconv.FormatBool(settings.AutoEnableShell) +
					" auto_enable_manage=" + strconv.FormatBool(settings.AutoEnableManage),
			})
			httputil.WriteJSON(w, http.StatusOK, settings)
		default:
			w.Header().Set("Allow", "GET, POST")
			writeAdminError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		}

	case "/api/autostart":
		var req struct {
			Enabled bool `json:"enabled"`
		}
		if !decodeAdminJSON(w, r, &req) {
			return
		}
		if err := autostart.Set(req.Enabled); err != nil {
			httputil.WriteJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		s.mgr.Audit().Record(audit.Event{Kind: "admin", Action: "autostart_changed", Detail: strconv.FormatBool(req.Enabled)})
		httputil.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "autostart_enabled": autostart.Enabled()})

	default:
		httputil.WriteJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
	}
}

func decodeAdminJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	if r.Method != http.MethodPost {
		httputil.WriteJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAdminBody)
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		httputil.WriteJSON(w, http.StatusBadRequest, map[string]any{"error": "JSON の形式が不正です: " + err.Error()})
		return false
	}
	return true
}

func tokenTTL(hours int) (time.Duration, bool) {
	if hours < 0 || int64(hours) > math.MaxInt64/int64(time.Hour) {
		return 0, false
	}
	return time.Duration(hours) * time.Hour, true
}
