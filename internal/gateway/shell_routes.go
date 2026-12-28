package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/LORE-AILabs/tsgateway/internal/auth"
	"github.com/LORE-AILabs/tsgateway/internal/config"
	"github.com/LORE-AILabs/tsgateway/internal/httputil"
	"github.com/LORE-AILabs/tsgateway/internal/shell"
)

const shellChunkUploadReadDeadline = 60 * time.Second

func isShellApproverPath(p string) bool {
	switch p {
	case "/shell/requests", "/shell/enable", "/shell/reject", "/shell/disable":
		return true
	default:
		return false
	}
}

func (s *Server) serveShellApprover(w http.ResponseWriter, r *http.Request, principal auth.Principal) (int, string) {
	switch r.URL.Path {
	case "/shell/requests":
		if r.Method != http.MethodGet {
			return httputil.WriteError(w, httputil.NewError(http.StatusMethodNotAllowed, "method_not_allowed", ""))
		}
		reqs, enabled, enabledAt, approvedBy, source := s.mgr.PendingShellRequests()
		st := s.mgr.Shell().StatusSnapshot()
		var pending any
		if len(reqs) > 0 {
			pending = reqs[0]
		}
		httputil.WriteJSON(w, http.StatusOK, map[string]any{
			"configured":             s.mgr.Shell().IsConfigured(),
			"pending_count":          len(reqs),
			"approval_scope":         "gate",
			"active_enabled":         enabled,
			"active_enabled_at":      enabledAt,
			"active_approved_by":     approvedBy,
			"approval_source":        source,
			"active_exec_count":      st.ActiveExecCount,
			"background_count":       st.BackgroundCount,
			"active_transfers":       st.ActiveTransfers,
			"starting_count":         st.StartingCount,
			"unconfirmed_stop_count": st.UnconfirmedStopCount,
			"remaining_job_ids":      st.RemainingJobIDs,
			"termination_retrying":   st.TerminationRetrying,
			"last_stop_error":        st.LastStopError,
			"pending":                pending,
			"requests":               reqs,
		})
		return http.StatusOK, ""

	case "/shell/enable":
		if r.Method != http.MethodPost {
			return httputil.WriteError(w, httputil.NewError(http.StatusMethodNotAllowed, "method_not_allowed", ""))
		}
		var body struct {
			RequestID string `json:"request_id"`
		}
		if err := decodeStrictManageBody(w, r, &body); err != nil {
			return httputil.WriteError(w, err)
		}
		resolved, err := s.mgr.approveShellRequest(body.RequestID, principal.Label, principal.TailscaleUser, approvalSource(principal))
		if err != nil {
			return httputil.WriteError(w, err)
		}
		httputil.WriteJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"enabled": true,
			"request": resolved,
		})
		return http.StatusOK, ""

	case "/shell/reject":
		if r.Method != http.MethodPost {
			return httputil.WriteError(w, httputil.NewError(http.StatusMethodNotAllowed, "method_not_allowed", ""))
		}
		var body struct {
			RequestID string `json:"request_id"`
			Reason    string `json:"reason"`
		}
		if err := decodeStrictManageBody(w, r, &body); err != nil {
			return httputil.WriteError(w, err)
		}
		resolved, err := s.mgr.RejectShellRequest(body.RequestID, principal.Label, principal.TailscaleUser, body.Reason)
		if err != nil {
			return httputil.WriteError(w, err)
		}
		httputil.WriteJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"enabled": s.mgr.ShellEnabled(),
			"request": resolved,
		})
		return http.StatusOK, ""

	case "/shell/disable":
		if r.Method != http.MethodPost {
			return httputil.WriteError(w, httputil.NewError(http.StatusMethodNotAllowed, "method_not_allowed", ""))
		}
		// Layer 1 emergency stop: immediately close gate, cancel pending requests & in-flight launches,
		// and kill ALL active & background Job Objects. Always returns HTTP 200 once gate is closed;
		// incomplete termination is surfaced in body fields and retried continuously on the server.
		wasEnabled, canceledPending, killRes := s.mgr.DisableShellAccessDetailed(principal.Label, principal.TailscaleUser)
		httputil.WriteJSON(w, http.StatusOK, map[string]any{
			"ok":                   killRes.AllTerminated,
			"gate_closed":          true,
			"enabled":              false,
			"was_enabled":          wasEnabled,
			"canceled_pending":     canceledPending,
			"all_terminated":       killRes.AllTerminated,
			"killed_execs":         killRes.ConfirmedExecs,
			"killed_bg":            killRes.ConfirmedBg,
			"requested_execs":      killRes.RequestedExecs,
			"requested_bg":         killRes.RequestedBg,
			"canceled_starting":    killRes.CanceledStarting,
			"remaining_exec_count": killRes.RemainingExecs,
			"remaining_bg_count":   killRes.RemainingBg,
			"remaining_job_ids":    killRes.RemainingJobIDs,
			"remaining_transfers":  killRes.RemainingTransfers,
			"errors":               killRes.Errors,
			"timed_out":            killRes.TimedOut,
		})
		return http.StatusOK, ""
	}
	return httputil.WriteError(w, httputil.NewError(http.StatusNotFound, "route_not_found", ""))
}

func (s *Server) serveShell(w http.ResponseWriter, r *http.Request, principal auth.Principal, approvalID *string) (int, string) {
	p := r.URL.Path

	// Approval request endpoints remain reachable while /shell is OFF (as long as /shell is opted in).
	if p == "/shell/request" {
		if r.Method != http.MethodPost {
			return httputil.WriteError(w, httputil.NewError(http.StatusMethodNotAllowed, "method_not_allowed", ""))
		}
		var body struct {
			Reason         string `json:"reason"`
			PlannedSummary string `json:"planned_summary"`
			Requester      string `json:"requester"`
		}
		if err := decodeStrictManageBody(w, r, &body); err != nil {
			return httputil.WriteError(w, err)
		}
		requester := strings.TrimSpace(body.Requester)
		if requester == "" {
			requester = principal.Label
		}
		req, outcome, err := s.mgr.requestShellAccess(body.Reason, body.PlannedSummary, requester, principal)
		if err != nil {
			return httputil.WriteError(w, err)
		}
		switch outcome {
		case approvalOutcomeAlreadyEnabled:
			httputil.WriteJSON(w, http.StatusOK, map[string]any{
				"status":  "already_enabled",
				"enabled": true,
			})
			return http.StatusOK, ""
		case approvalOutcomeAlreadyPending:
			httputil.WriteJSON(w, http.StatusOK, map[string]any{
				"status":  "already_pending",
				"enabled": false,
				"request": req,
			})
			return http.StatusOK, ""
		default:
			httputil.WriteJSON(w, http.StatusCreated, map[string]any{
				"status":  "pending",
				"enabled": false,
				"request": req,
			})
			return http.StatusCreated, ""
		}
	}
	if strings.HasPrefix(p, "/shell/request/") {
		if r.Method != http.MethodGet {
			return httputil.WriteError(w, httputil.NewError(http.StatusMethodNotAllowed, "method_not_allowed", ""))
		}
		id, err := httputil.ValidateUUID(strings.TrimPrefix(p, "/shell/request/"))
		if err != nil {
			return httputil.WriteError(w, httputil.NewError(http.StatusBadRequest, "invalid_input", "Expected canonical lowercase request UUID."))
		}
		req, ok := s.mgr.LookupShellRequest(id)
		if !ok {
			return httputil.WriteError(w, httputil.NewError(http.StatusNotFound, "request_not_found", ""))
		}
		httputil.WriteJSON(w, http.StatusOK, map[string]any{
			"request": req,
			"enabled": s.mgr.ShellEnabled(),
		})
		return http.StatusOK, ""
	}

	// Status remains readable with the dedicated shell token even while the gate is OFF,
	// so remaining unconfirmed stops and recovery progress are always visible.
	if p == "/shell/status" {
		if r.Method != http.MethodGet {
			return httputil.WriteError(w, httputil.NewError(http.StatusMethodNotAllowed, "method_not_allowed", ""))
		}
		cfg := s.mgr.Shell().Config()
		enabled, reqID, approver, source, st := s.mgr.shellExecutionStatus()
		httputil.WriteJSON(w, http.StatusOK, map[string]any{
			"enabled":                enabled,
			"configured":             s.mgr.Shell().IsConfigured(),
			"run_as_user":            cfg.RunAsUser,
			"working_dir":            cfg.WorkingDir,
			"workdir_policy":         cfg.EffectiveWorkDirPolicy(),
			"workdir_unavailable":    s.mgr.Shell().WorkDirAdmissionError() != nil,
			"shell_binary":           cfg.EffectiveShellBinary(),
			"approved_by":            approver,
			"approval_scope":         "gate",
			"approval_source":        source,
			"approval_request_id":    reqID,
			"active_exec_count":      st.ActiveExecCount,
			"background_count":       st.BackgroundCount,
			"active_transfers":       st.ActiveTransfers,
			"starting_count":         st.StartingCount,
			"unconfirmed_stop_count": st.UnconfirmedStopCount,
			"remaining_job_ids":      st.RemainingJobIDs,
			"termination_retrying":   st.TerminationRetrying,
			"last_stop_error":        st.LastStopError,
			"processes":              s.mgr.Shell().ListRunningProcesses(),
		})
		return http.StatusOK, ""
	}

	// Polling already-recorded job results and incremental output remains permitted after /shell is turned OFF.
	if strings.HasPrefix(p, "/shell/jobs/") {
		rest := strings.TrimPrefix(p, "/shell/jobs/")
		idPart, action, hasAction := strings.Cut(rest, "/")
		if !hasAction && r.Method == http.MethodGet {
			id, err := httputil.ValidateUUID(idPart)
			if err != nil {
				return httputil.WriteError(w, httputil.NewError(http.StatusBadRequest, "invalid_input", "Expected canonical lowercase job UUID."))
			}
			job, ok := s.mgr.Shell().GetJob(id)
			if !ok {
				return httputil.WriteError(w, httputil.NewError(http.StatusNotFound, "job_not_found", ""))
			}
			if parseTruthyQuery(r.URL.Query().Get("omit_output")) {
				job.Stdout = ""
				job.Stderr = ""
			}
			httputil.WriteJSON(w, http.StatusOK, job)
			return http.StatusOK, ""
		}
		if hasAction && action == "output" {
			if r.Method != http.MethodGet {
				return httputil.WriteError(w, httputil.NewError(http.StatusMethodNotAllowed, "method_not_allowed", ""))
			}
			id, err := httputil.ValidateUUID(idPart)
			if err != nil {
				return httputil.WriteError(w, httputil.NewError(http.StatusBadRequest, "invalid_input", "Expected canonical lowercase job UUID."))
			}
			return s.handleReadShellOutput(w, r, id, false)
		}
	}

	if !s.mgr.Shell().Config().Enabled {
		return httputil.WriteError(w, httputil.NewError(
			http.StatusServiceUnavailable,
			"shell_not_configured",
			"/shell is disabled in gateway configuration. Opt in and configure the dedicated standard user from the local Admin UI.",
		))
	}
	// Attribute the operation to the same grant used for admission, even
	// if the gate changes during body decoding or execution.
	s.mgr.shellStateMu.RLock()
	epoch := s.mgr.Shell().AdmissionEpoch()
	enabled, _, reqID, approver := s.mgr.shellGate.admission()
	s.mgr.shellStateMu.RUnlock()
	*approvalID = reqID
	if !enabled {
		if p == "/shell/exec" {
			if err := s.mgr.Shell().WorkDirAdmissionError(); err != nil {
				return httputil.WriteError(w, err)
			}
		}
		return httputil.WriteError(w, httputil.NewError(
			http.StatusServiceUnavailable,
			"shell_disabled",
			"/shell is OFF. Request approval via POST /shell/request and approve from iPhone (approve:shell) or the local PC.",
		))
	}

	switch {
	case p == "/shell/exec":
		if r.Method != http.MethodPost {
			return httputil.WriteError(w, httputil.NewError(http.StatusMethodNotAllowed, "method_not_allowed", ""))
		}
		var body shell.ExecRequest
		if err := decodeStrictManageBody(w, r, &body); err != nil {
			return httputil.WriteError(w, err)
		}
		key := r.Header.Get("Idempotency-Key")
		if key != "" {
			if _, err := httputil.ValidateUUID(key); err != nil {
				return httputil.WriteError(w, err)
			}
		}
		job, err := s.mgr.ExecShell(r.Context(), body, shell.ExecMeta{
			AdmissionEpoch:    &epoch,
			IdempotencyKey:    key,
			PrincipalID:       principal.ID,
			ApprovalRequestID: reqID,
			ApproverLabel:     approver,
			CallerLabel:       principal.Label,
			TailscaleUser:     principal.TailscaleUser,
		})
		if err != nil {
			var apiErr *httputil.ApiError
			if job.ID != "" && errors.As(err, &apiErr) {
				httputil.WriteJSON(w, apiErr.Status, map[string]any{
					"error": apiErr.Code, "detail": apiErr.Detail, "job": job,
				})
				return apiErr.Status, apiErr.Code
			}
			return httputil.WriteError(w, err)
		}
		code := http.StatusOK
		if job.Replayed {
			if job.Status == "running" || job.Status == "stopping" {
				code = http.StatusAccepted
			}
		} else if body.Async || body.Background {
			code = http.StatusAccepted
		}
		httputil.WriteJSON(w, code, job)
		return code, ""

	case p == "/shell/jobs":
		if r.Method != http.MethodGet {
			return httputil.WriteError(w, httputil.NewError(http.StatusMethodNotAllowed, "method_not_allowed", ""))
		}
		runningOnly := parseTruthyQuery(r.URL.Query().Get("running"))
		execCnt, bgCnt := s.mgr.Shell().ActiveCounts()
		httputil.WriteJSON(w, http.StatusOK, map[string]any{
			"jobs":              s.mgr.Shell().ListJobs(runningOnly),
			"active_exec_count": execCnt,
			"background_count":  bgCnt,
		})
		return http.StatusOK, ""

	case strings.HasPrefix(p, "/shell/jobs/"):
		idPart, action, hasAction := strings.Cut(strings.TrimPrefix(p, "/shell/jobs/"), "/")
		if !hasAction {
			if r.Method != http.MethodDelete {
				return httputil.WriteError(w, httputil.NewError(http.StatusMethodNotAllowed, "method_not_allowed", ""))
			}
			id, err := httputil.ValidateUUID(idPart)
			if err != nil {
				return httputil.WriteError(w, httputil.NewError(http.StatusBadRequest, "invalid_input", "Expected canonical lowercase job UUID."))
			}
			return s.handleStopShellTarget(w, r, principal, id, false)
		}
		if action == "stop" || action == "kill" {
			if r.Method != http.MethodPost {
				return httputil.WriteError(w, httputil.NewError(http.StatusMethodNotAllowed, "method_not_allowed", ""))
			}
			id, err := httputil.ValidateUUID(idPart)
			if err != nil {
				return httputil.WriteError(w, httputil.NewError(http.StatusBadRequest, "invalid_input", "Expected canonical lowercase job UUID."))
			}
			return s.handleStopShellTarget(w, r, principal, id, false)
		}

	case p == "/shell/processes":
		if r.Method != http.MethodGet {
			return httputil.WriteError(w, httputil.NewError(http.StatusMethodNotAllowed, "method_not_allowed", ""))
		}
		runningOnly := parseTruthyQuery(r.URL.Query().Get("running"))
		var procs []shell.ProcessInfo
		if runningOnly {
			procs = s.mgr.Shell().ListRunningProcesses()
		} else {
			procs = s.mgr.Shell().ListProcesses()
		}
		_, bgCnt := s.mgr.Shell().ActiveCounts()
		httputil.WriteJSON(w, http.StatusOK, map[string]any{
			"processes":     procs,
			"running_count": bgCnt,
		})
		return http.StatusOK, ""

	case strings.HasPrefix(p, "/shell/processes/"):
		idPart, action, hasAction := strings.Cut(strings.TrimPrefix(p, "/shell/processes/"), "/")
		if !hasAction {
			switch r.Method {
			case http.MethodGet:
				id, err := httputil.ValidateUUID(idPart)
				if err != nil {
					return httputil.WriteError(w, httputil.NewError(http.StatusBadRequest, "invalid_input", "Expected canonical lowercase process UUID."))
				}
				proc, ok := s.mgr.Shell().GetProcess(id)
				if !ok {
					return httputil.WriteError(w, httputil.NewError(http.StatusNotFound, "process_not_found", ""))
				}
				httputil.WriteJSON(w, http.StatusOK, proc)
				return http.StatusOK, ""
			case http.MethodDelete:
				id, err := httputil.ValidateUUID(idPart)
				if err != nil {
					return httputil.WriteError(w, httputil.NewError(http.StatusBadRequest, "invalid_input", "Expected canonical lowercase process UUID."))
				}
				return s.handleStopShellTarget(w, r, principal, id, true)
			default:
				return httputil.WriteError(w, httputil.NewError(http.StatusMethodNotAllowed, "method_not_allowed", ""))
			}
		}
		if action == "output" {
			if r.Method != http.MethodGet {
				return httputil.WriteError(w, httputil.NewError(http.StatusMethodNotAllowed, "method_not_allowed", ""))
			}
			id, err := httputil.ValidateUUID(idPart)
			if err != nil {
				return httputil.WriteError(w, httputil.NewError(http.StatusBadRequest, "invalid_input", "Expected canonical lowercase process UUID."))
			}
			return s.handleReadShellOutput(w, r, id, true)
		}
		if action == "stop" || action == "kill" {
			if r.Method != http.MethodPost {
				return httputil.WriteError(w, httputil.NewError(http.StatusMethodNotAllowed, "method_not_allowed", ""))
			}
			id, err := httputil.ValidateUUID(idPart)
			if err != nil {
				return httputil.WriteError(w, httputil.NewError(http.StatusBadRequest, "invalid_input", "Expected canonical lowercase process UUID."))
			}
			return s.handleStopShellTarget(w, r, principal, id, true)
		}

	case strings.HasPrefix(p, "/shell/files/"):
		finish, err := s.mgr.Shell().BeginFileRequest(epoch, func() {
			controller := http.NewResponseController(w)
			_ = controller.SetReadDeadline(time.Now())
			_ = controller.SetWriteDeadline(time.Now())
		})
		if err != nil {
			return httputil.WriteError(w, err)
		}
		defer finish()
		return s.serveShellFiles(w, r, principal)
	}

	return httputil.WriteError(w, httputil.NewError(http.StatusNotFound, "route_not_found", ""))
}

func (s *Server) handleStopShellTarget(w http.ResponseWriter, r *http.Request, principal auth.Principal, id string, backgroundOnly bool) (int, string) {
	waitTimeout, err := decodeOptionalShellStopTimeout(w, r)
	if err != nil {
		return httputil.WriteError(w, err)
	}
	var res shell.StopResult
	notFoundCode := "job_not_found"
	if backgroundOnly {
		res = s.mgr.StopShellProcess(r.Context(), id, principal.Label, principal.TailscaleUser, waitTimeout)
		notFoundCode = "process_not_found"
	} else {
		res = s.mgr.StopShellJob(r.Context(), id, principal.Label, principal.TailscaleUser, waitTimeout)
	}
	if !res.Found {
		return httputil.WriteError(w, httputil.NewError(http.StatusNotFound, notFoundCode, ""))
	}
	if !res.Terminated && res.KillError != "" {
		return httputil.WriteError(w, httputil.NewError(http.StatusInternalServerError, "shell_stop_failed", res.KillError))
	}
	if !res.Terminated {
		return httputil.WriteError(w, httputil.NewError(http.StatusGatewayTimeout, "stop_timeout", "Process did not terminate within the requested wait timeout."))
	}
	execCnt, bgCnt := s.mgr.Shell().ActiveCounts()
	payload := map[string]any{
		"ok":                true,
		"id":                res.ID,
		"killed":            res.Killed,
		"terminated":        res.Terminated,
		"already_stopped":   res.AlreadyStopped,
		"status":            res.Status,
		"active_exec_count": execCnt,
		"background_count":  bgCnt,
	}
	if res.ExitCode != nil {
		payload["exit_code"] = *res.ExitCode
	}
	if res.KilledReason != "" {
		payload["killed_reason"] = res.KilledReason
	}
	if res.FinishedAt != nil {
		payload["finished_at"] = res.FinishedAt
	}
	if res.Job != nil {
		payload["job"] = res.Job
	}
	if res.Process != nil {
		payload["process"] = res.Process
	}
	httputil.WriteJSON(w, http.StatusOK, payload)
	return http.StatusOK, ""
}

func decodeOptionalShellStopTimeout(w http.ResponseWriter, r *http.Request) (time.Duration, error) {
	raw, err := httputil.ReadBodyBytes(w, r, maxManageBody, false)
	if err != nil {
		return 0, err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return 10 * time.Second, nil
	}
	if err := config.ValidateStrictJSON(raw); err != nil {
		return 0, httputil.NewError(http.StatusBadRequest, "invalid_json", err.Error())
	}
	var body struct {
		TimeoutSeconds int `json:"timeout_seconds"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		return 0, httputil.NewError(http.StatusBadRequest, "invalid_input", err.Error())
	}
	if body.TimeoutSeconds < 0 || body.TimeoutSeconds > 30 {
		return 0, httputil.NewError(http.StatusBadRequest, "invalid_input", "timeout_seconds must be between 1 and 30.")
	}
	if body.TimeoutSeconds == 0 {
		return 10 * time.Second, nil
	}
	return time.Duration(body.TimeoutSeconds) * time.Second, nil
}

func parseTruthyQuery(val string) bool {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

func (s *Server) handleReadShellOutput(w http.ResponseWriter, r *http.Request, id string, backgroundOnly bool) (int, string) {
	q := r.URL.Query()
	stream := q.Get("stream")
	encoding := q.Get("encoding")

	var offset int64
	if rawOffset := strings.TrimSpace(q.Get("offset")); rawOffset != "" {
		parsed, err := strconv.ParseInt(rawOffset, 10, 64)
		if err != nil || parsed < 0 {
			return httputil.WriteError(w, httputil.NewError(http.StatusBadRequest, "invalid_input", "offset must be a non-negative integer."))
		}
		offset = parsed
	}
	length := int64(shell.DefaultJobOutputLength)
	if rawLen := strings.TrimSpace(q.Get("length")); rawLen != "" {
		parsed, err := strconv.ParseInt(rawLen, 10, 64)
		if err != nil || parsed < 1 || parsed > shell.MaxJobOutputLength {
			return httputil.WriteError(w, httputil.NewError(http.StatusBadRequest, "invalid_input", fmt.Sprintf("length must be between 1 and %d.", shell.MaxJobOutputLength)))
		}
		length = parsed
	}

	var (
		chunk shell.JobOutputChunk
		err   error
	)
	if backgroundOnly {
		chunk, err = s.mgr.Shell().ReadProcessOutput(id, stream, offset, length, encoding)
	} else {
		chunk, err = s.mgr.Shell().ReadJobOutput(id, stream, offset, length, encoding)
	}
	if err != nil {
		return httputil.WriteError(w, err)
	}
	httputil.WriteJSON(w, http.StatusOK, chunk)
	return http.StatusOK, ""
}

func (s *Server) serveShellFiles(w http.ResponseWriter, r *http.Request, principal auth.Principal) (int, string) {
	p := r.URL.Path
	switch {
	case p == "/shell/files/uploads":
		if r.Method != http.MethodPost {
			return httputil.WriteError(w, httputil.NewError(http.StatusMethodNotAllowed, "method_not_allowed", ""))
		}
		var body shell.UploadInitRequest
		if err := decodeStrictManageBody(w, r, &body); err != nil {
			return httputil.WriteError(w, err)
		}
		info, err := s.mgr.InitShellUpload(body, principal.Label, principal.TailscaleUser)
		if err != nil {
			return httputil.WriteError(w, err)
		}
		httputil.WriteJSON(w, http.StatusCreated, info)
		return http.StatusCreated, ""

	case strings.HasPrefix(p, "/shell/files/uploads/"):
		rest := strings.TrimPrefix(p, "/shell/files/uploads/")
		idPart, tail, hasTail := strings.Cut(rest, "/")
		if !hasTail {
			switch r.Method {
			case http.MethodGet:
				id, err := httputil.ValidateUUID(idPart)
				if err != nil {
					return httputil.WriteError(w, httputil.NewError(http.StatusBadRequest, "invalid_input", "Expected canonical lowercase upload UUID."))
				}
				info, err := s.mgr.Shell().GetUpload(id)
				if err != nil {
					return httputil.WriteError(w, err)
				}
				httputil.WriteJSON(w, http.StatusOK, info)
				return http.StatusOK, ""

			case http.MethodDelete:
				id, err := httputil.ValidateUUID(idPart)
				if err != nil {
					return httputil.WriteError(w, httputil.NewError(http.StatusBadRequest, "invalid_input", "Expected canonical lowercase upload UUID."))
				}
				relPath, err := s.mgr.AbortShellUpload(id, principal.Label, principal.TailscaleUser)
				if err != nil {
					return httputil.WriteError(w, err)
				}
				httputil.WriteJSON(w, http.StatusOK, map[string]any{
					"ok":        true,
					"upload_id": id,
					"path":      relPath,
					"aborted":   true,
				})
				return http.StatusOK, ""

			default:
				return httputil.WriteError(w, httputil.NewError(http.StatusMethodNotAllowed, "method_not_allowed", ""))
			}
		}

		if tail == "commit" {
			if r.Method != http.MethodPost {
				return httputil.WriteError(w, httputil.NewError(http.StatusMethodNotAllowed, "method_not_allowed", ""))
			}
			id, err := httputil.ValidateUUID(idPart)
			if err != nil {
				return httputil.WriteError(w, httputil.NewError(http.StatusBadRequest, "invalid_input", "Expected canonical lowercase upload UUID."))
			}
			res, err := s.mgr.CommitShellUpload(id, principal.Label, principal.TailscaleUser)
			if err != nil {
				var incErr *shell.UploadIncompleteError
				if errors.As(err, &incErr) {
					httputil.WriteJSON(w, http.StatusConflict, map[string]any{
						"error":          "upload_incomplete",
						"detail":         incErr.Detail,
						"missing_chunks": incErr.MissingChunks,
					})
					return http.StatusConflict, "upload_incomplete"
				}
				return httputil.WriteError(w, err)
			}
			httputil.WriteJSON(w, http.StatusOK, res)
			return http.StatusOK, ""
		}

		if idxStr, ok := strings.CutPrefix(tail, "chunks/"); ok && !strings.Contains(idxStr, "/") {
			if r.Method != http.MethodPut {
				return httputil.WriteError(w, httputil.NewError(http.StatusMethodNotAllowed, "method_not_allowed", ""))
			}
			id, err := httputil.ValidateUUID(idPart)
			if err != nil {
				return httputil.WriteError(w, httputil.NewError(http.StatusBadRequest, "invalid_input", "Expected canonical lowercase upload UUID."))
			}
			chunkIndex, err := parseNonNegativeCanonicalInt(idxStr)
			if err != nil {
				return httputil.WriteError(w, httputil.NewError(http.StatusBadRequest, "invalid_chunk_index", "chunk index must be a non-negative integer."))
			}
			if ct := strings.TrimSpace(r.Header.Get("Content-Type")); ct != "" {
				mediaType, _, perr := mime.ParseMediaType(ct)
				if perr != nil || strings.ToLower(mediaType) != "application/octet-stream" {
					return httputil.WriteError(w, httputil.NewError(http.StatusUnsupportedMediaType, "unsupported_content_type", "Content-Type must be application/octet-stream or omitted."))
				}
			}
			// Extend read deadline only after authentication, scope authorization, and /shell gate checks pass.
			_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(shellChunkUploadReadDeadline))
			r.Body = http.MaxBytesReader(w, r.Body, shell.MaxTransferChunkBytes+1)

			res, err := s.mgr.Shell().WriteUploadChunk(id, chunkIndex, r.Body, r.Header.Get("X-Chunk-SHA256"))
			if err != nil {
				return httputil.WriteError(w, err)
			}
			httputil.WriteJSON(w, http.StatusOK, res)
			return http.StatusOK, ""
		}

	case p == "/shell/files/stat":
		if r.Method != http.MethodGet {
			return httputil.WriteError(w, httputil.NewError(http.StatusMethodNotAllowed, "method_not_allowed", ""))
		}
		stat, err := s.mgr.Shell().StatFile(r.URL.Query().Get("path"))
		if err != nil {
			return httputil.WriteError(w, err)
		}
		httputil.WriteJSON(w, http.StatusOK, stat)
		return http.StatusOK, ""

	case p == "/shell/files/download":
		if r.Method != http.MethodGet {
			return httputil.WriteError(w, httputil.NewError(http.StatusMethodNotAllowed, "method_not_allowed", ""))
		}
		q := r.URL.Query()
		var offset int64
		if rawOffset := strings.TrimSpace(q.Get("offset")); rawOffset != "" {
			parsed, err := strconv.ParseInt(rawOffset, 10, 64)
			if err != nil || parsed < 0 {
				return httputil.WriteError(w, httputil.NewError(http.StatusBadRequest, "invalid_input", "offset must be a non-negative integer."))
			}
			offset = parsed
		}
		length := int64(shell.DefaultTransferChunkBytes)
		if rawLen := strings.TrimSpace(q.Get("length")); rawLen != "" {
			parsed, err := strconv.ParseInt(rawLen, 10, 64)
			if err != nil || parsed < 1 || parsed > shell.MaxTransferChunkBytes {
				return httputil.WriteError(w, httputil.NewError(http.StatusBadRequest, "invalid_input", fmt.Sprintf("length must be between 1 and %d bytes.", shell.MaxTransferChunkBytes)))
			}
			length = parsed
		}
		chunk, err := s.mgr.DownloadShellFileChunk(q.Get("path"), offset, length, principal.Label, principal.TailscaleUser)
		if err != nil {
			return httputil.WriteError(w, err)
		}
		w.Header().Set("X-File-Path", chunk.Path)
		w.Header().Set("X-File-Size", strconv.FormatInt(chunk.Size, 10))
		w.Header().Set("X-File-Offset", strconv.FormatInt(chunk.Offset, 10))
		w.Header().Set("X-File-Returned-Bytes", strconv.FormatInt(chunk.ReturnedBytes, 10))
		w.Header().Set("X-File-Next-Offset", strconv.FormatInt(chunk.NextOffset, 10))
		w.Header().Set("X-File-EOF", strconv.FormatBool(chunk.EOF))
		w.Header().Set("X-Chunk-SHA256", chunk.ChunkSHA256)
		if chunk.FileSHA256 != "" {
			w.Header().Set("X-File-SHA256", chunk.FileSHA256)
		}
		httputil.WriteBytes(w, http.StatusOK, "application/octet-stream", chunk.Data)
		return http.StatusOK, ""
	}
	return httputil.WriteError(w, httputil.NewError(http.StatusNotFound, "route_not_found", ""))
}

func parseNonNegativeCanonicalInt(s string) (int, error) {
	if s == "" {
		return 0, errors.New("empty integer")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, errors.New("non-digit character")
		}
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, errors.New("leading zero")
	}
	return strconv.Atoi(s)
}
