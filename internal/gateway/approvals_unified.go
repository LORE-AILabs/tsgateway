package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/LORE-AILabs/tsgateway/internal/approvalrelay"
	"github.com/LORE-AILabs/tsgateway/internal/audit"
	"github.com/LORE-AILabs/tsgateway/internal/auth"
	"github.com/LORE-AILabs/tsgateway/internal/config"
	"github.com/LORE-AILabs/tsgateway/internal/httputil"
)

func isUnifiedApproverPath(p string) bool {
	switch p {
	case "/approvals/requests", "/approvals/enable", "/approvals/reject", "/approvals/disable":
		return true
	default:
		return false
	}
}

// approverBundle holds strictly separated, individually authenticated and authorized
// approver principals for /manage and/or /shell. Compromising a single approver token
// can never populate the other scope's principal.
type approverBundle struct {
	manage *auth.Principal
	shell  *auth.Principal
}

func (b approverBundle) authorizedScopes() []string {
	scopes := make([]string, 0, 2)
	if b.manage != nil {
		scopes = append(scopes, "manage")
	}
	if b.shell != nil {
		scopes = append(scopes, "shell")
	}
	return scopes
}

func (b approverBundle) auditPrincipal() auth.Principal {
	switch {
	case b.manage != nil && b.shell != nil:
		return auth.Principal{
			ID:            b.manage.ID + "+" + b.shell.ID,
			Label:         b.manage.Label + "+" + b.shell.Label,
			TailscaleUser: b.manage.TailscaleUser,
		}
	case b.manage != nil:
		return *b.manage
	case b.shell != nil:
		return *b.shell
	default:
		return auth.Principal{}
	}
}

func approverScopeName(p auth.Principal) (string, bool) {
	if p.IsManageApprover() {
		return "manage", true
	}
	if p.IsShellApprover() {
		return "shell", true
	}
	return "", false
}

// authorizeUnifiedApprover authenticates the optional secondary approver header
// (X-Secondary-Authorization) and enforces per-scope approver authorization
// (including verified mTLS enrollment and legacy retirement rules) for every
// presented approver token.
func (s *Server) authorizeUnifiedApprover(
	w http.ResponseWriter,
	r *http.Request,
	start time.Time,
	primary auth.Principal,
) (approverBundle, bool) {
	var bundle approverBundle

	primaryScope, ok := approverScopeName(primary)
	if !ok {
		_, _ = s.denyScope(w, r, start, primary, "approvals")
		return bundle, false
	}
	pCopy := primary
	if !s.authorizeApprover(w, r, start, &pCopy, primaryScope) {
		return bundle, false
	}
	if primaryScope == "manage" {
		bundle.manage = &pCopy
	} else {
		bundle.shell = &pCopy
	}

	// Optional secondary approver token: fail closed if present and invalid, wrong scope,
	// duplicate scope, or denied by per-scope approver policy.
	if len(r.Header.Values(approvalrelay.SecondaryAuthHeader)) > 0 {
		var (
			sec auth.Principal
			err error
		)
		if _, attested := attestedIdentityFrom(r); attested {
			sec, err = s.mgr.Auth().AuthenticateBearerHeader(r, approvalrelay.SecondaryAuthHeader)
		} else {
			sec, err = s.mgr.Auth().AuthenticateHeader(r, approvalrelay.SecondaryAuthHeader)
		}
		if err != nil {
			s.recordHTTPAudit(r, sec, audit.Event{
				Kind:          "auth_denied",
				Service:       "approvals",
				Method:        r.Method,
				Path:          r.URL.Path,
				Status:        http.StatusUnauthorized,
				ErrorCode:     "unauthorized",
				LatencyMS:     time.Since(start).Milliseconds(),
				TailscaleUser: sec.TailscaleUser,
			})
			httputil.WriteError(w, httputil.NewError(http.StatusUnauthorized, "unauthorized", ""))
			return approverBundle{}, false
		}
		secScope, ok := approverScopeName(sec)
		if !ok {
			_, _ = s.denyScope(w, r, start, sec, "approvals")
			return approverBundle{}, false
		}
		if (secScope == "manage" && bundle.manage != nil) || (secScope == "shell" && bundle.shell != nil) {
			s.denyApprover(w, r, start, sec, "approvals", "duplicate_approver_scope", "Authorization and X-Secondary-Authorization must hold distinct approver scopes.")
			return approverBundle{}, false
		}
		if !s.authorizeApprover(w, r, start, &sec, secScope) {
			return approverBundle{}, false
		}
		if secScope == "manage" {
			bundle.manage = &sec
		} else {
			bundle.shell = &sec
		}
	}

	return bundle, true
}

func (s *Server) serveUnifiedApprover(w http.ResponseWriter, r *http.Request, bundle approverBundle) (int, string) {
	switch r.URL.Path {
	case "/approvals/requests":
		if r.Method != http.MethodGet {
			return httputil.WriteError(w, httputil.NewError(http.StatusMethodNotAllowed, "method_not_allowed", ""))
		}
		allReqs := make([]ApprovalRequest, 0, 2)
		resp := map[string]any{
			"authorized_scopes": bundle.authorizedScopes(),
		}
		if bundle.manage != nil {
			reqs, enabled, enabledAt, approvedBy, source := s.mgr.PendingManageRequests()
			var pending any
			if len(reqs) > 0 {
				pending = reqs[0]
			}
			resp["manage"] = map[string]any{
				"pending_count":      len(reqs),
				"approval_scope":     "gate",
				"active_enabled":     enabled,
				"active_enabled_at":  enabledAt,
				"active_approved_by": approvedBy,
				"approval_source":    source,
				"pending":            pending,
				"requests":           reqs,
			}
			allReqs = append(allReqs, reqs...)
		}
		if bundle.shell != nil {
			reqs, enabled, enabledAt, approvedBy, source := s.mgr.PendingShellRequests()
			st := s.mgr.Shell().StatusSnapshot()
			var pending any
			if len(reqs) > 0 {
				pending = reqs[0]
			}
			resp["shell"] = map[string]any{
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
			}
			allReqs = append(allReqs, reqs...)
		}
		resp["pending_count"] = len(allReqs)
		resp["requests"] = allReqs
		httputil.WriteJSON(w, http.StatusOK, resp)
		return http.StatusOK, ""

	case "/approvals/enable":
		if r.Method != http.MethodPost {
			return httputil.WriteError(w, httputil.NewError(http.StatusMethodNotAllowed, "method_not_allowed", ""))
		}
		return s.serveUnifiedEnable(w, r, bundle)

	case "/approvals/reject":
		if r.Method != http.MethodPost {
			return httputil.WriteError(w, httputil.NewError(http.StatusMethodNotAllowed, "method_not_allowed", ""))
		}
		return s.serveUnifiedReject(w, r, bundle)

	case "/approvals/disable":
		if r.Method != http.MethodPost {
			return httputil.WriteError(w, httputil.NewError(http.StatusMethodNotAllowed, "method_not_allowed", ""))
		}
		return s.serveUnifiedDisable(w, r, bundle)
	}
	return httputil.WriteError(w, httputil.NewError(http.StatusNotFound, "route_not_found", ""))
}

type unifiedApprovalOp struct {
	target    string
	requestID string
	reason    string
}

func (s *Server) serveUnifiedEnable(w http.ResponseWriter, r *http.Request, bundle approverBundle) (int, string) {
	type item struct {
		Target    string `json:"target,omitempty"`
		RequestID string `json:"request_id"`
	}
	var body struct {
		Target    string `json:"target,omitempty"`
		RequestID string `json:"request_id,omitempty"`
		Requests  []item `json:"requests,omitempty"`
	}
	if err := decodeStrictManageBody(w, r, &body); err != nil {
		return httputil.WriteError(w, err)
	}

	batch := len(body.Requests) > 0
	var ops []unifiedApprovalOp
	if batch {
		if strings.TrimSpace(body.Target) != "" || strings.TrimSpace(body.RequestID) != "" {
			return httputil.WriteError(w, httputil.NewError(http.StatusBadRequest, "invalid_input", "Cannot combine requests array with top-level target or request_id."))
		}
		if len(body.Requests) > 2 {
			return httputil.WriteError(w, httputil.NewError(http.StatusBadRequest, "invalid_input", "requests must contain 1 or 2 items."))
		}
		ops = make([]unifiedApprovalOp, len(body.Requests))
		for i, it := range body.Requests {
			ops[i] = unifiedApprovalOp{target: it.Target, requestID: it.RequestID}
		}
	} else {
		ops = []unifiedApprovalOp{{target: body.Target, requestID: body.RequestID}}
	}

	resolvedOps, err := s.validateAndAuthorizeUnifiedOps(ops, bundle, batch)
	if err != nil {
		return httputil.WriteError(w, err)
	}
	return s.executeUnifiedOps(w, resolvedOps, bundle, batch, true)
}

func (s *Server) serveUnifiedReject(w http.ResponseWriter, r *http.Request, bundle approverBundle) (int, string) {
	type item struct {
		Target    string `json:"target,omitempty"`
		RequestID string `json:"request_id"`
		Reason    string `json:"reason,omitempty"`
	}
	var body struct {
		Target    string `json:"target,omitempty"`
		RequestID string `json:"request_id,omitempty"`
		Reason    string `json:"reason,omitempty"`
		Requests  []item `json:"requests,omitempty"`
	}
	if err := decodeStrictManageBody(w, r, &body); err != nil {
		return httputil.WriteError(w, err)
	}

	batch := len(body.Requests) > 0
	var ops []unifiedApprovalOp
	if batch {
		if strings.TrimSpace(body.Target) != "" || strings.TrimSpace(body.RequestID) != "" || strings.TrimSpace(body.Reason) != "" {
			return httputil.WriteError(w, httputil.NewError(http.StatusBadRequest, "invalid_input", "Cannot combine requests array with top-level target, request_id, or reason."))
		}
		if len(body.Requests) > 2 {
			return httputil.WriteError(w, httputil.NewError(http.StatusBadRequest, "invalid_input", "requests must contain 1 or 2 items."))
		}
		ops = make([]unifiedApprovalOp, len(body.Requests))
		for i, it := range body.Requests {
			ops[i] = unifiedApprovalOp{target: it.Target, requestID: it.RequestID, reason: it.Reason}
		}
	} else {
		ops = []unifiedApprovalOp{{target: body.Target, requestID: body.RequestID, reason: body.Reason}}
	}

	resolvedOps, err := s.validateAndAuthorizeUnifiedOps(ops, bundle, batch)
	if err != nil {
		return httputil.WriteError(w, err)
	}
	return s.executeUnifiedOps(w, resolvedOps, bundle, batch, false)
}

func (s *Server) validateAndAuthorizeUnifiedOps(ops []unifiedApprovalOp, bundle approverBundle, batch bool) ([]unifiedApprovalOp, error) {
	if len(ops) == 0 {
		return nil, httputil.NewError(http.StatusBadRequest, "invalid_input", "At least one request is required.")
	}
	out := make([]unifiedApprovalOp, len(ops))
	seenTarget := make(map[string]bool, 2)

	// Pass 1: validate input schema and upfront authorization for every explicit target
	// BEFORE any gate mutation occurs.
	for i, op := range ops {
		target := strings.TrimSpace(op.target)
		reqID := strings.TrimSpace(op.requestID)
		if reqID == "" {
			return nil, httputil.NewError(http.StatusBadRequest, "invalid_input", "request_id is required.")
		}
		switch target {
		case "":
			// Resolved against authorized scopes only in Pass 2.
		case "manage":
			if bundle.manage == nil {
				return nil, httputil.NewError(http.StatusForbidden, "forbidden", "Token scope does not allow approving manage.")
			}
		case "shell":
			if bundle.shell == nil {
				return nil, httputil.NewError(http.StatusForbidden, "forbidden", "Token scope does not allow approving shell.")
			}
		default:
			return nil, httputil.NewError(http.StatusBadRequest, "invalid_input", "target must be manage or shell.")
		}
		out[i] = unifiedApprovalOp{target: target, requestID: reqID, reason: op.reason}
	}

	// Pass 2: infer omitted targets strictly within caller's authorized scope(s) and check duplicates.
	for i := range out {
		if out[i].target == "" {
			switch {
			case bundle.manage != nil && bundle.shell == nil:
				out[i].target = "manage"
			case bundle.shell != nil && bundle.manage == nil:
				out[i].target = "shell"
			default:
				_, okM := s.mgr.LookupManageRequest(out[i].requestID)
				_, okS := s.mgr.LookupShellRequest(out[i].requestID)
				switch {
				case okM && !okS:
					out[i].target = "manage"
				case okS && !okM:
					out[i].target = "shell"
				default:
					if !batch {
						return nil, httputil.NewError(http.StatusNotFound, "request_not_found", "No matching pending approval request.")
					}
					// Leave target empty so batch execution reports 404 for this item without blocking the other target.
				}
			}
		}
		if out[i].target != "" {
			if seenTarget[out[i].target] {
				return nil, httputil.NewError(http.StatusBadRequest, "invalid_input", fmt.Sprintf("Duplicate target %q in requests.", out[i].target))
			}
			seenTarget[out[i].target] = true
		}
	}
	return out, nil
}

func (s *Server) executeUnifiedOps(
	w http.ResponseWriter,
	ops []unifiedApprovalOp,
	bundle approverBundle,
	batch bool,
	approve bool,
) (int, string) {
	runOne := func(op unifiedApprovalOp) (ApprovalRequest, bool, error) {
		switch op.target {
		case "manage":
			if approve {
				req, err := s.mgr.approveManageRequest(op.requestID, bundle.manage.Label, bundle.manage.TailscaleUser, approvalSource(*bundle.manage))
				return req, err == nil, err
			}
			req, err := s.mgr.RejectManageRequest(op.requestID, bundle.manage.Label, bundle.manage.TailscaleUser, op.reason)
			return req, s.mgr.RemoteConfigEnabled(), err
		case "shell":
			if approve {
				req, err := s.mgr.approveShellRequest(op.requestID, bundle.shell.Label, bundle.shell.TailscaleUser, approvalSource(*bundle.shell))
				return req, err == nil, err
			}
			req, err := s.mgr.RejectShellRequest(op.requestID, bundle.shell.Label, bundle.shell.TailscaleUser, op.reason)
			return req, s.mgr.ShellEnabled(), err
		default:
			return ApprovalRequest{}, false, httputil.NewError(http.StatusNotFound, "request_not_found", "No matching pending approval request.")
		}
	}

	if !batch {
		op := ops[0]
		resolved, enabled, err := runOne(op)
		if err != nil {
			return httputil.WriteError(w, err)
		}
		httputil.WriteJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"target":  op.target,
			"enabled": enabled,
			"request": resolved,
		})
		return http.StatusOK, ""
	}

	results := make([]map[string]any, 0, len(ops))
	succeeded := 0
	var (
		firstErrStatus int
		firstErrCode   string
		firstErrDetail string
	)
	for _, op := range ops {
		resolved, enabled, err := runOne(op)
		if err != nil {
			st := http.StatusInternalServerError
			code := "internal_error"
			detail := err.Error()
			var apiErr *httputil.ApiError
			if errors.As(err, &apiErr) {
				st = apiErr.Status
				code = apiErr.Code
				detail = apiErr.Detail
			}
			if firstErrStatus == 0 {
				firstErrStatus = st
				firstErrCode = code
				firstErrDetail = detail
			}
			entry := map[string]any{
				"ok":         false,
				"request_id": op.requestID,
				"status":     st,
				"error":      code,
			}
			if op.target != "" {
				entry["target"] = op.target
			}
			if detail != "" {
				entry["detail"] = detail
			}
			results = append(results, entry)
			continue
		}
		succeeded++
		results = append(results, map[string]any{
			"target":  op.target,
			"ok":      true,
			"enabled": enabled,
			"request": resolved,
		})
	}

	if succeeded == len(results) {
		httputil.WriteJSON(w, http.StatusOK, map[string]any{
			"ok":            true,
			"all_succeeded": true,
			"results":       results,
		})
		return http.StatusOK, ""
	}
	if succeeded > 0 {
		httputil.WriteJSON(w, http.StatusOK, map[string]any{
			"ok":            false,
			"all_succeeded": false,
			"partial":       true,
			"results":       results,
		})
		return http.StatusOK, firstErrCode
	}
	httputil.WriteJSON(w, firstErrStatus, map[string]any{
		"ok":            false,
		"all_succeeded": false,
		"error":         firstErrCode,
		"detail":        firstErrDetail,
		"results":       results,
	})
	return firstErrStatus, firstErrCode
}

func (s *Server) serveUnifiedDisable(w http.ResponseWriter, r *http.Request, bundle approverBundle) (int, string) {
	targets, err := decodeOptionalUnifiedDisableTargets(w, r, bundle)
	if err != nil {
		return httputil.WriteError(w, err)
	}
	// Upfront authorization check before disabling any gate.
	for _, target := range targets {
		if target == "manage" && bundle.manage == nil {
			return httputil.WriteError(w, httputil.NewError(http.StatusForbidden, "forbidden", "Token scope does not allow disabling manage."))
		}
		if target == "shell" && bundle.shell == nil {
			return httputil.WriteError(w, httputil.NewError(http.StatusForbidden, "forbidden", "Token scope does not allow disabling shell."))
		}
	}

	resp := map[string]any{
		"disabled_targets": targets,
	}
	allOK := true
	for _, target := range targets {
		switch target {
		case "manage":
			wasEnabled, canceledPending := s.mgr.DisableManageAccess(bundle.manage.Label, bundle.manage.TailscaleUser)
			resp["manage"] = map[string]any{
				"ok":               true,
				"enabled":          false,
				"was_enabled":      wasEnabled,
				"canceled_pending": canceledPending,
			}
		case "shell":
			wasEnabled, canceledPending, killRes := s.mgr.DisableShellAccessDetailed(bundle.shell.Label, bundle.shell.TailscaleUser)
			if !killRes.AllTerminated {
				allOK = false
			}
			resp["shell"] = map[string]any{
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
			}
		}
	}
	resp["ok"] = allOK
	httputil.WriteJSON(w, http.StatusOK, resp)
	return http.StatusOK, ""
}

func decodeOptionalUnifiedDisableTargets(w http.ResponseWriter, r *http.Request, bundle approverBundle) ([]string, error) {
	raw, err := httputil.ReadBodyBytes(w, r, maxManageBody, false)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return bundle.authorizedScopes(), nil
	}
	if err := config.ValidateStrictJSON(trimmed); err != nil {
		return nil, httputil.NewError(http.StatusBadRequest, "invalid_json", err.Error())
	}
	if trimmed[0] != '{' {
		return nil, httputil.NewError(http.StatusBadRequest, "invalid_input", "Request body must be a JSON object.")
	}
	var body struct {
		Targets *[]string `json:"targets,omitempty"`
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		return nil, httputil.NewError(http.StatusBadRequest, "invalid_input", err.Error())
	}
	if body.Targets == nil {
		return bundle.authorizedScopes(), nil
	}
	if len(*body.Targets) == 0 || len(*body.Targets) > 2 {
		return nil, httputil.NewError(http.StatusBadRequest, "invalid_input", "targets must contain 1 or 2 items (manage and/or shell).")
	}
	seen := make(map[string]bool, 2)
	out := make([]string, 0, len(*body.Targets))
	for _, rawTarget := range *body.Targets {
		t := strings.TrimSpace(rawTarget)
		if t != "manage" && t != "shell" {
			return nil, httputil.NewError(http.StatusBadRequest, "invalid_input", "targets entries must be manage or shell.")
		}
		if seen[t] {
			return nil, httputil.NewError(http.StatusBadRequest, "invalid_input", fmt.Sprintf("Duplicate target %q.", t))
		}
		seen[t] = true
		out = append(out, t)
	}
	return out, nil
}
