package gateway

import (
	"bytes"
	"encoding/json"
	"net/http"
	"sort"
	"strings"

	"github.com/LORE-AILabs/tsgateway/internal/approvalrelay"
	"github.com/LORE-AILabs/tsgateway/internal/auth"
	"github.com/LORE-AILabs/tsgateway/internal/config"
	"github.com/LORE-AILabs/tsgateway/internal/httputil"
)

const maxManageBody = approvalrelay.MaxBodyBytes

func isManageApproverPath(p string) bool {
	switch p {
	case "/manage/requests", "/manage/enable", "/manage/reject", "/manage/disable":
		return true
	default:
		return false
	}
}

func (s *Server) serveManageApprover(w http.ResponseWriter, r *http.Request, principal auth.Principal) (int, string) {
	switch r.URL.Path {
	case "/manage/requests":
		if r.Method != http.MethodGet {
			return httputil.WriteError(w, httputil.NewError(http.StatusMethodNotAllowed, "method_not_allowed", ""))
		}
		reqs, enabled, enabledAt, approvedBy, source := s.mgr.PendingManageRequests()
		var pending any
		if len(reqs) > 0 {
			pending = reqs[0]
		}
		httputil.WriteJSON(w, http.StatusOK, map[string]any{
			"pending_count":      len(reqs),
			"approval_scope":     "gate",
			"active_enabled":     enabled,
			"active_enabled_at":  enabledAt,
			"active_approved_by": approvedBy,
			"approval_source":    source,
			"pending":            pending,
			"requests":           reqs,
		})
		return http.StatusOK, ""

	case "/manage/enable":
		if r.Method != http.MethodPost {
			return httputil.WriteError(w, httputil.NewError(http.StatusMethodNotAllowed, "method_not_allowed", ""))
		}
		var body struct {
			RequestID string `json:"request_id"`
		}
		if err := decodeStrictManageBody(w, r, &body); err != nil {
			return httputil.WriteError(w, err)
		}
		resolved, err := s.mgr.approveManageRequest(body.RequestID, principal.Label, principal.TailscaleUser, approvalSource(principal))
		if err != nil {
			return httputil.WriteError(w, err)
		}
		httputil.WriteJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"enabled": true,
			"request": resolved,
		})
		return http.StatusOK, ""

	case "/manage/reject":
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
		resolved, err := s.mgr.RejectManageRequest(body.RequestID, principal.Label, principal.TailscaleUser, body.Reason)
		if err != nil {
			return httputil.WriteError(w, err)
		}
		httputil.WriteJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"enabled": s.mgr.RemoteConfigEnabled(),
			"request": resolved,
		})
		return http.StatusOK, ""

	case "/manage/disable":
		if r.Method != http.MethodPost {
			return httputil.WriteError(w, httputil.NewError(http.StatusMethodNotAllowed, "method_not_allowed", ""))
		}
		wasEnabled, canceledPending := s.mgr.DisableManageAccess(principal.Label, principal.TailscaleUser)
		httputil.WriteJSON(w, http.StatusOK, map[string]any{
			"ok":               true,
			"enabled":          false,
			"was_enabled":      wasEnabled,
			"canceled_pending": canceledPending,
		})
		return http.StatusOK, ""
	}
	return httputil.WriteError(w, httputil.NewError(http.StatusNotFound, "route_not_found", ""))
}

func (s *Server) serveManage(w http.ResponseWriter, r *http.Request, principal auth.Principal, approvalID *string) (int, string, string, bool) {
	p := r.URL.Path

	// Read-only process identity check stays reachable while /manage is OFF so provision clients
	// can verify version/PID right after a /manage/restart (when /manage boots OFF).
	if p == "/manage/system/info" {
		if r.Method != http.MethodGet {
			status, code := httputil.WriteError(w, httputil.NewError(http.StatusMethodNotAllowed, "method_not_allowed", ""))
			return status, code, "", false
		}
		httputil.WriteJSON(w, http.StatusOK, s.mgr.SystemInfo())
		return http.StatusOK, "", "", false
	}

	// Approval request endpoints stay reachable while /manage is OFF so Muse can ask for approval.
	if p == "/manage/request" {
		if r.Method != http.MethodPost {
			status, code := httputil.WriteError(w, httputil.NewError(http.StatusMethodNotAllowed, "method_not_allowed", ""))
			return status, code, "", false
		}
		var body struct {
			Reason    string `json:"reason"`
			Requester string `json:"requester"`
		}
		if err := decodeStrictManageBody(w, r, &body); err != nil {
			status, code := httputil.WriteError(w, err)
			return status, code, "", false
		}
		requester := strings.TrimSpace(body.Requester)
		if requester == "" {
			requester = principal.Label
		}
		req, outcome, err := s.mgr.requestManageAccess(body.Reason, requester, principal)
		if err != nil {
			status, code := httputil.WriteError(w, err)
			return status, code, "", false
		}
		switch outcome {
		case approvalOutcomeAlreadyEnabled:
			httputil.WriteJSON(w, http.StatusOK, map[string]any{
				"status":  "already_enabled",
				"enabled": true,
			})
			return http.StatusOK, "", "", false
		case approvalOutcomeAlreadyPending:
			httputil.WriteJSON(w, http.StatusOK, map[string]any{
				"status":  "already_pending",
				"enabled": false,
				"request": req,
			})
			return http.StatusOK, "", "", false
		default:
			httputil.WriteJSON(w, http.StatusCreated, map[string]any{
				"status":  "pending",
				"enabled": false,
				"request": req,
			})
			return http.StatusCreated, "", "", false
		}
	}
	if strings.HasPrefix(p, "/manage/request/") {
		if r.Method != http.MethodGet {
			status, code := httputil.WriteError(w, httputil.NewError(http.StatusMethodNotAllowed, "method_not_allowed", ""))
			return status, code, "", false
		}
		id, err := httputil.ValidateUUID(strings.TrimPrefix(p, "/manage/request/"))
		if err != nil {
			status, code := httputil.WriteError(w, httputil.NewError(http.StatusBadRequest, "invalid_input", "Expected canonical lowercase request UUID."))
			return status, code, "", false
		}
		req, ok := s.mgr.LookupManageRequest(id)
		if !ok {
			status, code := httputil.WriteError(w, httputil.NewError(http.StatusNotFound, "request_not_found", ""))
			return status, code, "", false
		}
		httputil.WriteJSON(w, http.StatusOK, map[string]any{
			"request": req,
			"enabled": s.mgr.RemoteConfigEnabled(),
		})
		return http.StatusOK, "", "", false
	}

	enabled, epoch, reqID, _ := s.mgr.manageGate.admission()
	*approvalID = reqID
	if !enabled {
		status, code := httputil.WriteError(w, httputil.NewError(
			http.StatusServiceUnavailable,
			"remote_config_disabled",
			"Muse remote provisioning is OFF. Request approval via POST /manage/request or enable it from the Windows tray/local admin UI.",
		))
		return status, code, "", false
	}

	switch {
	case r.Method == http.MethodGet && p == "/manage/schema":
		httputil.WriteJSON(w, http.StatusOK, map[string]any{
			"approval_flow": map[string]any{
				"request_create":        "POST /manage/request {\"reason\":\"...\",\"requester\":\"muse\"}",
				"request_status":        "GET /manage/request/{id}",
				"approver_only":         []string{"GET /manage/requests", "POST /manage/enable", "POST /manage/reject", "POST /manage/disable"},
				"unified_approver_only": []string{"GET /approvals/requests", "POST /approvals/enable", "POST /approvals/reject", "POST /approvals/disable"},
				"request_ttl_minutes":   s.mgr.GatewayConfig().Security.EffectiveManageRequestTTL(),
				"notes":                 "Once approved ON, /manage remains active until explicitly disabled (iPhone /manage/disable, /approvals/disable, local UI/tray OFF, Panic OFF, or restart).",
			},
			"restart_flow": map[string]any{
				"system_info":          "GET /manage/system/info",
				"restart":              "POST /manage/restart {\"force\":false}",
				"legacy_compatibility": []string{"GET /system/info", "POST /system/restart"},
			},
		})
		return http.StatusOK, "", "", false

	case r.Method == http.MethodGet && p == "/manage/status":
		snap := sanitizeManageSnapshot(s.mgr.Snapshot())
		reserved := make([]int, 0, 2)
		for port := range s.mgr.publicReservedPorts() {
			reserved = append(reserved, port)
		}
		sort.Ints(reserved)
		httputil.WriteJSON(w, http.StatusOK, map[string]any{
			"snapshot":       snap,
			"reserved_ports": reserved,
		})
		return http.StatusOK, "", "", false

	case p == "/manage/restart":
		return s.executeRestartRequest(w, r, principal, &epoch)
	}

	status, code := httputil.WriteError(w, httputil.NewError(http.StatusNotFound, "route_not_found", ""))
	return status, code, "", false
}

func decodeStrictManageBody(w http.ResponseWriter, r *http.Request, dst any) error {
	raw, err := httputil.ReadBodyBytes(w, r, maxManageBody, true)
	if err != nil {
		return err
	}
	if err := config.ValidateStrictJSON(raw); err != nil {
		return httputil.NewError(http.StatusBadRequest, "invalid_json", err.Error())
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return httputil.NewError(http.StatusBadRequest, "invalid_input", err.Error())
	}
	return nil
}

func sanitizeManageSnapshot(snap Snapshot) Snapshot {
	snap.StorageFailure = ""
	snap.Shell = nil // Strictly separate /manage from /shell internal configuration and state.
	return snap
}
