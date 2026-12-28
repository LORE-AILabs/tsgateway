package gateway

import (
	"crypto/rand"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/LORE-AILabs/tsgateway/internal/auth"
	"github.com/LORE-AILabs/tsgateway/internal/httputil"
)

const (
	approvalLocal    = "local"
 approvalStartup = "startup_auto_enable"
	approvalBearer   = "bearer"
	approvalVerified = "device_verified"
)

func approvalSource(p auth.Principal) string {
	if p.VerifiedDevice {
		return approvalVerified
	}
	return approvalBearer
}

// ApprovalStatus tracks the lifecycle of a single remote enablement request.
type ApprovalStatus string

const (
	ApprovalPending  ApprovalStatus = "pending"
	ApprovalApproved ApprovalStatus = "approved"
	ApprovalRejected ApprovalStatus = "rejected"
	ApprovalExpired  ApprovalStatus = "expired"
	ApprovalCanceled ApprovalStatus = "canceled"

	approvalOutcomeCreated        = "created"
	approvalOutcomeAlreadyEnabled = "already_enabled"
	approvalOutcomeAlreadyPending = "already_pending"

	defaultApprovalHistoryMax = 20
	defaultApprovalRateWindow = 10 * time.Minute
	defaultApprovalRateMax    = 6
)

// ApprovalRequest represents one single-use approval request for /manage (or /shell in Phase 2).
type ApprovalRequest struct {
	RequesterID      string         `json:"requester_id,omitempty"`
	RequesterLabel   string         `json:"requester_label,omitempty"`
	ApprovalScope    string         `json:"approval_scope"`
	ApprovalSource   string         `json:"approval_source,omitempty"`
	ID               string         `json:"id"`
	Target           string         `json:"target"`
	Status           ApprovalStatus `json:"status"`
	Reason           string         `json:"reason"`
	PlannedSummary   string         `json:"planned_summary,omitempty"`
	Requester        string         `json:"requester"`
	CreatedAt        time.Time      `json:"created_at"`
	ExpiresAt        time.Time      `json:"expires_at"`
	RemainingSeconds int            `json:"remaining_seconds,omitempty"`
	ResolvedAt       *time.Time     `json:"resolved_at,omitempty"`
	ResolvedBy       string         `json:"resolved_by,omitempty"`
	RejectReason     string         `json:"reject_reason,omitempty"`
}

func (r ApprovalRequest) withRemaining(now time.Time) ApprovalRequest {
	out := r
	if out.Status == ApprovalPending {
		if d := out.ExpiresAt.Sub(now); d > 0 {
			out.RemainingSeconds = int(d.Seconds())
		} else {
			out.RemainingSeconds = 0
		}
	} else {
		out.RemainingSeconds = 0
	}
	return out
}

// approvalGate manages an isolated enable/disable gate backed by single-use pending approval requests.
// Once approved ON, the gate remains active until explicitly disabled, Panic OFF, or process restart
// (no active TTL window). Pending unapproved requests still expire after requestTTL to prevent stale approvals.
type approvalGate struct {
	generation      uint64
	source          string
	mu              sync.Mutex
	target          string
	requestTTL      time.Duration
	rateWindow      time.Duration
	rateMax         int
	enabled         bool
	enabledAt       time.Time
	approvedBy      string
	activeRequestID string
	pending         *ApprovalRequest
	history         []ApprovalRequest
	reqTimes        []time.Time
}

func newApprovalGate(target string, requestTTL time.Duration) *approvalGate {
	if requestTTL <= 0 {
		requestTTL = 15 * time.Minute
	}
	return &approvalGate{
		target:     target,
		requestTTL: requestTTL,
		rateWindow: defaultApprovalRateWindow,
		rateMax:    defaultApprovalRateMax,
	}
}

func (g *approvalGate) appendHistoryLocked(req ApprovalRequest) {
	req.RemainingSeconds = 0
	g.history = append(g.history, req)
	if len(g.history) > defaultApprovalHistoryMax {
		g.history = g.history[len(g.history)-defaultApprovalHistoryMax:]
	}
}

func (g *approvalGate) expirePendingLocked(now time.Time) *ApprovalRequest {
	if g.pending == nil || now.Before(g.pending.ExpiresAt) {
		return nil
	}
	exp := *g.pending
	exp.Status = ApprovalExpired
	exp.RemainingSeconds = 0
	t := exp.ExpiresAt
	exp.ResolvedAt = &t
	g.appendHistoryLocked(exp)
	g.pending = nil
	return &exp
}

func (g *approvalGate) admission() (enabled bool, generation uint64, requestID, approver string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.enabled, g.generation, g.activeRequestID, g.approvedBy
}

func (g *approvalGate) Enabled() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.enabled
}

func (g *approvalGate) ActiveMeta() (requestID string, approver string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.activeRequestID, g.approvedBy
}

// Status returns a consistent snapshot of the gate state and optional pending request.
func (g *approvalGate) Status(now time.Time) (enabled bool, enabledAt time.Time, approvedBy, source string, pending *ApprovalRequest, expired *ApprovalRequest) {
	g.mu.Lock()
	defer g.mu.Unlock()
	expired = g.expirePendingLocked(now)
	enabled = g.enabled
	enabledAt = g.enabledAt
	approvedBy = g.approvedBy
	source = g.source
	if g.pending != nil {
		cp := g.pending.withRemaining(now)
		pending = &cp
	}
	return
}

// SweepExpiredRequests expires any stale pending request without affecting an already-enabled gate.
func (g *approvalGate) SweepExpiredRequests(now time.Time) *ApprovalRequest {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.expirePendingLocked(now)
}

// CreateRequest registers a new pending approval request or reports already_enabled / already_pending.
func (g *approvalGate) CreateRequest(reason, plannedSummary, requester string, now time.Time, principal auth.Principal) (ApprovalRequest, string, *ApprovalRequest, error) {
	cleanReason := sanitizeApprovalText(reason, 240)
	if cleanReason == "" {
		return ApprovalRequest{}, "", nil, httputil.NewError(http.StatusBadRequest, "invalid_input", "reason is required (1..240 chars).")
	}
	cleanSummary := sanitizeApprovalText(plannedSummary, 500)
	cleanRequester := sanitizeApprovalText(requester, 64)
	if cleanRequester == "" {
		cleanRequester = "unknown"
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	expired := g.expirePendingLocked(now)
	if g.enabled {
		return ApprovalRequest{}, approvalOutcomeAlreadyEnabled, expired, nil
	}
	if g.pending != nil {
		return g.pending.withRemaining(now), approvalOutcomeAlreadyPending, expired, nil
	}

	// Sliding window rate limit against notification spam.
	cutoff := now.Add(-g.rateWindow)
	kept := g.reqTimes[:0]
	for _, ts := range g.reqTimes {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	g.reqTimes = kept
	if len(g.reqTimes) >= g.rateMax {
		return ApprovalRequest{}, "", expired, httputil.NewError(
			http.StatusTooManyRequests,
			"rate_limited",
			"Too many approval requests in a short period. Wait before requesting again.",
		)
	}

	id, err := newUUIDv4()
	if err != nil {
		return ApprovalRequest{}, "", expired, httputil.NewError(http.StatusInternalServerError, "internal_error", "failed to generate request ID")
	}
	req := ApprovalRequest{
		ID:             id,
		Target:         g.target,
		Status:         ApprovalPending,
		Reason:         cleanReason,
		PlannedSummary: cleanSummary,
		Requester:      cleanRequester,
		RequesterID:    principal.ID,
		RequesterLabel: principal.Label,
		ApprovalScope:  "gate",
		CreatedAt:      now.UTC(),
		ExpiresAt:      now.UTC().Add(g.requestTTL),
	}
	g.pending = &req
	g.reqTimes = append(g.reqTimes, now)
	return req.withRemaining(now), approvalOutcomeCreated, expired, nil
}

// LookupRequest returns the active pending request or a recent historical record by ID.
func (g *approvalGate) LookupRequest(id string, now time.Time) (ApprovalRequest, bool, *ApprovalRequest) {
	g.mu.Lock()
	defer g.mu.Unlock()

	expired := g.expirePendingLocked(now)
	if g.pending != nil && g.pending.ID == id {
		return g.pending.withRemaining(now), true, expired
	}
	for i := len(g.history) - 1; i >= 0; i-- {
		if g.history[i].ID == id {
			return g.history[i], true, expired
		}
	}
	return ApprovalRequest{}, false, expired
}

// checkPending verifies the request before an external admission check.
func (g *approvalGate) checkPending(requestID string, now time.Time) (*ApprovalRequest, error) {
	requestID = strings.TrimSpace(requestID)
	if requestID == "" {
		return nil, httputil.NewError(http.StatusBadRequest, "invalid_input", "request_id is required.")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	expired := g.expirePendingLocked(now)
	if g.pending != nil && g.pending.ID == requestID {
		return expired, nil
	}
	return expired, g.missingRequestErrorLocked(requestID)
}

// Approve consumes the matching pending request and enables the gate (until explicitly disabled).
func (g *approvalGate) Approve(requestID, approver string, now time.Time, source string) (ApprovalRequest, *ApprovalRequest, error) {
	requestID = strings.TrimSpace(requestID)
	if requestID == "" {
		return ApprovalRequest{}, nil, httputil.NewError(http.StatusBadRequest, "invalid_input", "request_id is required.")
	}
	approver = sanitizeApprovalText(approver, 64)
	if approver == "" {
		approver = "approver"
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	expired := g.expirePendingLocked(now)
	if g.pending != nil && g.pending.ID == requestID {
		resolved := *g.pending
		resolved.Status = ApprovalApproved
		resolved.ApprovalSource = source
		g.source = source
		t := now.UTC()
		resolved.ResolvedAt = &t
		resolved.ResolvedBy = approver
		resolved.RemainingSeconds = 0
		g.appendHistoryLocked(resolved)
		g.pending = nil
		g.generation++
		g.enabled = true
		g.enabledAt = t
		g.approvedBy = approver
		g.activeRequestID = resolved.ID
		return resolved, expired, nil
	}
	return ApprovalRequest{}, expired, g.missingRequestErrorLocked(requestID)
}

// Reject consumes the matching pending request without enabling the gate.
func (g *approvalGate) Reject(requestID, approver, reason string, now time.Time) (ApprovalRequest, *ApprovalRequest, error) {
	requestID = strings.TrimSpace(requestID)
	if requestID == "" {
		return ApprovalRequest{}, nil, httputil.NewError(http.StatusBadRequest, "invalid_input", "request_id is required.")
	}
	approver = sanitizeApprovalText(approver, 64)
	if approver == "" {
		approver = "approver"
	}
	cleanReason := sanitizeApprovalText(reason, 200)

	g.mu.Lock()
	defer g.mu.Unlock()

	expired := g.expirePendingLocked(now)
	if g.pending != nil && g.pending.ID == requestID {
		resolved := *g.pending
		resolved.Status = ApprovalRejected
		t := now.UTC()
		resolved.ResolvedAt = &t
		resolved.ResolvedBy = approver
		resolved.RejectReason = cleanReason
		resolved.RemainingSeconds = 0
		g.appendHistoryLocked(resolved)
		g.pending = nil
		return resolved, expired, nil
	}
	return ApprovalRequest{}, expired, g.missingRequestErrorLocked(requestID)
}

func (g *approvalGate) missingRequestErrorLocked(requestID string) error {
	for i := len(g.history) - 1; i >= 0; i-- {
		if g.history[i].ID == requestID {
			if g.history[i].Status == ApprovalExpired {
				return httputil.NewError(http.StatusGone, "request_expired", "Approval request has expired.")
			}
			return httputil.NewError(http.StatusConflict, "request_already_resolved", fmt.Sprintf("Approval request was already %s.", g.history[i].Status))
		}
	}
	return httputil.NewError(http.StatusNotFound, "request_not_found", "No matching pending approval request.")
}

// SetLocalEnabled toggles the gate directly from the local PC (tray / local admin UI).
// Enabling resolves any pending request as locally approved; disabling cancels any pending request.
func (g *approvalGate) SetLocalEnabled(enable bool, source string, now time.Time) (wasEnabled bool, resolvedPending *ApprovalRequest, expired *ApprovalRequest) {
	if !enable {
		wasEnabled, resolvedPending, expired = g.Disable(source, now)
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()

	expired = g.expirePendingLocked(now)
	wasEnabled = g.enabled
	t := now.UTC()
	g.generation++
	g.enabled = true
	g.enabledAt = t
	g.approvedBy = source
	g.source = source
	if g.pending != nil {
		res := *g.pending
		res.Status = ApprovalApproved
		res.ApprovalSource = source
		res.ResolvedAt = &t
		res.ResolvedBy = source
		res.RemainingSeconds = 0
		g.appendHistoryLocked(res)
		g.pending = nil
		g.activeRequestID = res.ID
		resolvedPending = &res
	} else {
		g.activeRequestID = ""
	}
	return
}

// Disable immediately closes the gate and cancels any pending request (Layer 1/2 emergency stop).
func (g *approvalGate) Disable(actor string, now time.Time) (wasEnabled bool, canceledPending *ApprovalRequest, expired *ApprovalRequest) {
	actor = sanitizeApprovalText(actor, 64)
	if actor == "" {
		actor = "system"
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	expired = g.expirePendingLocked(now)
	wasEnabled = g.enabled
	g.generation++
	g.source = ""
	g.enabled = false
	g.enabledAt = time.Time{}
	g.approvedBy = ""
	g.activeRequestID = ""
	if g.pending != nil {
		res := *g.pending
		res.Status = ApprovalCanceled
		t := now.UTC()
		res.ResolvedAt = &t
		res.ResolvedBy = actor
		res.RemainingSeconds = 0
		g.appendHistoryLocked(res)
		g.pending = nil
		canceledPending = &res
	}
	return
}

func sanitizeApprovalText(s string, maxRunes int) string {
	var b strings.Builder
	b.Grow(len(s))
	lastSpace := false
	for _, r := range s {
		if r == '\r' || r == '\n' || r == '\t' {
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		if unicode.IsControl(r) {
			continue
		}
		if unicode.IsSpace(r) {
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		b.WriteRune(r)
		lastSpace = false
	}
	trimmed := strings.TrimSpace(b.String())
	if maxRunes <= 0 {
		return trimmed
	}
	runes := []rune(trimmed)
	if len(runes) > maxRunes {
		return string(runes[:maxRunes])
	}
	return trimmed
}

func newUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
