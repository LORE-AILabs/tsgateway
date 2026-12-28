package shell

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"net/http"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/LORE-AILabs/tsgateway/internal/config"
	"github.com/LORE-AILabs/tsgateway/internal/httputil"
)

const (
	maxStoredJobs         = 64
	maxSubmissionKeys     = 65536
	maxStoredBgInfo       = 32
	bgTailLimit           = 64 * 1024
	defaultRetryInterval  = 1 * time.Second
	defaultKillAllTimeout = 5 * time.Second
	outputDrainTimeout    = 1 * time.Second
)

type submissionIdentity struct {
	principalID   string
	tailscaleUser string
	fingerprint   [sha256.Size]byte
}

type submission struct {
	identity submissionIdentity
	jobID    string
	accepted bool
}

type launchReservation struct {
	id         string
	mode       string // "exec" or "background"
	epoch      uint64
	ctx        context.Context
	cancel     context.CancelFunc
	settledCh  chan struct{}
	background *bgProcessEntry // protected by Runner.mu, retained for stop snapshots
	cleanupErr error           // protected by Runner.mu, failed launch still awaiting exit

	settleOnce   sync.Once
	mu           sync.Mutex
	canceled     bool
	cancelReason string
}

func (res *launchReservation) abort(reason string) bool {
	res.mu.Lock()
	first := !res.canceled
	if first {
		res.canceled = true
		res.cancelReason = reason
	}
	res.mu.Unlock()
	if res.cancel != nil {
		res.cancel()
	}
	return first
}

func (res *launchReservation) aborted() (bool, string) {
	res.mu.Lock()
	defer res.mu.Unlock()
	return res.canceled, res.cancelReason
}

func (res *launchReservation) settle() {
	res.settleOnce.Do(func() {
		if res.cancel != nil {
			res.cancel()
		}
		if res.settledCh != nil {
			close(res.settledCh)
		}
	})
}

type activeExecHandle struct {
	stdout, stderr *outputPreview
	mu             sync.Mutex
	id             string
	killedReason   string
	killRequested  bool
	killSucceeded  bool
	stopPending    bool
	stopError      string
	killFn         func() error
	doneCh         chan struct{}
}

func (h *activeExecHandle) attachKill(fn func() error) error {
	h.mu.Lock()
	h.killFn = fn
	alreadyRequested := h.killRequested
	h.mu.Unlock()
	if alreadyRequested && fn != nil {
		err := fn()
		h.mu.Lock()
		if err == nil {
			h.killSucceeded = true
		} else {
			h.stopError = err.Error()
		}
		h.mu.Unlock()
		return err
	}
	return nil
}

// kill invokes the underlying OS termination callback. Unlike a single-shot flag,
// failed kills are NOT short-circuited so callers and the background retry loop can retry until confirmed.
func (h *activeExecHandle) kill(reason string) (bool, error) {
	h.mu.Lock()
	if h.killedReason == "" && reason != "" {
		h.killedReason = reason
	}
	h.killRequested = true
	fn := h.killFn
	h.mu.Unlock()
	if fn != nil {
		err := fn()
		h.mu.Lock()
		if err == nil {
			h.killSucceeded = true
			if !h.stopPending {
				h.stopError = ""
			}
		} else {
			h.stopError = err.Error()
		}
		h.mu.Unlock()
		return true, err
	}
	return true, nil
}

func (h *activeExecHandle) markStopPending(reason, errMsg string) {
	h.mu.Lock()
	h.stopPending = true
	h.killRequested = true
	if h.killedReason == "" && reason != "" {
		h.killedReason = reason
	}
	if errMsg != "" {
		h.stopError = errMsg
	}
	h.mu.Unlock()
}

func (h *activeExecHandle) setStopError(errMsg string) {
	h.mu.Lock()
	h.stopError = errMsg
	h.mu.Unlock()
}

func (h *activeExecHandle) stopState() (pending bool, reason string, errMsg string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.stopPending, h.killedReason, h.stopError
}

func (h *activeExecHandle) reason() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.killedReason
}

// outputPreview keeps a bounded prefix for exec and a bounded tail for background jobs.
type outputPreview struct {
	mu        sync.Mutex
	max       int
	keepTail  bool
	buf       []byte
	total     int64
	truncated bool
	hasher    hash.Hash
}

func newOutputPreview(max int, keepTail bool) *outputPreview {
	return &outputPreview{max: max, keepTail: keepTail, hasher: sha256.New()}
}

func (p *outputPreview) Write(data []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := len(data)
	p.total += int64(n)
	_, _ = p.hasher.Write(data)
	if remaining := p.max - len(p.buf); n > remaining {
		p.truncated = true
		if p.keepTail {
			p.buf = p.buf[min(n-remaining, len(p.buf)):]
			data = data[max(0, n-p.max):]
		} else {
			data = data[:remaining]
		}
	}
	p.buf = append(p.buf, data...)
	return n, nil
}

func (p *outputPreview) Snapshot() (text string, truncated bool, sha string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return string(p.buf), p.truncated, hex.EncodeToString(p.hasher.Sum(nil))
}

func (p *outputPreview) TotalBytes() int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.total
}

type bgProcessEntry struct {
	mu                   sync.Mutex
	id                   string
	label                string
	pid                  int
	runAsUser            string
	workingDir           string
	scriptPreview        string
	startedAt            time.Time
	running              bool
	stopPending          bool
	stopError            string
	finishedAt           *time.Time
	exitCode             *int
	killedReason         string
	transcriptFile       string
	transcriptIncomplete bool
	stdout               *outputPreview
	stderr               *outputPreview
	proc                 *StartedProcess
	doneCh               chan struct{}
}

func (e *bgProcessEntry) info(includeOutput bool) ProcessInfo {
	e.mu.Lock()
	defer e.mu.Unlock()
	var outTail, errTail string
	if includeOutput {
		outTail, _, _ = e.stdout.Snapshot()
		errTail, _, _ = e.stderr.Snapshot()
	}
	var fin *time.Time
	if e.finishedAt != nil {
		t := *e.finishedAt
		fin = &t
	}
	var code *int
	if e.exitCode != nil {
		v := *e.exitCode
		code = &v
	}
	return ProcessInfo{
		ID:                   e.id,
		Label:                e.label,
		PID:                  e.pid,
		RunAsUser:            e.runAsUser,
		WorkingDir:           e.workingDir,
		ScriptPreview:        e.scriptPreview,
		StartedAt:            e.startedAt,
		Running:              e.running,
		Stopping:             e.stopPending,
		StopError:            e.stopError,
		FinishedAt:           fin,
		ExitCode:             code,
		KilledReason:         e.killedReason,
		StdoutTail:           outTail,
		StderrTail:           errTail,
		OutputEncodingLossy:  !utf8.ValidString(outTail) || !utf8.ValidString(errTail),
		TranscriptFile:       e.transcriptFile,
		TranscriptIncomplete: e.transcriptIncomplete,
	}
}

func (e *bgProcessEntry) kill(reason string) (bool, error) {
	e.mu.Lock()
	if !e.running {
		e.mu.Unlock()
		return false, nil
	}
	if e.killedReason == "" && reason != "" {
		e.killedReason = reason
	}
	proc := e.proc
	e.mu.Unlock()
	if proc != nil && proc.Kill != nil {
		err := proc.Kill()
		e.mu.Lock()
		if err != nil {
			e.stopError = err.Error()
		} else if !e.stopPending {
			e.stopError = ""
		}
		e.mu.Unlock()
		return true, err
	}
	return true, nil
}

func (e *bgProcessEntry) markStopPending(reason, errMsg string) {
	e.mu.Lock()
	if e.running {
		e.stopPending = true
		if e.killedReason == "" && reason != "" {
			e.killedReason = reason
		}
		if errMsg != "" {
			e.stopError = errMsg
		}
	}
	e.mu.Unlock()
}

func (e *bgProcessEntry) setStopError(errMsg string) {
	e.mu.Lock()
	if e.running {
		e.stopError = errMsg
	}
	e.mu.Unlock()
}

func (e *bgProcessEntry) stopState() (running bool, pending bool, reason string, errMsg string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.running, e.stopPending, e.killedReason, e.stopError
}

// Runner executes /shell PowerShell scripts in an isolated standard user account,
// enforces mandatory fail-closed full-text transcripts, and manages Job Object cleanup.
type Runner struct {
	mu                sync.RWMutex
	cfg               config.ShellConfig
	backend           Backend
	transcripts       *TranscriptStore
	transferOps       map[*transferOp]bool
	disabled          bool // false = admitting (default for standalone Runner), true = gate closed
	restartPaused     bool // true while a gateway self-restart is pending; preserves approval state in disabled
	epoch             uint64
	pendingLaunches   map[string]*launchReservation
	submissions       map[string]*submission // admitted keys for this runner lifetime
	activeExecs       map[string]*activeExecHandle
	jobs              map[string]*JobRecord
	jobOrder          []string
	bgProcs           map[string]*bgProcessEntry
	bgOrder           []string
	retryInterval     time.Duration
	killAllTimeout    time.Duration
	retryRunning      bool
	retryWakeCh       chan struct{}
	shutdownOnce      sync.Once
	shutdownCh        chan struct{}
	onChange          func()
	onRecovery        func(jobID string)
	backendFailed     bool // local status only, never a gate or admission decision
	workDirStatus     WorkDirStatus
	workDirBlocked    bool
	onWorkDirAudit    func(WorkDirAudit, ExecMeta)
	transfers         *transferManager
	protectedStateDir string
}

// NewRunner initializes the /shell runner with mandatory transcript storage.
func NewRunner(cfg config.ShellConfig, transcriptDir string, backend Backend) (*Runner, error) {
	if backend == nil {
		backend = NewDefaultBackend("")
	}
	var store *TranscriptStore
	if transcriptDir != "" {
		var err error
		store, err = OpenTranscriptStore(transcriptDir)
		if err != nil {
			return nil, err
		}
		store.PruneOld(cfg.EffectiveTranscriptRetentionDays())
	}
	return &Runner{
		cfg:             cfg,
		backend:         backend,
		transcripts:     store,
		pendingLaunches: make(map[string]*launchReservation),
		submissions:     make(map[string]*submission),
		activeExecs:     make(map[string]*activeExecHandle),
		jobs:            make(map[string]*JobRecord),
		bgProcs:         make(map[string]*bgProcessEntry),
		retryInterval:   defaultRetryInterval,
		killAllTimeout:  defaultKillAllTimeout,
		retryWakeCh:     make(chan struct{}, 1),
		shutdownCh:      make(chan struct{}),
		transfers:       newTransferManager(),
	}, nil
}

// SetHooks configures callbacks notified when background termination retries change state or complete recovery.
func (r *Runner) SetHooks(onChange func(), onRecovery func(jobID string)) {
	r.mu.Lock()
	r.onChange = onChange
	r.onRecovery = onRecovery
	r.mu.Unlock()
}

// SetRetryInterval overrides the background termination retry cadence (primarily for tests).
func (r *Runner) SetRetryInterval(d time.Duration) {
	r.mu.Lock()
	r.retryInterval = d
	r.mu.Unlock()
}

// SetKillAllTimeout overrides the default wait budget for DisableAndKillAll / KillAll (primarily for tests).
func (r *Runner) SetKillAllTimeout(d time.Duration) {
	r.mu.Lock()
	r.killAllTimeout = d
	r.mu.Unlock()
}

func (r *Runner) effectiveRetryInterval() time.Duration {
	r.mu.RLock()
	d := r.retryInterval
	r.mu.RUnlock()
	if d <= 0 {
		return defaultRetryInterval
	}
	return d
}

func (r *Runner) effectiveKillAllTimeout() time.Duration {
	r.mu.RLock()
	d := r.killAllTimeout
	r.mu.RUnlock()
	if d <= 0 {
		return defaultKillAllTimeout
	}
	return d
}

func (r *Runner) notifyChange() {
	r.mu.RLock()
	fn := r.onChange
	r.mu.RUnlock()
	if fn != nil {
		fn()
	}
}

func (r *Runner) notifyRecovery(jobID string) {
	r.mu.RLock()
	fn := r.onRecovery
	r.mu.RUnlock()
	if fn != nil {
		fn(jobID)
	}
}

func (r *Runner) shutdownChan() <-chan struct{} {
	r.mu.RLock()
	ch := r.shutdownCh
	r.mu.RUnlock()
	return ch
}

// SetAdmitting synchronizes the runner's atomic admission gate with the gateway approval gate.
// Enabling admission is refused while any previous stop/emergency-stop remains unconfirmed.
func (r *Runner) SetAdmitting(enabled bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.setAdmittingLocked(enabled)
}

func (r *Runner) AdmissionEpoch() uint64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.epoch
}

func (r *Runner) SetAdmittingIfCurrent(epoch uint64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.epoch != epoch {
		return rejectWorkDir("admission", "admission_changed", unavailableWorkDir, true, nil).apiError()
	}
	return r.setAdmittingLocked(true)
}

func (r *Runner) setAdmittingLocked(enabled bool) error {
	if enabled {
		if r.transcripts != nil {
			if err := r.transcripts.writeFailure(); err != nil {
				return transcriptFailure("Transcript storage is disabled.", err)
			}
		}
		if r.workDirBlocked {
			return rejectWorkDir("admission", "root_requires_verification", unavailableWorkDir, true, nil).apiError()
		}
		if r.unconfirmedCountLocked() > 0 || (r.disabled && len(r.transferOps) > 0) {
			return httputil.NewError(
				http.StatusConflict,
				"shell_recovery_in_progress",
				"Cannot enable /shell while previous stopped processes have not yet been confirmed terminated.",
			)
		}
		r.disabled = false
		return nil
	}
	r.disabled = true
	r.epoch++
	r.cancelTransfersLocked()
	return nil
}

// Close terminates all tracked processes and stops any background termination retry loops.
func (r *Runner) Close() KillAllResult {
	res := r.DisableAndKillAll("gateway_shutdown", r.effectiveKillAllTimeout())
	r.mu.Lock()
	if r.shutdownCh == nil {
		r.shutdownCh = make(chan struct{})
	}
	ch := r.shutdownCh
	r.mu.Unlock()
	r.shutdownOnce.Do(func() {
		close(ch)
	})

	return res
}

// Config returns a copy of the active ShellConfig.
func (r *Runner) Config() config.ShellConfig {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cfg
}

// UpdateConfig hot-updates the ShellConfig from the local Admin UI (never from /manage).
func (r *Runner) UpdateConfig(cfg config.ShellConfig) error { return r.SaveConfig(cfg, nil) }

// SaveConfig checks quiescence and persists the change under the launch lock.
func (r *Runner) SaveConfig(cfg config.ShellConfig, persist func() error) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	r.mu.Lock()
	prevCfg := r.cfg
	changed := prevCfg != cfg
	if changed && (len(r.pendingLaunches) > 0 || len(r.activeExecs) > 0 || r.runningBgCountLocked() > 0 || r.unconfirmedCountLocked() > 0 || len(r.transferOps) > 0 || r.restartPaused) {
		r.mu.Unlock()
		return httputil.NewError(http.StatusConflict, "shell_busy", "Disable /shell and wait for jobs and file transfers to stop before changing settings.")
	}
	if persist != nil {
		if err := persist(); err != nil {
			r.mu.Unlock()
			return err
		}
	}
	var old map[string]*uploadSession
	if changed {
		old = r.snapshotUploads()
		r.cfg = cfg
		r.disabled = true
		r.epoch++
		r.workDirStatus = WorkDirStatus{}
		r.backendFailed = false
		r.workDirBlocked = false
	}
	r.mu.Unlock()
	r.cleanUploads(old)
	if r.transcripts != nil {
		r.transcripts.PruneOld(cfg.EffectiveTranscriptRetentionDays())
	}
	return nil
}

// IsConfigured reports whether /shell is opted in and has basic required fields populated.
func (r *Runner) IsConfigured() bool {
	cfg := r.Config()
	return cfg.Enabled && strings.TrimSpace(cfg.RunAsUser) != "" && strings.TrimSpace(cfg.WorkingDir) != ""
}

// HasCredentials reports whether a password is stored for the configured credential target.
func (r *Runner) HasCredentials() (bool, string) {
	cfg := r.Config()
	return r.backend.HasCredentials(cfg.EffectiveCredentialTarget())
}

// SaveCredentials stores the dedicated standard user password in Windows Credential Manager.
func (r *Runner) SaveCredentials(username, password string) error {
	cfg := r.Config()
	if strings.TrimSpace(username) == "" {
		username = cfg.RunAsUser
	}
	return r.backend.SaveCredentials(cfg.EffectiveCredentialTarget(), username, password)
}

// DeleteCredentials removes the stored shell user password from Windows Credential Manager.
func (r *Runner) DeleteCredentials() error {
	cfg := r.Config()
	return r.backend.DeleteCredentials(cfg.EffectiveCredentialTarget())
}

// Keep verification and launch diagnostics local, without retaining OS errors
// or letting an old admission epoch overwrite a newer result.
func (r *Runner) setBackendFailed(epoch uint64, failed bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if epoch == r.epoch {
		r.backendFailed = failed
	}
}

func (r *Runner) verifyBackend(cfg config.ShellConfig, epoch uint64) UserCheckResult {
	check := r.backend.VerifyStandardUser(cfg)
	r.setBackendFailed(epoch, !check.OK && (check.WorkDir == nil || check.WorkDir.Failure == nil))
	return check
}

// VerifyStandardUser runs OS-level checks ensuring run_as_user is a distinct non-admin standard account.
func (r *Runner) VerifyStandardUser() UserCheckResult {
	r.mu.RLock()
	cfg, epoch := r.cfg, r.epoch
	r.mu.RUnlock()
	res := r.verifyBackend(cfg, epoch)
	defer r.notifyChange()
	if res.WorkDir != nil {
		r.mu.Lock()
		if epoch == r.epoch {
			r.workDirStatus = *res.WorkDir
			if res.WorkDir.Failure != nil {
				r.blockWorkDirLocked(nil)
			} else if res.OK {
				r.workDirBlocked = false
			}
		}
		r.mu.Unlock()
		if res.WorkDir.Failure != nil {
			r.auditWorkDir(WorkDirAudit{Policy: res.WorkDir.Policy, Mode: "local_setup", Failure: res.WorkDir.Failure},
				ExecMeta{CallerLabel: "local", ApproverLabel: "local"})
		}
	}
	return res
}

// Transcripts exposes the fail-closed transcript store for local Admin UI viewing.
func (r *Runner) Transcripts() *TranscriptStore { return r.transcripts }

// ActiveCounts returns the foreground slots in use and the running background process count.
func (r *Runner) ActiveCounts() (execs int, bgRunning int) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	execs = r.activeExecCountLocked()
	bgRunning = r.runningBgCountLocked()
	return execs, bgRunning
}

// StatusSnapshot returns detailed active, starting, and unconfirmed-stop tracking counts and IDs.
func (r *Runner) StatusSnapshot() StopTrackingStatus {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.statusSnapshotLocked()
}

// BeginRestartDrain atomically pauses new /shell launch admissions (without altering the
// operator approval state in r.disabled) and returns a consistent snapshot of active work.
func (r *Runner) BeginRestartDrain() StopTrackingStatus {
	r.mu.Lock()
	r.restartPaused = true
	st := r.statusSnapshotLocked()
	r.mu.Unlock()
	return st
}

// EndRestartDrain reopens /shell launch admission after a rejected or failed restart attempt,
// preserving the existing operator approval state.
func (r *Runner) EndRestartDrain() {
	r.mu.Lock()
	r.restartPaused = false
	r.mu.Unlock()
}

func (r *Runner) statusSnapshotLocked() StopTrackingStatus {

	unconfirmedSet := make(map[string]struct{})
	lastErr := ""
	bgRunning := 0

	for id, h := range r.activeExecs {
		pending, _, errMsg := h.stopState()
		if pending {
			unconfirmedSet[id] = struct{}{}
			if errMsg != "" && lastErr == "" {
				lastErr = errMsg
			}
		}
	}
	for id, bg := range r.bgProcs {
		running, pending, _, errMsg := bg.stopState()
		if running {
			bgRunning++
			if pending {
				unconfirmedSet[id] = struct{}{}
				if errMsg != "" && lastErr == "" {
					lastErr = errMsg
				}
			}
		}
	}
	for id, res := range r.pendingLaunches {
		if canceled, _ := res.aborted(); canceled || res.cleanupErr != nil {
			unconfirmedSet[id] = struct{}{}
			if lastErr == "" {
				lastErr = "in-flight launch cancellation settling"
				if res.cleanupErr != nil {
					lastErr = res.cleanupErr.Error()
				}
			}
		}
	}

	ids := make([]string, 0, len(unconfirmedSet))
	for id := range unconfirmedSet {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	return StopTrackingStatus{
		ActiveTransfers:      len(r.transferOps),
		ActiveExecCount:      r.activeExecCountLocked(),
		BackgroundCount:      bgRunning,
		StartingCount:        len(r.pendingLaunches),
		BackendFailed:        r.backendFailed,
		UnconfirmedStopCount: len(ids),
		RemainingJobIDs:      ids,
		TerminationRetrying:  len(ids) > 0,
		LastStopError:        lastErr,
	}
}

func (r *Runner) activeExecCountLocked() int {
	n := 0
	for id := range r.activeExecs {
		if rec := r.jobs[id]; rec != nil && rec.FinishedAt == nil {
			n++
		}
	}
	return n
}

func (r *Runner) runningBgCountLocked() int {
	n := 0
	for _, p := range r.bgProcs {
		p.mu.Lock()
		if p.running {
			n++
		}
		p.mu.Unlock()
	}
	return n
}

func (r *Runner) pendingBgCountLocked() int {
	n := 0
	for _, res := range r.pendingLaunches {
		if res.mode == "background" {
			n++
		}
	}
	return n
}

func (r *Runner) unconfirmedCountLocked() int {
	seen := make(map[string]struct{})
	for id, h := range r.activeExecs {
		if pending, _, _ := h.stopState(); pending {
			seen[id] = struct{}{}
		}
	}
	for id, bg := range r.bgProcs {
		if running, pending, _, _ := bg.stopState(); running && pending {
			seen[id] = struct{}{}
		}
	}
	for id, res := range r.pendingLaunches {
		if canceled, _ := res.aborted(); canceled || res.cleanupErr != nil {
			seen[id] = struct{}{}
		}
	}
	return len(seen)
}

// replayLocked looks up an admitted submission while r.mu is held.
func (r *Runner) replayLocked(key string, identity submissionIdentity) (job JobRecord, err error) {
	previous := r.submissions[key]
	if previous == nil {
		return JobRecord{}, nil
	}
	if previous.identity != identity {
		return JobRecord{}, httputil.NewError(http.StatusConflict, "idempotency_conflict", "The key is already bound to another caller or request.")
	}
	if !previous.accepted {
		return JobRecord{}, httputil.NewError(http.StatusConflict, "idempotency_in_progress", "The job is being registered. Retry with the same key.")
	}
	if rec := r.jobs[previous.jobID]; rec != nil {
		job = *rec
		job.Replayed = true
		return job, nil
	}
	return JobRecord{}, httputil.NewError(http.StatusGone, "idempotency_result_expired", "The job result is no longer retained.")
}

// reserveLaunch claims the key and a capacity slot together, before transcript or backend work.
func (r *Runner) reserveLaunch(parentCtx context.Context, key string, identity submissionIdentity, mode string, epoch uint64) (*launchReservation, JobRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if job, err := r.replayLocked(key, identity); job.Replayed || err != nil {
		return nil, job, err
	}
	if r.restartPaused {
		return nil, JobRecord{}, httputil.NewError(
			http.StatusConflict,
			"restart_in_progress",
			"A gateway restart is in progress; new /shell executions are refused.",
		)
	}
	if r.workDirBlocked {
		return nil, JobRecord{}, rejectWorkDir("admission", "root_requires_verification", unavailableWorkDir, true, nil).apiError()
	}
	if r.disabled || r.epoch != epoch {
		return nil, JobRecord{}, httputil.NewError(
			http.StatusServiceUnavailable,
			"shell_disabled",
			"/shell is OFF. Request approval via POST /shell/request and approve from iPhone (approve:shell) or the local PC.",
		)
	}
	if r.unconfirmedCountLocked() > 0 {
		return nil, JobRecord{}, httputil.NewError(
			http.StatusConflict,
			"shell_recovery_in_progress",
			"Previous /shell stop has not yet confirmed termination of all processes.",
		)
	}
	if key != "" && len(r.submissions) >= maxSubmissionKeys {
		return nil, JobRecord{}, httputil.NewError(http.StatusTooManyRequests, "idempotency_capacity", "Idempotency key capacity reached. Existing keys remain protected.")
	}
	pendingBg := r.pendingBgCountLocked()
	if mode == "background" {
		maxBg := r.cfg.EffectiveMaxBackgroundProcesses()
		if r.runningBgCountLocked()+pendingBg >= maxBg {
			return nil, JobRecord{}, httputil.NewError(
				http.StatusTooManyRequests,
				"max_background_processes",
				fmt.Sprintf("Maximum %d background processes already running.", maxBg),
			)
		}
	} else if r.activeExecCountLocked() > 0 || len(r.pendingLaunches) > pendingBg {
		return nil, JobRecord{}, httputil.NewError(http.StatusTooManyRequests, "shell_busy", "Another /shell command is currently running.")
	}

	id, err := newShellUUID()
	if err != nil {
		return nil, JobRecord{}, httputil.NewError(http.StatusInternalServerError, "internal_error", "failed to generate exec id")
	}
	ctx, cancel := context.WithCancel(parentCtx)
	res := &launchReservation{
		id:        id,
		mode:      mode,
		epoch:     r.epoch,
		ctx:       ctx,
		cancel:    cancel,
		settledCh: make(chan struct{}),
	}
	if r.pendingLaunches == nil {
		r.pendingLaunches = make(map[string]*launchReservation)
	}
	r.pendingLaunches[id] = res
	if key != "" {
		r.submissions[key] = &submission{identity: identity, jobID: id}
	}
	return res, JobRecord{}, nil
}

// Exec executes a PowerShell script (synchronous, async, or background daemon mode).
func (r *Runner) Exec(ctx context.Context, req ExecRequest, meta ExecMeta) (job JobRecord, execErr error) {
	r.mu.RLock()
	cfg, epoch := r.cfg, r.epoch
	r.mu.RUnlock()
	if meta.AdmissionEpoch != nil && *meta.AdmissionEpoch != epoch {
		return JobRecord{}, httputil.NewError(http.StatusServiceUnavailable, "shell_disabled", "Shell approval changed during the request.")
	}
	mode := "exec"
	if req.Background {
		mode = "background"
	} else if req.Async {
		mode = "async"
	}
	parts, err := splitWorkDir(req.WorkingDir)
	if err != nil {
		failure := rejectWorkDir("request_path", "invalid_component", invalidWorkDir, false, nil)
		r.auditWorkDir(WorkDirAudit{Policy: cfg.EffectiveWorkDirPolicy(), Mode: mode, Failure: failure.failure()}, meta)
		return JobRecord{}, failure.apiError()
	}
	req.WorkingDir = strings.Join(parts, "/")
	req.Label = strings.TrimSpace(req.Label)
	if len(req.Label) > maxTranscriptLabelBytes {
		return JobRecord{}, httputil.NewError(http.StatusRequestEntityTooLarge, "label_too_large", fmt.Sprintf("label exceeds %d bytes.", maxTranscriptLabelBytes))
	}
	if req.Background {
		req.Async = false
		req.TimeoutSeconds = 0
	} else {
		if req.TimeoutSeconds <= 0 {
			req.TimeoutSeconds = cfg.EffectiveCommandTimeoutSeconds()
		}
		req.TimeoutSeconds = min(req.TimeoutSeconds, 600)
	}
	var identity submissionIdentity
	if meta.IdempotencyKey != "" {
		payload, err := json.Marshal(req)
		if err != nil {
			return JobRecord{}, err
		}
		identity = submissionIdentity{
			principalID:   meta.PrincipalID,
			tailscaleUser: strings.ToLower(meta.TailscaleUser),
			fingerprint:   sha256.Sum256(payload),
		}
		r.mu.RLock()
		replay, err := r.replayLocked(meta.IdempotencyKey, identity)
		r.mu.RUnlock()
		if replay.Replayed || err != nil {
			return replay, err
		}
	}
	if !cfg.Enabled {
		return JobRecord{}, httputil.NewError(http.StatusServiceUnavailable, "shell_not_configured", "/shell is disabled in gateway configuration.")
	}
	if strings.TrimSpace(cfg.RunAsUser) == "" || strings.TrimSpace(cfg.WorkingDir) == "" {
		return JobRecord{}, httputil.NewError(http.StatusServiceUnavailable, "shell_not_configured", "Configure shell.run_as_user and shell.working_dir from the local Admin UI first.")
	}
	if r.transcripts == nil {
		return JobRecord{}, httputil.NewError(http.StatusInternalServerError, "transcript_unavailable", "Transcript store is not initialized; refusing to execute.")
	}
	if strings.TrimSpace(req.Script) == "" {
		return JobRecord{}, httputil.NewError(http.StatusBadRequest, "invalid_input", "script is required.")
	}
	if len(req.Script) > cfg.EffectiveMaxScriptBytes() {
		return JobRecord{}, httputil.NewError(http.StatusRequestEntityTooLarge, "script_too_large", fmt.Sprintf("script exceeds %d bytes.", cfg.EffectiveMaxScriptBytes()))
	}
	workDir := filepath.Join(cfg.WorkingDir, filepath.FromSlash(req.WorkingDir))
	if len(workDir) > maxTranscriptWorkDirBytes {
		failure := rejectWorkDir("request_path", "path_too_long", invalidWorkDir, false, nil)
		r.auditWorkDir(WorkDirAudit{Policy: cfg.EffectiveWorkDirPolicy(), Mode: mode, Failure: failure.failure()}, meta)
		return JobRecord{}, failure.apiError()
	}

	if ctx == nil {
		ctx = context.Background()
	}
	launchParent := ctx
	if req.Async || req.Background {
		launchParent = context.Background()
	}
	res, replay, err := r.reserveLaunch(launchParent, meta.IdempotencyKey, identity, mode, epoch)
	if res == nil {
		return replay, err
	}
	r.notifyChange()
	defer func() {
		if execErr != nil {
			r.mu.Lock()
			if sub := r.submissions[meta.IdempotencyKey]; sub != nil && sub.jobID == res.id && !sub.accepted {
				delete(r.submissions, meta.IdempotencyKey)
			}
			if res.cleanupErr == nil {
				delete(r.pendingLaunches, res.id)
				res.settle()
			}
			r.mu.Unlock()
			r.notifyChange()
		}
	}()

	if req.Background {
		return r.startBackground(cfg, req, meta, workDir, res)
	}

	now := time.Now().UTC()
	// Fail-closed mandatory pre-execution transcript record!
	transcript, err := r.writeTranscriptStart(TranscriptEntry{
		Timestamp:         now.Format(time.RFC3339Nano),
		ExecID:            res.id,
		Mode:              "exec",
		Label:             req.Label,
		ApprovalRequestID: meta.ApprovalRequestID,
		ApproverLabel:     meta.ApproverLabel,
		CallerLabel:       meta.CallerLabel,
		PrincipalID:       meta.PrincipalID,
		TailscaleUser:     meta.TailscaleUser,
		RunAsUser:         cfg.RunAsUser,
		WorkingDir:        workDir,
		Script:            req.Script,
	})
	if err != nil {
		return JobRecord{}, transcriptFailure("Failed to write pre-execution transcript. Command was refused.", err)
	}

	rec := &JobRecord{
		ID:                res.id,
		Mode:              "exec",
		Label:             req.Label,
		Status:            "running",
		RunAsUser:         cfg.RunAsUser,
		WorkingDir:        workDir,
		StartedAt:         now,
		TranscriptFile:    transcript.file,
		ApprovalRequestID: meta.ApprovalRequestID,
	}
	doneCh := make(chan struct{})
	handle := &activeExecHandle{id: res.id, doneCh: doneCh}

	r.mu.Lock()
	aborted, abortReason := res.aborted()
	stale := aborted || r.disabled || r.epoch != res.epoch
	if !stale {
		r.activeExecs[res.id] = handle
		r.publishJobLocked(rec, meta.IdempotencyKey)
	}
	initialRec := *rec
	r.mu.Unlock()

	if stale {
		if abortReason == "" {
			abortReason = "emergency_stop"
		}
		fin := time.Now().UTC()
		transcriptErr := finishTranscript(transcript, TranscriptEntry{
			Timestamp:         fin.Format(time.RFC3339Nano),
			ExecID:            res.id,
			Mode:              "exec",
			Label:             rec.Label,
			ApprovalRequestID: meta.ApprovalRequestID,
			ApproverLabel:     meta.ApproverLabel,
			CallerLabel:       meta.CallerLabel,
			PrincipalID:       meta.PrincipalID,
			TailscaleUser:     meta.TailscaleUser,
			RunAsUser:         cfg.RunAsUser,
			WorkingDir:        workDir,
			DurationMS:        fin.Sub(now).Milliseconds(),
			KilledReason:      abortReason,
			Error:             "canceled before launch",
		})
		if transcriptErr != nil {
			return JobRecord{}, transcriptErr
		}
		return JobRecord{}, httputil.NewError(http.StatusServiceUnavailable, "shell_disabled", "/shell was disabled before command launch.")
	}

	runOne := func(runCtx context.Context) (JobRecord, error) {
		return r.executeStarted(runCtx, cfg, req, meta, workDir, time.Duration(req.TimeoutSeconds)*time.Second, rec, handle, res, transcript)
	}

	if req.Async {
		go runOne(context.Background())
		return initialRec, nil
	}
	return runOne(ctx)
}

func (r *Runner) startPowerShell(res *launchReservation, cfg config.ShellConfig, req ExecRequest, workDir string) (*StartedProcess, error) {
	proc, err := r.backend.StartPowerShell(res.ctx, cfg, LaunchDirectory{Relative: req.WorkingDir, Display: workDir}, req.Script)
	// Cancellations and directory policy rejections are not backend failures.
	var wdErr *workDirError
	if res.ctx.Err() == nil && !errors.As(err, &wdErr) {
		r.setBackendFailed(res.epoch, err != nil)
	}
	if err != nil && proc != nil {
		// Keep the reservation visible to disable, restart and admission
		// until Close confirms exit, even after the launch error is returned.
		r.mu.Lock()
		res.cleanupErr = err
		r.mu.Unlock()
		go r.retryFailedLaunch(res, proc)
	}
	return proc, err
}

func (r *Runner) retryFailedLaunch(res *launchReservation, proc *StartedProcess) {
	_, err := r.closeProcWithRetry(res.id, proc, func(msg string) {
		r.mu.Lock()
		res.cleanupErr = errors.New(msg)
		r.mu.Unlock()
	})
	if err != nil {
		return // runner shutdown with termination still unconfirmed
	}
	r.mu.Lock()
	delete(r.pendingLaunches, res.id)
	r.mu.Unlock()
	res.settle()
	r.notifyRecovery(res.id)
	r.notifyChange()
}

func (r *Runner) executeStarted(
	parentCtx context.Context,
	cfg config.ShellConfig,
	req ExecRequest,
	meta ExecMeta,
	workDir string,
	timeout time.Duration,
	rec *JobRecord,
	handle *activeExecHandle,
	res *launchReservation,
	transcript *executionTranscript,
) (JobRecord, error) {
	start := rec.StartedAt
	proc, err := r.startPowerShell(res, cfg, req, workDir)
	if err != nil {
		aborted, abortReason := res.aborted()
		if !aborted {
			abortReason = handle.reason()
		}
		fin := time.Now().UTC()
		status := "failed"
		if aborted || abortReason != "" {
			status = "killed"
		}
		job := r.jobSnapshot(rec)
		job.Status = status
		job.FinishedAt = &fin
		job.DurationMS = fin.Sub(start).Milliseconds()
		job.KilledReason = abortReason
		job.Error = err.Error()
		job.TerminationUnconfirmed = proc != nil
		var workDirAPIError error
		if status == "failed" {
			workDirAPIError = r.recordWorkDirLaunchFailure(cfg, res, meta, err)
		}
		finishErr := writeJobFinish(transcript, &job, meta, nil)
		r.mu.Lock()
		*rec = job
		if proc == nil {
			delete(r.pendingLaunches, res.id)
			res.settle()
		}
		r.finishExecTrackingLocked(handle)
		r.mu.Unlock()
		r.notifyChange()
		if workDirAPIError != nil {
			if finishErr == nil {
				finishErr = workDirAPIError
			}
		}
		return job, finishErr
	}

	// Atomically promote from pendingLaunches into an armed activeExecs entry under r.mu.
	r.mu.Lock()
	rec.PID = proc.PID
	aborted, abortReason := res.aborted()
	stale := aborted || r.disabled || r.epoch != res.epoch
	if cur, ok := r.pendingLaunches[res.id]; ok && cur == res {
		delete(r.pendingLaunches, res.id)
	}
	r.mu.Unlock()

	if attachErr := handle.attachKill(func() error {
		if proc.Kill != nil {
			return proc.Kill()
		}
		return nil
	}); attachErr != nil {
		handle.markStopPending(handle.reason(), attachErr.Error())
		r.ensureRetryLoop()
	}
	if stale {
		if abortReason == "" {
			abortReason = "emergency_stop"
		}
		if _, kErr := handle.kill(abortReason); kErr != nil {
			handle.markStopPending(abortReason, kErr.Error())
			r.ensureRetryLoop()
		}
	}
	// Signal settlement AFTER killFn is attached and any concurrent disable cancellation has killed proc!
	res.settle()
	r.notifyChange()

	runCtx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()

	// Watchdog kills the entire Job Object on timeout or caller disconnect.
	doneWatch := make(chan struct{})
	watchStopped := make(chan struct{})
	go func() {
		defer close(watchStopped)
		select {
		case <-runCtx.Done():
			reason := "client_disconnected"
			if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
				reason = "command_timeout"
			}
			if _, kErr := handle.kill(reason); kErr != nil {
				handle.markStopPending(reason, kErr.Error())
				r.ensureRetryLoop()
			}
		case <-doneWatch:
		}
	}()

	maxOut := cfg.EffectiveMaxOutputBytes()
	outputCtx, cancelOutput := context.WithCancel(context.Background())
	defer cancelOutput()
	stdout, stderr := newOutputPreview(maxOut, false), newOutputPreview(maxOut, false)
	r.mu.Lock()
	handle.stdout, handle.stderr = stdout, stderr
	r.mu.Unlock()
	waitOutput := transcript.capture(outputCtx, proc, stdout, stderr, func() {
		if _, err := handle.kill("transcript_failure"); err != nil {
			handle.markStopPending("transcript_failure", err.Error())
			r.ensureRetryLoop()
		}
	})
	exitCode, waitErr := proc.Wait()

	// Foreground descendants may run only while the root is alive. Confirm that
	// the Job Object is empty while draining any output already in the pipes.
	// A retained writer must not prevent the foreground slot from being released.
	finalizeCtx, endFinalization := context.WithTimeout(context.Background(), outputDrainTimeout)
	defer endFinalization()
	stopDrainTimer := context.AfterFunc(finalizeCtx, cancelOutput)
	defer stopDrainTimer()
	wasPendingBeforeClose, _, _ := handle.stopState()
	type confirmation struct {
		recovered bool
		err       error
	}
	confirmed := make(chan confirmation, 1)
	go func() {
		recovered, err := r.closeProcWithRetry(res.id, proc, func(errMsg string) {
			handle.markStopPending("", errMsg)
		})
		confirmed <- confirmation{recovered: recovered, err: err}
	}()
	stdoutErr, stderrErr := waitOutput()
	var result confirmation
	confirmationPending := false
	select {
	case result = <-confirmed:
	case <-finalizeCtx.Done():
		select {
		case result = <-confirmed:
		default:
			confirmationPending = true
		}
	}
	waitErr = errors.Join(waitErr, proc.waitForStdin(finalizeCtx))

	close(doneWatch)
	select {
	case <-watchStopped:
	case <-finalizeCtx.Done():
	}
	// The watchdog may see both channels ready and skip recording the outcome.
	runErr := runCtx.Err()

	outputErr := errors.Join(stdoutErr, stderrErr)
	outStr, outTrunc, outSHA := stdout.Snapshot()
	errStr, errTrunc, errSHA := stderr.Snapshot()
	if proc.Stdout == nil || stdoutErr != nil {
		outSHA = ""
	}
	if proc.Stderr == nil || stderrErr != nil {
		errSHA = ""
	}

	fin := time.Now().UTC()
	durMS := fin.Sub(start).Milliseconds()
	killedReason := handle.reason()
	timedOut := killedReason == "command_timeout" || errors.Is(runErr, context.DeadlineExceeded)
	if timedOut {
		killedReason = "command_timeout"
	} else if killedReason == "" && runErr != nil {
		killedReason = "client_disconnected"
	}
	status := "completed"
	errMsg := ""
	unconfirmed := confirmationPending || result.err != nil
	if unconfirmed {
		status = "failed"
		_, _, errMsg = handle.stopState()
		if errMsg == "" {
			errMsg = "Job Object termination confirmation timed out"
		}
		handle.markStopPending("", errMsg)
	} else if timedOut {
		status = "timed_out"
	} else if killedReason != "" {
		status = "killed"
	} else if waitErr != nil {
		status = "failed"
	} else if exitCode != 0 {
		status = "failed"
	}
	if waitErr != nil && errMsg == "" {
		errMsg = waitErr.Error()
	}
	codeCopy := exitCode

	job := r.jobSnapshot(rec)
	job.Status = status
	job.FinishedAt = &fin
	job.DurationMS = durMS
	job.ExitCode = &codeCopy
	job.TimedOut = timedOut
	job.KilledReason = killedReason
	job.Stdout = outStr
	job.StdoutBytes = stdout.TotalBytes()
	job.StdoutTruncated = outTrunc
	job.StdoutSHA256 = outSHA
	job.Stderr = errStr
	job.StderrBytes = stderr.TotalBytes()
	job.StderrTruncated = errTrunc
	job.StderrSHA256 = errSHA
	job.OutputIncomplete = stdoutErr != nil || stderrErr != nil || unconfirmed
	job.TerminationUnconfirmed = unconfirmed
	job.Error = errMsg
	transcriptErr := writeJobFinish(transcript, &job, meta, outputErr)

	r.mu.Lock()
	*rec = job
	if !unconfirmed {
		r.finishExecTrackingLocked(handle)
	}
	r.mu.Unlock()

	if confirmationPending {
		go func() {
			if result := <-confirmed; result.err == nil {
				r.mu.Lock()
				r.finishExecTrackingLocked(handle)
				r.mu.Unlock()
				r.notifyRecovery(res.id)
				r.notifyChange()
			}
		}()
	} else if !unconfirmed && (wasPendingBeforeClose || result.recovered) {
		r.notifyRecovery(res.id)
		r.notifyChange()
	}
	if unconfirmed {
		r.notifyChange()
	}
	return job, transcriptErr
}

func (r *Runner) writeTranscriptStart(entry TranscriptEntry) (*executionTranscript, error) {
	tr, err := r.transcripts.WriteStart(entry)
	if err != nil && r.transcripts.writeFailure() != nil {
		_ = r.SetAdmitting(false)
	}
	return tr, err
}

func transcriptFailure(message string, err error) error {
	return fmt.Errorf("%w: %w", httputil.NewError(http.StatusInternalServerError, "transcript_unavailable", message), err)
}

func finishTranscript(transcript *executionTranscript, entry TranscriptEntry) error {
	streamErr, recordErr := transcript.WriteFinish(entry)
	return transcriptResultError(streamErr, recordErr)
}

func transcriptResultError(outputErr, recordErr error) error {
	if outputErr != nil {
		outputErr = transcriptFailure("Failed to capture full transcript output.", outputErr)
	}
	if recordErr != nil {
		recordErr = transcriptFailure("Failed to write finish transcript.", recordErr)
	}
	return errors.Join(recordErr, outputErr)
}

func (r *Runner) finishExecTrackingLocked(handle *activeExecHandle) {
	delete(r.activeExecs, handle.id)
	close(handle.doneCh)
}

func writeJobFinish(transcript *executionTranscript, job *JobRecord, meta ExecMeta, outputErr error) error {
	var outputError string
	if outputErr != nil {
		outputError = outputErr.Error()
		job.Status = "failed"
		if job.Error == "" {
			job.Error = outputError
		} else {
			job.Error += "\n" + outputError
		}
	}
	job.OutputEncodingLossy = !utf8.ValidString(job.Stdout) || !utf8.ValidString(job.Stderr)
	streamErr, recordErr := transcript.WriteFinish(TranscriptEntry{
		Status:                 job.Status,
		StdoutBytes:            job.StdoutBytes,
		StderrBytes:            job.StderrBytes,
		Timestamp:              job.FinishedAt.Format(time.RFC3339Nano),
		ExecID:                 job.ID,
		Mode:                   job.Mode,
		Label:                  job.Label,
		ApprovalRequestID:      meta.ApprovalRequestID,
		ApproverLabel:          meta.ApproverLabel,
		CallerLabel:            meta.CallerLabel,
		PrincipalID:            meta.PrincipalID,
		TailscaleUser:          meta.TailscaleUser,
		RunAsUser:              job.RunAsUser,
		WorkingDir:             job.WorkingDir,
		PID:                    job.PID,
		DurationMS:             job.DurationMS,
		ExitCode:               job.ExitCode,
		TimedOut:               job.TimedOut,
		KilledReason:           job.KilledReason,
		Stdout:                 job.Stdout,
		StdoutTruncated:        job.StdoutTruncated,
		StdoutSHA256:           job.StdoutSHA256,
		Stderr:                 job.Stderr,
		StderrTruncated:        job.StderrTruncated,
		StderrSHA256:           job.StderrSHA256,
		OutputIncomplete:       job.OutputIncomplete,
		OutputError:            outputError,
		OutputEncodingLossy:    job.OutputEncodingLossy,
		TerminationUnconfirmed: job.TerminationUnconfirmed,
		Error:                  job.Error,
	})
	if streamErr != nil {
		job.Status = "failed"
		job.OutputIncomplete = true
		if job.Error == "" {
			job.Error = streamErr.Error()
		}
	}
	if recordErr != nil {
		job.Status = "failed"
		job.TranscriptIncomplete = true
		job.Error = transcriptFinishError(job.Error)
	}
	return transcriptResultError(errors.Join(outputErr, streamErr), recordErr)
}

func (r *Runner) startBackground(cfg config.ShellConfig, req ExecRequest, meta ExecMeta, workDir string, res *launchReservation) (JobRecord, error) {
	now := time.Now().UTC()
	label := req.Label
	transcript, err := r.writeTranscriptStart(TranscriptEntry{
		Timestamp:         now.Format(time.RFC3339Nano),
		ExecID:            res.id,
		Mode:              "background",
		Label:             label,
		ApprovalRequestID: meta.ApprovalRequestID,
		ApproverLabel:     meta.ApproverLabel,
		CallerLabel:       meta.CallerLabel,
		PrincipalID:       meta.PrincipalID,
		TailscaleUser:     meta.TailscaleUser,
		RunAsUser:         cfg.RunAsUser,
		WorkingDir:        workDir,
		Script:            req.Script,
	})
	if err != nil {
		return JobRecord{}, transcriptFailure("Failed to write pre-execution transcript. Background launch was refused.", err)
	}

	if aborted, abortReason := res.aborted(); aborted {
		fin := time.Now().UTC()
		transcriptErr := finishTranscript(transcript, TranscriptEntry{
			Timestamp:         fin.Format(time.RFC3339Nano),
			ExecID:            res.id,
			Mode:              "background",
			Label:             label,
			ApprovalRequestID: meta.ApprovalRequestID,
			ApproverLabel:     meta.ApproverLabel,
			CallerLabel:       meta.CallerLabel,
			PrincipalID:       meta.PrincipalID,
			TailscaleUser:     meta.TailscaleUser,
			RunAsUser:         cfg.RunAsUser,
			WorkingDir:        workDir,
			DurationMS:        fin.Sub(now).Milliseconds(),
			KilledReason:      abortReason,
			Error:             "canceled before launch",
		})
		if transcriptErr != nil {
			return JobRecord{}, transcriptErr
		}
		return JobRecord{}, httputil.NewError(http.StatusServiceUnavailable, "shell_disabled", "/shell was disabled before background launch.")
	}

	proc, err := r.startPowerShell(res, cfg, req, workDir)
	if err != nil {
		aborted, abortReason := res.aborted()
		var workDirAPIError error
		if !aborted {
			workDirAPIError = r.recordWorkDirLaunchFailure(cfg, res, meta, err)
		}
		fin := time.Now().UTC()
		transcriptErr := finishTranscript(transcript, TranscriptEntry{
			Timestamp:              fin.Format(time.RFC3339Nano),
			ExecID:                 res.id,
			Mode:                   "background",
			Label:                  label,
			ApprovalRequestID:      meta.ApprovalRequestID,
			ApproverLabel:          meta.ApproverLabel,
			CallerLabel:            meta.CallerLabel,
			PrincipalID:            meta.PrincipalID,
			TailscaleUser:          meta.TailscaleUser,
			RunAsUser:              cfg.RunAsUser,
			WorkingDir:             workDir,
			DurationMS:             fin.Sub(now).Milliseconds(),
			KilledReason:           abortReason,
			Error:                  err.Error(),
			TerminationUnconfirmed: proc != nil,
		})
		if transcriptErr != nil {
			return JobRecord{}, transcriptErr
		}
		if aborted {
			return JobRecord{}, httputil.NewError(http.StatusServiceUnavailable, "shell_disabled", "/shell was disabled before background launch.")
		}
		if workDirAPIError != nil {
			return JobRecord{}, workDirAPIError
		}
		return JobRecord{}, httputil.NewError(http.StatusInternalServerError, "shell_launch_failed", err.Error())
	}

	entry := &bgProcessEntry{
		id:             res.id,
		label:          label,
		pid:            proc.PID,
		runAsUser:      cfg.RunAsUser,
		workingDir:     workDir,
		scriptPreview:  previewScript(req.Script, 120),
		startedAt:      now,
		running:        true,
		transcriptFile: transcript.file,
		stdout:         newOutputPreview(bgTailLimit, true),
		stderr:         newOutputPreview(bgTailLimit, true),
		proc:           proc,
		doneCh:         make(chan struct{}),
	}

	rec := &JobRecord{
		ID:                res.id,
		Mode:              "background",
		Label:             label,
		Status:            "running",
		RunAsUser:         cfg.RunAsUser,
		WorkingDir:        workDir,
		PID:               proc.PID,
		StartedAt:         now,
		TranscriptFile:    transcript.file,
		ApprovalRequestID: meta.ApprovalRequestID,
	}

	// Track even a canceled process so emergency stop can confirm its exit.
	// Only an accepted launch becomes eligible for idempotent replay.
	r.mu.Lock()
	aborted, abortReason := res.aborted()
	stale := aborted || r.disabled || r.epoch != res.epoch
	if stale {
		if abortReason == "" {
			abortReason = "emergency_stop"
		}
		entry.markStopPending(abortReason, "")
		rec.Status = "stopping"
	}
	r.bgProcs[entry.id] = entry
	r.bgOrder = append(r.bgOrder, entry.id)
	r.pruneBgLocked()
	if stale {
		r.storeJobLocked(rec)
	} else {
		r.publishJobLocked(rec, meta.IdempotencyKey)
	}
	initialRec := *rec
	res.background = entry
	delete(r.pendingLaunches, res.id)
	r.mu.Unlock()

	// Monitor background process lifetime and finalize transcript only after confirmed exit + Job Object close.
	go func() {
		defer close(entry.doneCh)

		outputCtx, cancelOutput := context.WithCancel(context.Background())
		defer cancelOutput()
		waitOutput := transcript.capture(outputCtx, proc, entry.stdout, entry.stderr, func() {
			if _, err := entry.kill("transcript_failure"); err != nil {
				entry.markStopPending("transcript_failure", err.Error())
				r.setJobStopping(entry.id, err.Error())
				r.ensureRetryLoop()
			}
		})
		exitCode, waitErr := proc.Wait()

		if waitErr == nil && proc.WaitDescendants != nil {
			waitErr = proc.WaitDescendants()
		}
		finalizeCtx, endFinalization := context.WithTimeout(context.Background(), outputDrainTimeout)
		defer endFinalization()
		stopDrainTimer := context.AfterFunc(finalizeCtx, cancelOutput)
		defer stopDrainTimer()
		_, wasPendingBeforeClose, _, _ := entry.stopState()
		recoveredFromClose, closeErr := r.closeProcWithRetry(res.id, proc, func(errMsg string) {
			entry.markStopPending("", errMsg)
		})
		wasRecovering := wasPendingBeforeClose || recoveredFromClose
		stdoutErr, stderrErr := waitOutput()
		waitErr = errors.Join(waitErr, proc.waitForStdin(finalizeCtx))
		outputErr := errors.Join(stdoutErr, stderrErr)

		fin := time.Now().UTC()
		durMS := fin.Sub(now).Milliseconds()
		outTail, outTrunc, outSHA := entry.stdout.Snapshot()
		errTail, errTrunc, errSHA := entry.stderr.Snapshot()
		if proc.Stdout == nil || stdoutErr != nil {
			outSHA = ""
		}
		if proc.Stderr == nil || stderrErr != nil {
			errSHA = ""
		}
		codeCopy := exitCode

		entry.mu.Lock()
		killedReason := entry.killedReason
		entry.mu.Unlock()

		status := "completed"
		errMsg := ""
		if closeErr != nil {
			status = "failed"
			errMsg = closeErr.Error()
		} else if killedReason != "" {
			status = "killed"
		} else if waitErr != nil {
			status = "failed"
		} else if exitCode != 0 {
			status = "failed"
		}
		if waitErr != nil && errMsg == "" {
			errMsg = waitErr.Error()
		}

		job := initialRec
		job.Status = status
		job.FinishedAt = &fin
		job.DurationMS = durMS
		job.ExitCode = &codeCopy
		job.KilledReason = killedReason
		job.Stdout = outTail
		job.StdoutBytes = entry.stdout.TotalBytes()
		job.StdoutTruncated = outTrunc
		job.StdoutSHA256 = outSHA
		job.Stderr = errTail
		job.StderrBytes = entry.stderr.TotalBytes()
		job.StderrTruncated = errTrunc
		job.StderrSHA256 = errSHA
		job.Error = errMsg
		job.OutputIncomplete = stdoutErr != nil || stderrErr != nil || closeErr != nil
		job.TerminationUnconfirmed = closeErr != nil
		_ = writeJobFinish(transcript, &job, meta, outputErr)

		// Pruning and replay share this lock with terminal publication.
		r.mu.Lock()
		entry.mu.Lock()
		*rec = job
		entry.running = closeErr != nil
		entry.stopPending = closeErr != nil
		if closeErr == nil {
			entry.stopError = ""
		} else {
			entry.stopError = closeErr.Error()
		}
		entry.finishedAt = &fin
		entry.exitCode = &codeCopy
		entry.transcriptIncomplete = job.TranscriptIncomplete
		entry.mu.Unlock()
		r.mu.Unlock()

		if wasRecovering && closeErr == nil {
			r.notifyRecovery(res.id)
			r.notifyChange()
		}
	}()

	if stale {
		if _, kErr := entry.kill(abortReason); kErr != nil {
			entry.markStopPending(abortReason, kErr.Error())
			r.setJobStopping(entry.id, kErr.Error())
			r.ensureRetryLoop()
		}
		// Exec settles the reservation after the kill request and key release.
		return JobRecord{}, httputil.NewError(http.StatusServiceUnavailable, "shell_disabled", "Background startup was canceled; a process stop was requested.")
	}

	res.settle()
	r.notifyChange()
	return initialRec, nil
}

func (r *Runner) closeProcWithRetry(id string, proc *StartedProcess, markPending func(errMsg string)) (recovered bool, finalErr error) {
	if proc == nil || proc.Close == nil {
		return false, nil
	}
	err := proc.Close()
	if err == nil {
		return false, nil
	}
	markPending(err.Error())
	r.setJobStopping(id, err.Error())
	r.notifyChange()

	shutCh := r.shutdownChan()
	for err != nil {
		timer := time.NewTimer(r.effectiveRetryInterval())
		select {
		case <-shutCh:
			timer.Stop()
			return false, err
		case <-timer.C:
		}
		if proc.Kill != nil {
			if kErr := proc.Kill(); kErr != nil {
				markPending(kErr.Error())
				r.setJobStopping(id, kErr.Error())
			}
		}
		err = proc.Close()
		if err != nil {
			markPending(err.Error())
			r.setJobStopping(id, err.Error())
		}
	}
	return true, nil
}

func (r *Runner) setJobStopping(id, errMsg string) {
	r.mu.Lock()
	if rec, ok := r.jobs[id]; ok && rec.FinishedAt == nil && r.isJobRunningLocked(id) {
		rec.Status = "stopping"
		if errMsg != "" {
			rec.Error = errMsg
		}
	}
	r.mu.Unlock()
}

func (r *Runner) ensureRetryLoop() {
	r.mu.Lock()
	if r.shutdownCh == nil {
		r.shutdownCh = make(chan struct{})
	}
	select {
	case <-r.shutdownCh:
		r.mu.Unlock()
		return
	default:
	}
	if r.retryWakeCh == nil {
		r.retryWakeCh = make(chan struct{}, 1)
	}
	start := !r.retryRunning
	if start {
		r.retryRunning = true
	}
	wakeCh := r.retryWakeCh
	r.mu.Unlock()

	if start {
		go r.retryLoop()
		return
	}
	select {
	case wakeCh <- struct{}{}:
	default:
	}
}

func (r *Runner) retryLoop() {
	shutCh := r.shutdownChan()
	r.mu.RLock()
	wakeCh := r.retryWakeCh
	r.mu.RUnlock()

	for {
		timer := time.NewTimer(r.effectiveRetryInterval())
		select {
		case <-shutCh:
			timer.Stop()
			r.mu.Lock()
			r.retryRunning = false
			r.mu.Unlock()
			return
		case <-timer.C:
		case <-wakeCh:
			timer.Stop()
		}

		r.mu.RLock()
		var handles []*activeExecHandle
		for _, h := range r.activeExecs {
			if pending, _, _ := h.stopState(); pending {
				handles = append(handles, h)
			}
		}
		var bgs []*bgProcessEntry
		for _, bg := range r.bgProcs {
			if running, pending, _, _ := bg.stopState(); running && pending {
				bgs = append(bgs, bg)
			}
		}
		r.mu.RUnlock()

		if len(handles) == 0 && len(bgs) == 0 {
			r.mu.Lock()
			if r.unconfirmedCountLocked() == 0 {
				r.retryRunning = false
				r.mu.Unlock()
				return
			}
			r.mu.Unlock()
			continue
		}

		for _, h := range handles {
			_, reason, _ := h.stopState()
			if reason == "" {
				reason = "retry_stop"
			}
			if _, err := h.kill(reason); err != nil {
				h.setStopError(err.Error())
				r.setJobStopping(h.id, err.Error())
			}
		}
		for _, bg := range bgs {
			_, _, reason, _ := bg.stopState()
			if reason == "" {
				reason = "retry_stop"
			}
			if _, err := bg.kill(reason); err != nil {
				bg.setStopError(err.Error())
				r.setJobStopping(bg.id, err.Error())
			}
		}
	}
}

func (r *Runner) storeJob(rec *JobRecord) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.storeJobLocked(rec)
}

func (r *Runner) storeJobLocked(rec *JobRecord) {
	r.jobs[rec.ID] = rec
	r.jobOrder = append(r.jobOrder, rec.ID)
	r.pruneJobsLocked()
}

func (r *Runner) publishJobLocked(rec *JobRecord, key string) {
	r.storeJobLocked(rec)
	if key != "" {
		r.submissions[key].accepted = true
	}
}

func (r *Runner) pruneJobsLocked() {
	if len(r.jobOrder) <= maxStoredJobs {
		return
	}
	next := make([]string, 0, len(r.jobOrder))
	removed := 0
	targetRemove := len(r.jobOrder) - maxStoredJobs
	for _, id := range r.jobOrder {
		if removed < targetRemove && !r.isJobRunningLocked(id) {
			delete(r.jobs, id)
			removed++
			continue
		}
		next = append(next, id)
	}
	r.jobOrder = next
}

func (r *Runner) isJobRunningLocked(id string) bool {
	if _, active := r.activeExecs[id]; active {
		return true
	}
	if _, pending := r.pendingLaunches[id]; pending {
		return true
	}
	if bg := r.bgProcs[id]; bg != nil {
		bg.mu.Lock()
		running := bg.running
		bg.mu.Unlock()
		if running {
			return true
		}
	}
	return false
}

func (r *Runner) pruneBgLocked() {
	if len(r.bgOrder) <= maxStoredBgInfo {
		return
	}
	next := make([]string, 0, len(r.bgOrder))
	removed := 0
	targetRemove := len(r.bgOrder) - maxStoredBgInfo
	for _, id := range r.bgOrder {
		e := r.bgProcs[id]
		if e == nil {
			continue
		}
		e.mu.Lock()
		running := e.running
		e.mu.Unlock()
		if !running && removed < targetRemove {
			delete(r.bgProcs, id)
			removed++
			continue
		}
		next = append(next, id)
	}
	r.bgOrder = next
}

func (r *Runner) jobSnapshot(rec *JobRecord) JobRecord {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return *rec
}

// GetJob returns a snapshot of a known /shell execution job by ID.
func (r *Runner) GetJob(id string) (JobRecord, bool) {
	r.mu.RLock()
	rec, ok := r.jobs[id]
	if !ok {
		r.mu.RUnlock()
		if r.transcripts == nil {
			return JobRecord{}, false
		}
		tr, ok := r.transcripts.Get(id)
		if !ok {
			return JobRecord{}, false
		}
		return restoredJob(tr), true
	}
	cp := *rec
	if cp.FinishedAt == nil {
		var out, errOut *outputPreview
		if h := r.activeExecs[id]; h != nil {
			out, errOut = h.stdout, h.stderr
		} else if bg := r.bgProcs[id]; bg != nil {
			out, errOut = bg.stdout, bg.stderr
		}
		if out != nil {
			cp.StdoutBytes = out.TotalBytes()
		}
		if errOut != nil {
			cp.StderrBytes = errOut.TotalBytes()
		}
	}
	r.mu.RUnlock()
	return cp, true
}

// ListJobs returns tracked /shell jobs (newest first). When runningOnly is true, only active jobs are returned.
func (r *Runner) ListJobs(runningOnly bool) []JobRecord {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]JobRecord, 0, len(r.jobOrder))
	for i := len(r.jobOrder) - 1; i >= 0; i-- {
		id := r.jobOrder[i]
		rec := r.jobs[id]
		if rec == nil {
			continue
		}
		if runningOnly && !r.isJobRunningLocked(id) {
			continue
		}
		summary := *rec
		summary.Stdout, summary.Stderr = "", ""
		out = append(out, summary)
	}
	return out
}

// StopJob terminates a running or starting /shell job or background process (entire Job Object process tree),
// waits up to waitTimeout (or ctx cancellation) for confirmed termination and transcript finalization,
// schedules continuous background retries if termination is not yet confirmed, and returns the post-wait state.
func (r *Runner) StopJob(ctx context.Context, id, reason string, waitTimeout time.Duration) StopResult {
	return r.stopJob(ctx, id, reason, waitTimeout, false)
}

// StopBackgroundJob uses the same stop tracking for IDs in the background process collection.
func (r *Runner) StopBackgroundJob(ctx context.Context, id, reason string, waitTimeout time.Duration) StopResult {
	return r.stopJob(ctx, id, reason, waitTimeout, true)
}

func (r *Runner) stopJob(ctx context.Context, id, reason string, waitTimeout time.Duration, backgroundOnly bool) StopResult {
	if reason == "" {
		reason = "manual_stop"
	}
	if waitTimeout <= 0 {
		waitTimeout = 10 * time.Second
	}
	if ctx == nil {
		ctx = context.Background()
	}
	deadline := time.Now().Add(waitTimeout)

	r.mu.Lock()
	pendingRes := r.pendingLaunches[id]
	h := r.activeExecs[id]
	bg := r.bgProcs[id]
	job := r.jobs[id]
	if backgroundOnly {
		h = nil
		if pendingRes != nil && pendingRes.mode != "background" {
			pendingRes = nil
		}
		if job != nil && job.Mode != "background" {
			job = nil
		}
	}
	hasJob := job != nil
	canceled := pendingRes != nil && pendingRes.abort(reason)
	r.mu.Unlock()

	res := StopResult{ID: id}
	if pendingRes == nil && h == nil && bg == nil && !hasJob {
		return res
	}
	res.Found = true

	if pendingRes != nil {
		res.Killed = canceled
		if rem := time.Until(deadline); rem > 0 {
			waitDoneChannels(ctx, []chan struct{}{pendingRes.settledCh}, rem)
		}
		// Re-read in case the reservation finished promoting right before settlement.
		r.mu.RLock()
		if !backgroundOnly {
			h = r.activeExecs[id]
		}
		bg = r.bgProcs[id]
		r.mu.RUnlock()
	}

	var (
		waitChs []chan struct{}
		killErr error
	)
	if h != nil {
		if h.doneCh != nil {
			waitChs = append(waitChs, h.doneCh)
		}
		k, err := h.kill(reason)
		if k {
			res.Killed = true
		}
		if err != nil && killErr == nil {
			killErr = err
		}
	}
	if bg != nil {
		if bg.doneCh != nil {
			waitChs = append(waitChs, bg.doneCh)
		}
		k, err := bg.kill(reason)
		if k {
			res.Killed = true
		}
		if err != nil && killErr == nil {
			killErr = err
		}
	}
	if killErr != nil {
		res.KillError = killErr.Error()
	}

	if len(waitChs) > 0 {
		rem := time.Until(deadline)
		if rem < 0 {
			rem = 0
		}
		if killErr != nil && rem > 500*time.Millisecond {
			rem = 500 * time.Millisecond
		}
		if !waitDoneChannels(ctx, waitChs, rem) && killErr == nil {
			res.TimedOut = true
		}
	}

	r.mu.RLock()
	pending := r.pendingLaunches[id]
	stillPending := pending != nil && (!backgroundOnly || pending.mode == "background")
	stillActiveHandle := r.activeExecs[id]
	if backgroundOnly {
		stillActiveHandle = nil
	}
	var jobSnap *JobRecord
	if rec := r.jobs[id]; rec != nil && (!backgroundOnly || rec.Mode == "background") {
		cp := *rec
		jobSnap = &cp
	}
	bgRef := r.bgProcs[id]
	r.mu.RUnlock()

	var procSnap *ProcessInfo
	stillRunningBg := false
	if bgRef != nil {
		pi := bgRef.info(true)
		procSnap = &pi
		stillRunningBg = pi.Running
		if pi.Running && res.KillError == "" && pi.StopError != "" {
			res.KillError = pi.StopError
		}
	}
	if stillActiveHandle != nil && res.KillError == "" {
		if _, _, errMsg := stillActiveHandle.stopState(); errMsg != "" {
			res.KillError = errMsg
		}
	}

	res.Terminated = !stillPending && stillActiveHandle == nil && !stillRunningBg
	if !res.Terminated {
		errMsg := res.KillError
		if errMsg == "" {
			errMsg = "termination confirmation timed out"
		}
		if stillActiveHandle != nil {
			stillActiveHandle.markStopPending(reason, errMsg)
		}
		if bgRef != nil && stillRunningBg {
			bgRef.markStopPending(reason, errMsg)
		}
		r.setJobStopping(id, errMsg)
		r.ensureRetryLoop()
		r.notifyChange()
		// Refresh snapshots after marking stopping.
		r.mu.RLock()
		if rec, ok := r.jobs[id]; ok {
			cp := *rec
			jobSnap = &cp
		}
		r.mu.RUnlock()
		if bgRef != nil {
			pi := bgRef.info(true)
			procSnap = &pi
		}
	}

	res.Job = jobSnap
	res.Process = procSnap
	if res.Terminated && !res.Killed {
		res.AlreadyStopped = true
	}

	if jobSnap != nil {
		res.Status = jobSnap.Status
		res.ExitCode = jobSnap.ExitCode
		res.KilledReason = jobSnap.KilledReason
		res.FinishedAt = jobSnap.FinishedAt
	} else if procSnap != nil {
		if procSnap.Running {
			if procSnap.Stopping {
				res.Status = "stopping"
			} else {
				res.Status = "running"
			}
		} else if procSnap.TranscriptIncomplete {
			res.Status = "failed"
		} else if procSnap.KilledReason != "" {
			res.Status = "killed"
		} else if procSnap.ExitCode != nil && *procSnap.ExitCode != 0 {
			res.Status = "failed"
		} else {
			res.Status = "completed"
		}
		res.ExitCode = procSnap.ExitCode
		res.KilledReason = procSnap.KilledReason
		res.FinishedAt = procSnap.FinishedAt
	}

	return res
}

// KillJob terminates a running foreground/async job or background process by ID.
func (r *Runner) KillJob(id, reason string) bool {
	if reason == "" {
		reason = "manual_kill"
	}
	r.mu.Lock()
	pendingRes := r.pendingLaunches[id]
	h := r.activeExecs[id]
	bg := r.bgProcs[id]
	killed := pendingRes != nil && pendingRes.abort(reason)
	r.mu.Unlock()
	if h != nil {
		if k, err := h.kill(reason); k {
			killed = true
			if err != nil {
				h.markStopPending(reason, err.Error())
				r.ensureRetryLoop()
			}
		}
	}
	if bg != nil {
		if k, err := bg.kill(reason); k {
			killed = true
			if err != nil {
				bg.markStopPending(reason, err.Error())
				r.ensureRetryLoop()
			}
		}
	}
	return killed
}

// ListProcesses returns all tracked background processes (newest first).
func (r *Runner) ListProcesses() []ProcessInfo {
	r.mu.RLock()
	ids := slices.Clone(r.bgOrder)
	entries := make([]*bgProcessEntry, 0, len(ids))
	for i := len(ids) - 1; i >= 0; i-- {
		if e := r.bgProcs[ids[i]]; e != nil {
			entries = append(entries, e)
		}
	}
	r.mu.RUnlock()
	out := make([]ProcessInfo, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.info(false))
	}
	return out
}

// ListRunningProcesses returns currently running (or unconfirmed-stopping) background processes (newest first).
func (r *Runner) ListRunningProcesses() []ProcessInfo {
	all := r.ListProcesses()
	out := make([]ProcessInfo, 0, len(all))
	for _, p := range all {
		if p.Running {
			out = append(out, p)
		}
	}
	return out
}

// GetProcess returns details for a single tracked background process.
func (r *Runner) GetProcess(id string) (ProcessInfo, bool) {
	r.mu.RLock()
	e := r.bgProcs[id]
	r.mu.RUnlock()
	if e == nil {
		return ProcessInfo{}, false
	}
	return e.info(true), true
}

// DisableAndKillAll atomically closes runner admission, cancels all in-flight launch reservations,
// kills all active & background processes, waits up to waitTimeout for confirmed termination,
// and starts continuous background retries for any process that did not yet confirm exit.
func (r *Runner) DisableAndKillAll(reason string, waitTimeout time.Duration) KillAllResult {
	return r.BeginDisableAndKillAll(reason, waitTimeout)()
}

// BeginDisableAndKillAll closes admission and captures the stop targets synchronously.
// Call the returned function once to issue kills and wait, outside any approval gate lock.
func (r *Runner) BeginDisableAndKillAll(reason string, waitTimeout time.Duration) func() KillAllResult {
	return r.beginStopAll(true, reason, waitTimeout)
}

// KillAllDetailed cancels in-flight launches and kills all active & background processes without closing admission.
func (r *Runner) KillAllDetailed(reason string, waitTimeout time.Duration) KillAllResult {
	return r.beginStopAll(false, reason, waitTimeout)()
}

// KillAll forcefully terminates ALL active /shell commands and ALL background processes via their Job Objects,
// returning the confirmed termination counts (execs, background).
func (r *Runner) KillAll(reason string) (killedExecs int, killedBg int) {
	res := r.KillAllDetailed(reason, r.effectiveKillAllTimeout())
	return res.ConfirmedExecs, res.ConfirmedBg
}

func (r *Runner) beginStopAll(disableAdmitting bool, reason string, waitTimeout time.Duration) func() KillAllResult {
	if reason == "" {
		reason = "emergency_stop"
	}
	if waitTimeout <= 0 {
		waitTimeout = r.effectiveKillAllTimeout()
	}
	deadline := time.Now().Add(waitTimeout)

	r.mu.Lock()
	if disableAdmitting {
		r.disabled = true
		r.epoch++
		r.cancelTransfersLocked()
	}
	var transfers []chan struct{}
	for op := range r.transferOps {
		transfers = append(transfers, op.done)
	}
	pending := make(map[string]*launchReservation, len(r.pendingLaunches))
	canceled := 0
	for id, res := range r.pendingLaunches {
		pending[id] = res
		if res.abort(reason) {
			canceled++
		}
	}
	execs := make(map[string]*activeExecHandle, len(r.activeExecs))
	for id, h := range r.activeExecs {
		execs[id] = h
		if disableAdmitting {
			h.markStopPending(reason, "")
		}
	}
	bgs := make(map[string]*bgProcessEntry)
	for id, e := range r.bgProcs {
		if running, _, _, _ := e.stopState(); running {
			bgs[id] = e
			if disableAdmitting {
				e.markStopPending(reason, "")
			}
		}
	}
	r.mu.Unlock()

	return func() KillAllResult {
		result := r.finishStopAll(reason, deadline, pending, canceled, execs, bgs)
		if disableAdmitting && len(transfers) > 0 {
			if left := time.Until(deadline); left > 0 {
				waitDoneChannels(context.Background(), transfers, left)
			}
			for _, done := range transfers {
				select {
				case <-done:
				default:
					result.RemainingTransfers++
				}
			}
			if result.RemainingTransfers > 0 {
				result.AllTerminated = false
				result.TimedOut = true
			}
		}
		return result
	}
}

func (r *Runner) finishStopAll(reason string, deadline time.Time, pending map[string]*launchReservation, canceled int, execSeen map[string]*activeExecHandle, bgSeen map[string]*bgProcessEntry) KillAllResult {
	out := KillAllResult{
		CanceledStarting: canceled,
		RemainingJobIDs:  []string{},
		Errors:           []string{},
	}

	pendingChs := make([]chan struct{}, 0, len(pending))
	for _, p := range pending {
		if p.settledCh != nil {
			pendingChs = append(pendingChs, p.settledCh)
		}
	}

	errByID := make(map[string]string)

	for _, h := range execSeen {
		if _, err := h.kill(reason); err != nil {
			errByID[h.id] = err.Error()
		}
	}
	for _, e := range bgSeen {
		if _, err := e.kill(reason); err != nil {
			errByID[e.id] = err.Error()
		}
	}

	// A canceled background launch can hand off a process and issue its kill
	// before settling. Only reservations from the snapshot can add targets.
	if len(pendingChs) > 0 {
		if rem := time.Until(deadline); rem > 0 {
			waitDoneChannels(context.Background(), pendingChs, rem)
		}
		r.mu.RLock()
		for id, p := range pending {
			if p.background != nil {
				bgSeen[id] = p.background
			}
		}
		r.mu.RUnlock()
	}

	waitChs := make([]chan struct{}, 0, len(execSeen)+len(bgSeen))
	allHaveKillErr := len(execSeen)+len(bgSeen) > 0
	for id, h := range execSeen {
		if h.doneCh != nil {
			waitChs = append(waitChs, h.doneCh)
		}
		if errByID[id] == "" {
			allHaveKillErr = false
		}
	}
	for id, e := range bgSeen {
		if e.doneCh != nil {
			waitChs = append(waitChs, e.doneCh)
		}
		if errByID[id] == "" {
			allHaveKillErr = false
		}
	}

	if len(waitChs) > 0 {
		rem := time.Until(deadline)
		if rem < 0 {
			rem = 0
		}
		if allHaveKillErr && rem > 250*time.Millisecond {
			rem = 250 * time.Millisecond
		}
		if !waitDoneChannels(context.Background(), waitChs, rem) && !allHaveKillErr {
			out.TimedOut = true
		}
	}

	// Authoritative post-wait accounting: only count confirmed-dead jobs as killed!
	remainingSet := make(map[string]struct{})
	var errs []string

	r.mu.RLock()
	stillExecs := make(map[string]*activeExecHandle, len(execSeen))
	for id := range execSeen {
		if h := r.activeExecs[id]; h != nil {
			stillExecs[id] = h
		}
	}
	for id, p := range pending {
		if p.background != nil {
			bgSeen[id] = p.background
		}
	}
	stillBgs := make(map[string]*bgProcessEntry, len(bgSeen))
	for id, e := range bgSeen {
		if running, _, _, _ := e.stopState(); running {
			stillBgs[id] = e
		}
	}
	stillPending := make(map[string]*launchReservation, len(pending))
	for id, p := range pending {
		if r.pendingLaunches[id] != nil {
			stillPending[id] = p
		}
	}
	r.mu.RUnlock()

	out.RequestedExecs = len(execSeen)
	out.RequestedBg = len(bgSeen)
	for id := range execSeen {
		if _, alive := stillExecs[id]; !alive && stillPending[id] == nil {
			out.ConfirmedExecs++
		}
	}
	for id := range bgSeen {
		if _, alive := stillBgs[id]; !alive {
			out.ConfirmedBg++
		}
	}

	for id, h := range stillExecs {
		out.RemainingExecs++
		remainingSet[id] = struct{}{}
		errMsg := errByID[id]
		if errMsg == "" {
			_, _, errMsg = h.stopState()
		}
		if errMsg == "" {
			errMsg = "termination confirmation timed out"
		}
		h.markStopPending(reason, errMsg)
		r.setJobStopping(id, errMsg)
		errs = append(errs, fmt.Sprintf("%s: %s", id, errMsg))
	}
	for id, e := range stillBgs {
		out.RemainingBg++
		remainingSet[id] = struct{}{}
		errMsg := errByID[id]
		if errMsg == "" {
			_, _, _, errMsg = e.stopState()
		}
		if errMsg == "" {
			errMsg = "termination confirmation timed out"
		}
		e.markStopPending(reason, errMsg)
		r.setJobStopping(id, errMsg)
		errs = append(errs, fmt.Sprintf("%s: %s", id, errMsg))
	}
	for id, p := range stillPending {
		if _, counted := remainingSet[id]; counted {
			continue
		}
		if p.mode == "background" {
			out.RemainingBg++
		} else {
			out.RemainingExecs++
		}
		remainingSet[id] = struct{}{}
		errs = append(errs, fmt.Sprintf("%s: in-flight launch still settling", id))
	}

	remainingIDs := make([]string, 0, len(remainingSet))
	for id := range remainingSet {
		remainingIDs = append(remainingIDs, id)
	}
	sort.Strings(remainingIDs)
	sort.Strings(errs)

	out.RemainingJobIDs = remainingIDs
	out.Errors = errs
	out.AllTerminated = len(remainingIDs) == 0
	if !out.AllTerminated && !time.Now().Before(deadline) {
		out.TimedOut = true
	}

	if !out.AllTerminated {
		r.ensureRetryLoop()
		r.notifyChange()
	}
	return out
}

func waitDoneChannels(ctx context.Context, chs []chan struct{}, timeout time.Duration) bool {
	if len(chs) == 0 {
		return true
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for _, ch := range chs {
		if ch == nil {
			continue
		}
		select {
		case <-ch:
		case <-timer.C:
			return false
		case <-ctx.Done():
			return false
		}
	}
	return true
}

func previewScript(s string, maxRunes int) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " "))
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes]) + "…"
}

func newShellUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
