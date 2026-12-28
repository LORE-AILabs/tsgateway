package shell

import (
	"context"
	"errors"
	"net/http"

	"github.com/LORE-AILabs/tsgateway/internal/config"
	"github.com/LORE-AILabs/tsgateway/internal/httputil"
)

func (r *Runner) SetWorkDirAuditHook(hook func(WorkDirAudit, ExecMeta)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.onWorkDirAudit = hook
}

func (r *Runner) auditWorkDir(event WorkDirAudit, meta ExecMeta) {
	r.mu.RLock()
	hook := r.onWorkDirAudit
	r.mu.RUnlock()
	if hook != nil {
		if event.JobID == "" {
			event.AttemptID, _ = newShellUUID()
		}
		event.ApprovalRequestID = meta.ApprovalRequestID
		event.Approver = meta.ApproverLabel
		hook(event, meta)
	}
}

// WorkDirStatus returns the latest root verification for local setup and status.
func (r *Runner) WorkDirStatus() WorkDirStatus {
	r.mu.RLock()
	defer r.mu.RUnlock()
	status := r.workDirStatus
	if status.Policy == "" {
		status.Policy = r.cfg.EffectiveWorkDirPolicy()
		status.Root = r.cfg.WorkingDir
	}
	status.Findings = append([]WorkDirFinding(nil), status.Findings...)
	return status
}

func (r *Runner) WorkDirAdmissionError() error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.workDirBlocked {
		return rejectWorkDir("admission", "root_requires_verification", unavailableWorkDir, true, nil).apiError()
	}
	return nil
}

func (r *Runner) VerifyWorkDirAtStartup() {
	if r.Config().Enabled {
		_ = r.checkWorkDir(verifyPin, "startup", ExecMeta{}, r.AdmissionEpoch(), true)
	}
}

// VerifyStartupEnable may only verify an existing enrollment. A missing pin
// must still be enrolled through an explicit interactive enable.
func (r *Runner) VerifyStartupEnable(meta ExecMeta, epoch uint64) error {
	if !r.IsConfigured() {
		return errors.New("dedicated user and workdir are required")
	}
	check := r.verifyBackend(r.Config(), epoch)
	if !check.OK || !check.HasCredentials {
		return errors.New("dedicated user, credentials or shell backend validation failed")
	}
	if check.WorkDir == nil || !check.WorkDir.Enrolled || check.WorkDir.Failure != nil {
		return errors.New("valid workdir enrollment required")
	}
	return r.checkWorkDir(verifyPin, "startup", meta, epoch, true)
}

func (r *Runner) VerifyWorkDirForEnable(meta ExecMeta, epoch uint64, local bool) error {
	return r.checkWorkDir(enrollMissing, "enable", meta, epoch, local)
}

func (r *Runner) ReenrollWorkDir(epoch uint64) error {
	// Cleanup needs the original pin. Join the cleanup started by OFF or
	// retry it while admission is closed, before the backend takes pinMu.
	r.mu.Lock()
	if r.epoch != epoch || !r.disabled {
		r.mu.Unlock()
		return rejectWorkDir("admission", "admission_changed", unavailableWorkDir, true, nil).apiError()
	}
	if len(r.transferOps) == 0 {
		r.startUploadCleanupLocked()
	}
	var done []chan struct{}
	for op := range r.transferOps {
		done = append(done, op.done)
	}
	r.mu.Unlock()
	if !waitDoneChannels(context.Background(), done, r.effectiveKillAllTimeout()) || len(r.snapshotUploads()) != 0 {
		return httputil.NewError(http.StatusConflict, "upload_cleanup_pending", "Retry re-enrollment after staging cleanup in the previous working directory succeeds.")
	}
	return r.checkWorkDir(replacePin, "local_reenroll", ExecMeta{ApproverLabel: "local", CallerLabel: "local"}, epoch, true)
}

func (r *Runner) checkWorkDir(mode enrollmentMode, operation string, meta ExecMeta, epoch uint64, local bool) error {
	backend, ok := r.backend.(workDirBackend)
	if !ok {
		return nil
	}
	r.mu.RLock()
	cfg, currentEpoch := r.cfg, r.epoch
	// A missing pin at startup is also the first-use state. Permit an
	// explicit iPhone approval to enroll it, subject to the backend check.
	requiresLocalCheck := r.workDirBlocked && (r.workDirStatus.Failure == nil || r.workDirStatus.Failure.Reason != "pin_missing")
	r.mu.RUnlock()
	if currentEpoch != epoch {
		return rejectWorkDir("admission", "admission_changed", unavailableWorkDir, true, nil).apiError()
	}
	if !local && requiresLocalCheck {
		failure := rejectWorkDir("admission", "root_requires_verification", unavailableWorkDir, true, nil)
		r.auditWorkDir(WorkDirAudit{Policy: cfg.EffectiveWorkDirPolicy(), Mode: operation, Failure: failure.failure()}, meta)
		return failure.apiError()
	}
	status, failure := backend.validateWorkDir(cfg, mode, func(writePin func() error) error {
		// Publish the pin under the same epoch as the validation. Native
		// directory checks run outside this lock so OFF can cancel them.
		r.mu.RLock()
		defer r.mu.RUnlock()
		if r.epoch != epoch || (mode == replacePin && !r.disabled) {
			return rejectWorkDir("admission", "admission_changed", unavailableWorkDir, true, nil)
		}
		return writePin()
	})
	if failure != nil {
		status.Failure = failure.failure()
	}
	r.mu.Lock()
	if r.epoch != epoch {
		r.mu.Unlock()
		return rejectWorkDir("admission", "admission_changed", unavailableWorkDir, true, nil).apiError()
	}
	r.workDirStatus = status
	if failure != nil {
		if failure.root {
			r.blockWorkDirLocked(nil)
		}
	} else {
		r.workDirBlocked = false
	}
	r.mu.Unlock()
	if failure == nil && operation == "startup" {
		return nil
	}
	event := WorkDirAudit{Policy: status.Policy, Mode: operation, Failure: status.Failure}
	if len(status.Findings) != 0 {
		event.Findings = make(map[string]int)
		for _, finding := range status.Findings {
			event.Findings[finding.Reason]++
		}
	}
	r.auditWorkDir(event, meta)
	if failure != nil {
		return failure.apiError()
	}
	return nil
}

// Both launch paths reach this after writing the start transcript. The audit
// hook runs for async jobs too, whose HTTP response may already have been sent.
func (r *Runner) recordWorkDirLaunchFailure(cfg config.ShellConfig, res *launchReservation, meta ExecMeta, err error) error {
	var failure *workDirError
	if !errors.As(err, &failure) {
		return nil
	}
	if failure.root {
		r.mu.Lock()
		if res.epoch == r.epoch {
			if failure.diagnostics != nil {
				r.workDirStatus = *failure.diagnostics
			}
			r.workDirStatus.Failure = failure.failure()
			r.blockWorkDirLocked(res)
		}
		r.mu.Unlock()
	}
	r.auditWorkDir(WorkDirAudit{Policy: cfg.EffectiveWorkDirPolicy(), Mode: res.mode, JobID: res.id, Failure: failure.failure()}, meta)
	return failure.apiError()
}

func (r *Runner) blockWorkDirLocked(failed *launchReservation) {
	if r.workDirBlocked {
		return
	}
	r.workDirBlocked = true
	r.epoch++
	r.cancelTransfersLocked()
	for _, pending := range r.pendingLaunches {
		if pending != failed {
			pending.abort("shell_workdir_unavailable")
		}
	}
}
