package shell

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/LORE-AILabs/tsgateway/internal/config"
)

// ExecRequest is the JSON input for POST /shell/exec.
type ExecRequest struct {
	Script         string `json:"script"`
	WorkingDir     string `json:"working_dir,omitempty"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
	Async          bool   `json:"async,omitempty"`
	Background     bool   `json:"background,omitempty"`
	Label          string `json:"label,omitempty"`
}

// ExecMeta carries the submission key and caller and approval attribution.
type ExecMeta struct {
	AdmissionEpoch    *uint64 // gate observed by HTTP before decoding the request
	IdempotencyKey    string
	PrincipalID       string
	ApprovalRequestID string
	ApproverLabel     string
	CallerLabel       string
	TailscaleUser     string
}

// JobRecord represents a single /shell command execution (synchronous or asynchronous).
type JobRecord struct {
	ID                     string     `json:"id"`
	Replayed               bool       `json:"-"`
	Mode                   string     `json:"mode"` // "exec" or "background"
	Label                  string     `json:"label,omitempty"`
	Status                 string     `json:"status"` // "running", "stopping", "completed", "failed", "timed_out", "killed"
	RunAsUser              string     `json:"run_as_user"`
	WorkingDir             string     `json:"working_dir"`
	PID                    int        `json:"pid,omitempty"`
	StartedAt              time.Time  `json:"started_at"`
	FinishedAt             *time.Time `json:"finished_at,omitempty"`
	DurationMS             int64      `json:"duration_ms,omitempty"`
	ExitCode               *int       `json:"exit_code,omitempty"`
	TimedOut               bool       `json:"timed_out,omitempty"`
	KilledReason           string     `json:"killed_reason,omitempty"`
	Stdout                 string     `json:"stdout"`
	StdoutBytes            int64      `json:"stdout_bytes,omitempty"`
	StdoutTruncated        bool       `json:"stdout_truncated,omitempty"`
	StdoutSHA256           string     `json:"stdout_sha256,omitempty"`
	Stderr                 string     `json:"stderr"`
	StderrBytes            int64      `json:"stderr_bytes,omitempty"`
	StderrTruncated        bool       `json:"stderr_truncated,omitempty"`
	StderrSHA256           string     `json:"stderr_sha256,omitempty"`
	OutputIncomplete       bool       `json:"output_incomplete,omitempty"`
	OutputEncodingLossy    bool       `json:"output_encoding_lossy,omitempty"`
	TerminationUnconfirmed bool       `json:"termination_unconfirmed,omitempty"`
	TranscriptIncomplete   bool       `json:"transcript_incomplete,omitempty"`
	TranscriptFile         string     `json:"transcript_file,omitempty"`
	Error                  string     `json:"error,omitempty"`
	ApprovalRequestID      string     `json:"approval_request_id,omitempty"`
}

const (
	DefaultJobOutputLength = 64 * 1024
	MaxJobOutputLength     = 1024 * 1024
)

// JobOutputChunk represents an incremental slice of a job's persisted stdout or stderr stream.
type JobOutputChunk struct {
	JobID         string `json:"job_id"`
	Status        string `json:"status"`
	Completed     bool   `json:"completed"`
	Stream        string `json:"stream"`
	Encoding      string `json:"encoding"`
	Offset        int64  `json:"offset"`
	Length        int64  `json:"length"`
	ReturnedBytes int64  `json:"returned_bytes"`
	NextOffset    int64  `json:"next_offset"`
	TotalBytes    int64  `json:"total_bytes"`
	HasMore       bool   `json:"has_more"`
	EOF           bool   `json:"eof"`
	Data          string `json:"data"`
	EncodingLossy bool   `json:"encoding_lossy"`
}

// ProcessInfo describes a background process launched via /shell/exec (background: true),
// such as an experimental inference engine owned by the dedicated standard user.
type ProcessInfo struct {
	ID                   string     `json:"id"`
	Label                string     `json:"label,omitempty"`
	PID                  int        `json:"pid"`
	RunAsUser            string     `json:"run_as_user"`
	WorkingDir           string     `json:"working_dir"`
	ScriptPreview        string     `json:"script_preview,omitempty"`
	StartedAt            time.Time  `json:"started_at"`
	Running              bool       `json:"running"`
	Stopping             bool       `json:"stopping,omitempty"`
	StopError            string     `json:"stop_error,omitempty"`
	FinishedAt           *time.Time `json:"finished_at,omitempty"`
	ExitCode             *int       `json:"exit_code,omitempty"`
	KilledReason         string     `json:"killed_reason,omitempty"`
	StdoutTail           string     `json:"stdout_tail,omitempty"`
	StderrTail           string     `json:"stderr_tail,omitempty"`
	OutputEncodingLossy  bool       `json:"output_encoding_lossy,omitempty"`
	TranscriptFile       string     `json:"transcript_file,omitempty"`
	TranscriptIncomplete bool       `json:"transcript_incomplete,omitempty"`
}

// StopResult reports the confirmed termination outcome of stopping a /shell job or background process.
type StopResult struct {
	ID             string       `json:"id"`
	Found          bool         `json:"-"`
	Killed         bool         `json:"killed"`
	AlreadyStopped bool         `json:"already_stopped"`
	Terminated     bool         `json:"terminated"`
	TimedOut       bool         `json:"timed_out,omitempty"`
	Status         string       `json:"status,omitempty"`
	ExitCode       *int         `json:"exit_code,omitempty"`
	KilledReason   string       `json:"killed_reason,omitempty"`
	FinishedAt     *time.Time   `json:"finished_at,omitempty"`
	KillError      string       `json:"kill_error,omitempty"`
	Job            *JobRecord   `json:"job,omitempty"`
	Process        *ProcessInfo `json:"process,omitempty"`
}

// KillAllResult distinguishes termination requests from confirmed completions during emergency stop / KillAll.
type KillAllResult struct {
	RemainingTransfers int      `json:"remaining_transfers"`
	RequestedExecs     int      `json:"requested_execs"`
	RequestedBg        int      `json:"requested_bg"`
	CanceledStarting   int      `json:"canceled_starting"`
	ConfirmedExecs     int      `json:"killed_execs"`
	ConfirmedBg        int      `json:"killed_bg"`
	RemainingExecs     int      `json:"remaining_exec_count"`
	RemainingBg        int      `json:"remaining_bg_count"`
	RemainingJobIDs    []string `json:"remaining_job_ids"`
	Errors             []string `json:"errors"`
	TimedOut           bool     `json:"timed_out,omitempty"`
	AllTerminated      bool     `json:"all_terminated"`
}

// StopTrackingStatus summarizes active, starting, and unconfirmed-stop jobs for status/tray visibility.
type StopTrackingStatus struct {
	BackendFailed        bool     `json:"-"`
	ActiveTransfers      int      `json:"active_transfers"`
	ActiveExecCount      int      `json:"active_exec_count"`
	BackgroundCount      int      `json:"background_count"`
	StartingCount        int      `json:"starting_count"`
	UnconfirmedStopCount int      `json:"unconfirmed_stop_count"`
	RemainingJobIDs      []string `json:"remaining_job_ids"`
	TerminationRetrying  bool     `json:"termination_retrying"`
	LastStopError        string   `json:"last_stop_error,omitempty"`
}

// UserCheckResult reports the result of verifying the dedicated standard Windows user.
type UserCheckResult struct {
	OK             bool           `json:"ok"`
	RunAsUser      string         `json:"run_as_user"`
	Domain         string         `json:"domain,omitempty"`
	Username       string         `json:"username,omitempty"`
	SID            string         `json:"sid,omitempty"`
	HasCredentials bool           `json:"has_credentials"`
	Detail         string         `json:"detail"`
	WorkDir        *WorkDirStatus `json:"workdir,omitempty"`
}

// LaunchDirectory keeps the caller's relative name separate from the display
// path. The Windows backend derives the actual launch path from handles.
type LaunchDirectory struct {
	Relative string
	Display  string
}

// StartedProcess represents a running OS process bound to an isolated Job Object.
// Wait waits for the root process. Close terminates any remaining descendants
// and confirms that the tree is empty. Closing either output must unblock Read.
type StartedProcess struct {
	PID             int
	Stdout          io.ReadCloser
	Stderr          io.ReadCloser
	WaitDescendants func() error // background only, while Kill remains armed
	Wait            func() (exitCode int, err error)
	Kill            func() error
	Close           func() error

	stdinDone <-chan error
}

// waitForStdin collects delivery errors after Wait has returned so a descendant
// retaining the stdin handle cannot delay the start of Job Object teardown.
func (p *StartedProcess) waitForStdin(ctx context.Context) error {
	if p.stdinDone == nil {
		return nil
	}
	select {
	case err := <-p.stdinDone:
		return err
	default:
	}
	select {
	case err := <-p.stdinDone:
		return err
	case <-ctx.Done():
		return fmt.Errorf("confirm PowerShell stdin delivery: %w", ctx.Err())
	}
}

// Backend abstracts OS-specific credential storage, non-admin verification, and isolated PowerShell execution.
type Backend interface {
	VerifyStandardUser(cfg config.ShellConfig) UserCheckResult
	SaveCredentials(target, username, password string) error
	DeleteCredentials(target string) error
	HasCredentials(target string) (bool, string)
	// On launch failure a non-nil process is still suspended. Only Close
	// is valid and must be retried until it confirms termination.
	StartPowerShell(ctx context.Context, cfg config.ShellConfig, workDir LaunchDirectory, script string) (*StartedProcess, error)
}
