package shell

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/LORE-AILabs/tsgateway/internal/fsutil"
	"github.com/LORE-AILabs/tsgateway/internal/httputil"
)

// TranscriptEntry records one phase of an execution. Output fields are previews when stream files are present.
type TranscriptEntry struct {
	Status      string `json:"status,omitempty"`
	StdoutBytes int64  `json:"stdout_bytes,omitempty"`
	StderrBytes int64  `json:"stderr_bytes,omitempty"`
	PrincipalID string `json:"principal_id,omitempty"`

	Timestamp              string `json:"ts"`
	Phase                  string `json:"phase"` // "start" or "finish"
	ExecID                 string `json:"exec_id"`
	Mode                   string `json:"mode"` // "exec" or "background"
	Label                  string `json:"label,omitempty"`
	ApprovalRequestID      string `json:"approval_request_id,omitempty"`
	ApproverLabel          string `json:"approver,omitempty"`
	CallerLabel            string `json:"caller,omitempty"`
	TailscaleUser          string `json:"tailscale_user,omitempty"`
	RunAsUser              string `json:"run_as_user"`
	WorkingDir             string `json:"working_dir"`
	Script                 string `json:"script,omitempty"`
	PID                    int    `json:"pid,omitempty"`
	DurationMS             int64  `json:"duration_ms,omitempty"`
	ExitCode               *int   `json:"exit_code,omitempty"`
	TimedOut               bool   `json:"timed_out,omitempty"`
	KilledReason           string `json:"killed_reason,omitempty"`
	StdoutFile             string `json:"stdout_file,omitempty"`
	StderrFile             string `json:"stderr_file,omitempty"`
	OutputError            string `json:"output_error,omitempty"`
	Stdout                 string `json:"stdout,omitempty"`
	StdoutTruncated        bool   `json:"stdout_truncated,omitempty"`
	StdoutSHA256           string `json:"stdout_sha256,omitempty"`
	Stderr                 string `json:"stderr,omitempty"`
	StderrTruncated        bool   `json:"stderr_truncated,omitempty"`
	StderrSHA256           string `json:"stderr_sha256,omitempty"`
	Error                  string `json:"error,omitempty"`
	OutputIncomplete       bool   `json:"output_incomplete,omitempty"`
	OutputEncodingLossy    bool   `json:"output_encoding_lossy,omitempty"`
	TerminationUnconfirmed bool   `json:"termination_unconfirmed,omitempty"`
	transcriptIncomplete   bool
}

func (ev *TranscriptEntry) validRecord() bool {
	return strings.TrimSpace(ev.ExecID) != "" &&
		(ev.Phase == "finish" || (ev.Phase == "start" && strings.TrimSpace(ev.Script) != ""))
}

// TranscriptRecord merges start + finish phases for Admin UI inspection.
type TranscriptRecord struct {
	Status      string `json:"status,omitempty"`
	StdoutBytes int64  `json:"stdout_bytes,omitempty"`
	StderrBytes int64  `json:"stderr_bytes,omitempty"`
	PrincipalID string `json:"principal_id,omitempty"`

	ExecID                 string `json:"exec_id"`
	Mode                   string `json:"mode"`
	Label                  string `json:"label,omitempty"`
	ApprovalRequestID      string `json:"approval_request_id,omitempty"`
	ApproverLabel          string `json:"approver,omitempty"`
	CallerLabel            string `json:"caller,omitempty"`
	TailscaleUser          string `json:"tailscale_user,omitempty"`
	RunAsUser              string `json:"run_as_user"`
	WorkingDir             string `json:"working_dir"`
	Script                 string `json:"script"`
	StartedAt              string `json:"started_at"`
	FinishedAt             string `json:"finished_at,omitempty"`
	Completed              bool   `json:"completed"`
	PID                    int    `json:"pid,omitempty"`
	DurationMS             int64  `json:"duration_ms,omitempty"`
	ExitCode               *int   `json:"exit_code,omitempty"`
	TimedOut               bool   `json:"timed_out,omitempty"`
	KilledReason           string `json:"killed_reason,omitempty"`
	StdoutFile             string `json:"stdout_file,omitempty"`
	StderrFile             string `json:"stderr_file,omitempty"`
	OutputError            string `json:"output_error,omitempty"`
	Stdout                 string `json:"stdout,omitempty"`
	StdoutTruncated        bool   `json:"stdout_truncated,omitempty"`
	StdoutSHA256           string `json:"stdout_sha256,omitempty"`
	Stderr                 string `json:"stderr,omitempty"`
	StderrTruncated        bool   `json:"stderr_truncated,omitempty"`
	StderrSHA256           string `json:"stderr_sha256,omitempty"`
	Error                  string `json:"error,omitempty"`
	File                   string `json:"file,omitempty"`
	OutputIncomplete       bool   `json:"output_incomplete,omitempty"`
	OutputEncodingLossy    bool   `json:"output_encoding_lossy,omitempty"`
	TerminationUnconfirmed bool   `json:"termination_unconfirmed,omitempty"`
	TranscriptIncomplete   bool   `json:"transcript_incomplete,omitempty"`
}

// TranscriptStore writes fail-closed, owner-ACL-protected full-text JSONL transcripts.
type TranscriptStore struct {
	index        map[string]recordLocation
	running      map[string]bool
	used         int64
	pendingBytes int64 // reservations not yet reflected in disk free-space reports
	free         func(string) (uint64, error)

	mu          sync.Mutex
	dir         string
	records     map[string]*TranscriptRecord
	cachedBytes int
	order       []string // oldest to newest exec IDs
	active      map[string]int
	offsets     map[string]int64 // verified JSONL boundaries, or damagedTranscript
	writeErr    atomic.Pointer[error]
}

// executionTranscript keeps both protected audit streams open for a single execution.
type executionTranscript struct {
	store   *TranscriptStore
	written int64 // both streams, protected by store.mu
	file    string
	stdout  *os.File
	stderr  *os.File
}

const (
	damagedTranscript          = -1
	maxInMemoryTranscripts     = 200
	maxInMemoryTranscriptBytes = 32 << 20
	maxTranscriptJobBytes      = 256 << 20
	maxTranscriptStoreBytes    = 2 << 30
	transcriptFreeMargin       = 256 << 20
	maxTranscriptLabelBytes    = 256
	maxTranscriptWorkDirBytes  = 4 << 10
	maxTranscriptIdentityBytes = 4 << 10
	maxTranscriptDetailBytes   = 4 << 10
	// A JSON escape can take six bytes per input byte. Allow another 2 KiB
	// for keys, generated stream names, timestamp, status, hashes, numbers,
	// flags and newline. Only the duplicate output previews are optional.
	finishReserve = 6*(maxTranscriptLabelBytes+maxTranscriptWorkDirBytes+
		maxTranscriptIdentityBytes+3*maxTranscriptDetailBytes) + (2 << 10)
	// Two 4 MiB output streams can each grow sixfold after JSON escaping.
	maxTranscriptLineBytes = 64 * 1024 * 1024
)

// OpenTranscriptStore initializes the private transcript directory and loads recent records for Admin UI display.
func OpenTranscriptStore(dir string) (*TranscriptStore, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("transcript directory is required")
	}
	if err := fsutil.EnsurePrivateDir(dir); err != nil {
		return nil, fmt.Errorf("init transcript dir: %w", err)
	}
	s := &TranscriptStore{
		dir:     dir,
		index:   make(map[string]recordLocation),
		running: make(map[string]bool),
		free:    availableSpace,
		records: make(map[string]*TranscriptRecord),
		active:  make(map[string]int),
		offsets: make(map[string]int64),
	}
	if err := s.loadRecentFromDisk(); err != nil {
		return nil, fmt.Errorf("load transcripts: %w", err)
	}
	return s, nil
}

func (s *TranscriptStore) Dir() string { return s.dir }

// Admission holds the runner lock and must never wait for storage I/O under s.mu.
func (s *TranscriptStore) writeFailure() error {
	if err := s.writeErr.Load(); err != nil {
		return *err
	}
	return nil
}

func (s *TranscriptStore) recordWriteFailure(err error) {
	s.writeErr.CompareAndSwap(nil, &err)
}

func (s *TranscriptStore) fileNameFor(t time.Time) string {
	return fmt.Sprintf("transcript-%s.jsonl", t.UTC().Format("2006-01-02"))
}

// Leave damaged files in place for historical lookups. Numbered parts sort
// after the daily file and in creation order on subsequent restarts.
func (s *TranscriptStore) appendFileLocked(daily string) string {
	name := daily
	for part := 1; s.offsets[name] == damagedTranscript; part++ {
		name = fmt.Sprintf("%s_%08d.jsonl", strings.TrimSuffix(daily, ".jsonl"), part)
	}
	return name
}

var errTranscriptCapacity = errors.New("transcript capacity exceeded")

// Budget output and JSONL together. Reserve room for terminal failure
// records even when the last output block must be refused.
func (s *TranscriptStore) checkSpaceLocked(n int64) error {
	if n > maxTranscriptStoreBytes-s.used {
		return fmt.Errorf("%w: store limit", errTranscriptCapacity)
	}
	free, err := s.free(s.dir)
	if err != nil {
		return fmt.Errorf("check transcript disk space: %w", err)
	}
	if free < uint64(n+s.pendingBytes)+transcriptFreeMargin {
		return fmt.Errorf("%w: free space margin", errTranscriptCapacity)
	}
	return nil
}

func (t *executionTranscript) reserveOutput(n int64) error {
	s := t.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if n > maxTranscriptJobBytes-t.written {
		return fmt.Errorf("%w: job output limit", errTranscriptCapacity)
	}
	if err := s.checkSpaceLocked(n + int64(len(s.running))*finishReserve); err != nil {
		return err
	}
	t.written += n
	s.used += n
	s.pendingBytes += n
	return nil
}

// WriteStart creates and syncs both full-output files and writes the script before launch.
func (s *TranscriptStore) WriteStart(ev TranscriptEntry) (_ *executionTranscript, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.writeFailure(); err != nil {
		return nil, fmt.Errorf("audit sink disabled after a write failure: %w", err)
	}
	identityBytes := len(ev.ExecID) + len(ev.Mode) + len(ev.ApprovalRequestID) + len(ev.PrincipalID) +
		len(ev.ApproverLabel) + len(ev.CallerLabel) + len(ev.TailscaleUser) + len(ev.RunAsUser)
	if len(ev.Label) > maxTranscriptLabelBytes || len(ev.WorkingDir) > maxTranscriptWorkDirBytes ||
		identityBytes > maxTranscriptIdentityBytes {
		return nil, errors.New("transcript metadata exceeds size limit")
	}
	now := time.Now().UTC()
	daily := s.fileNameFor(now)
	fname := s.appendFileLocked(daily)
	if _, exists := s.offsets[fname]; fname != daily && !exists {
		// Do not admit another launch if we cannot establish a clean part.
		defer func() {
			if err != nil {
				s.recordWriteFailure(err)
			}
		}()
	}
	if err := fsutil.EnsurePrivateDir(s.dir); err != nil {
		return nil, err
	}
	streamID, err := newShellUUID()
	if err != nil {
		return nil, err
	}
	streamPrefix := fname + "-" + streamID
	ev.StdoutFile = streamPrefix + ".stdout"
	ev.StderrFile = streamPrefix + ".stderr"
	keepStreams := false
	stdout, err := fsutil.OpenPrivateFile(filepath.Join(s.dir, ev.StdoutFile), os.O_CREATE|os.O_EXCL|os.O_WRONLY)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = stdout.Close()
			if !keepStreams {
				_ = os.Remove(stdout.Name())
			}
		}
	}()
	stderr, err := fsutil.OpenPrivateFile(filepath.Join(s.dir, ev.StderrFile), os.O_CREATE|os.O_EXCL|os.O_WRONLY)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = stderr.Close()
			if !keepStreams {
				_ = os.Remove(stderr.Name())
			}
		}
	}()
	if err := errors.Join(stdout.Sync(), stderr.Sync()); err != nil {
		return nil, err
	}

	ev.Phase = "start"
	if ev.Timestamp == "" {
		ev.Timestamp = now.Format(time.RFC3339Nano)
	}
	// A write or sync error can leave the start line on disk. Keep the files it names
	// and disable the sink if we cannot establish how much of the start was saved.
	keepStreams, err = s.appendLocked(ev, fname)
	if err != nil {
		if keepStreams {
			s.recordWriteFailure(err)
		}
		return nil, fmt.Errorf("save transcript start: %w", err)
	}
	s.active[fname]++
	s.running[ev.ExecID] = true
	return &executionTranscript{store: s, file: fname, stdout: stdout, stderr: stderr}, nil
}

func transcriptFinishError(previous string) string {
	const message = "failed to persist finish transcript"
	if previous == "" {
		return message
	}
	return previous + "; " + message
}

// Diagnostics can include arbitrary backend errors, even after launch.
func transcriptDetail(s string) string {
	if len(s) <= maxTranscriptDetailBytes {
		return s
	}
	const suffix = "... [truncated]"
	n := maxTranscriptDetailBytes - len(suffix)
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + suffix
}

// WriteFinish closes the output files and syncs the outcome before it can be published.
func (t *executionTranscript) WriteFinish(ev TranscriptEntry) (streamErr, recordErr error) {
	streamErr = errors.Join(closeTranscriptStream(t.stdout), closeTranscriptStream(t.stderr))
	if streamErr != nil {
		ev.Status = "failed"
		ev.OutputIncomplete = true
		if ev.OutputError == "" {
			ev.OutputError = streamErr.Error()
		} else {
			ev.OutputError += "\n" + streamErr.Error()
		}
		if ev.Error == "" {
			ev.Error = ev.OutputError
		}
	}

	s := t.store
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.running, ev.ExecID)
	defer func() {
		s.active[t.file]--
		if s.active[t.file] == 0 {
			delete(s.active, t.file)
		}
	}()
	ev.Phase = "finish"
	ev.Error = transcriptDetail(ev.Error)
	ev.OutputError = transcriptDetail(ev.OutputError)
	ev.KilledReason = transcriptDetail(ev.KilledReason)
	ev.StdoutFile = filepath.Base(t.stdout.Name())
	ev.StderrFile = filepath.Base(t.stderr.Name())
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	_, recordErr = os.Lstat(filepath.Join(s.dir, t.file))
	if recordErr == nil {
		_, recordErr = s.appendLocked(ev, t.file)
	}
	if recordErr != nil {
		ev.Status = "failed"
		ev.transcriptIncomplete = true
		ev.Error = transcriptFinishError(ev.Error)
		s.mergeInMemoryLocked(ev, t.file)
	}
	if err := errors.Join(streamErr, recordErr); err != nil {
		s.recordWriteFailure(err)
	}
	return streamErr, recordErr
}

func closeTranscriptStream(f *os.File) (err error) {
	defer func() { err = errors.Join(err, f.Close()) }()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	// Stat both open handles. On Windows, SameFile on a path-only stat may
	// reopen the path with exclusive sharing while the stream is still open.
	current, err := fsutil.OpenPrivateFile(f.Name(), os.O_RDONLY)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, current.Close()) }()
	entry, err := current.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(info, entry) {
		return fmt.Errorf("transcript stream path changed: %s", f.Name())
	}
	return nil
}

var errOutputDrain = errors.New("output drain deadline elapsed")

func (t *executionTranscript) capture(ctx context.Context, proc *StartedProcess, stdout, stderr io.Writer, stop func()) func() (stdoutErr, stderrErr error) {
	var once sync.Once
	var wg sync.WaitGroup
	var stdoutErr, stderrErr error
	wg.Add(2)
	go func() {
		defer wg.Done()
		stdoutErr = t.copyOutput(ctx, "stdout", proc.Stdout, t.stdout, stdout, func() { once.Do(stop) })
	}()
	go func() {
		defer wg.Done()
		stderrErr = t.copyOutput(ctx, "stderr", proc.Stderr, t.stderr, stderr, func() { once.Do(stop) })
	}()
	return func() (error, error) {
		wg.Wait()
		return stdoutErr, stderrErr
	}
}

func (t *executionTranscript) copyOutput(ctx context.Context, stream string, source io.ReadCloser, file *os.File, preview io.Writer, stop func()) error {
	if source == nil {
		return nil
	}
	closeSource := sync.OnceFunc(func() { _ = source.Close() })
	defer closeSource()
	var drainExpired atomic.Bool
	stopClose := context.AfterFunc(ctx, func() {
		drainExpired.Store(true)
		closeSource()
	})
	defer stopClose()
	buf := make([]byte, 32*1024)
	var outputErr error
	for {
		n, readErr := source.Read(buf)
		if n > 0 {
			_, _ = preview.Write(buf[:n])
			if outputErr == nil {
				err := t.reserveOutput(int64(n))
				if err == nil {
					_, err = file.Write(buf[:n])
					t.store.mu.Lock()
					t.store.pendingBytes -= int64(n)
					t.store.mu.Unlock()
				}
				if err == nil {
					err = file.Sync()
				}
				if err != nil {
					outputErr = fmt.Errorf("persist %s: %w", stream, err)
					if !errors.Is(err, errTranscriptCapacity) {
						t.store.recordWriteFailure(outputErr)
					}
					stop()
				}
			}
		}
		if readErr != nil {
			if outputErr == nil && drainExpired.Load() {
				return errOutputDrain
			}
			if !errors.Is(readErr, io.EOF) && outputErr == nil {
				outputErr = fmt.Errorf("read %s: %w", stream, readErr)
				stop()
			}
			return outputErr
		}
	}
}

// The private append handle is write-only. Check the last byte through a
// separate handle to the same file, including after a same-size replacement.
func checkTranscriptBoundary(f *os.File, offset int64) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if info.Size() != offset {
		return fmt.Errorf("transcript size changed since validation")
	}
	if offset == 0 {
		return nil
	}
	reader, err := fsutil.OpenPrivateFile(f.Name(), os.O_RDONLY)
	if err != nil {
		return err
	}
	defer reader.Close()
	current, err := reader.Stat()
	if err != nil {
		return err
	}
	var last [1]byte
	if _, err := reader.ReadAt(last[:], offset-1); err != nil {
		return err
	}
	if !os.SameFile(info, current) || last[0] != '\n' {
		return fmt.Errorf("transcript boundary changed since validation")
	}
	return nil
}

func (s *TranscriptStore) appendLocked(ev TranscriptEntry, fname string) (mayHaveWritten bool, err error) {
	line, err := json.Marshal(ev)
	if err != nil {
		return false, err
	}
	reserve := int64(len(s.running)) * finishReserve
	if ev.Phase == "start" {
		reserve += finishReserve
	}
	if err := s.checkSpaceLocked(int64(len(line)) + 1 + reserve); err != nil {
		if ev.Phase != "finish" {
			return false, err
		}
		// Stream files hold the full output. Drop only the duplicate previews.
		ev.StdoutTruncated = ev.StdoutTruncated || ev.Stdout != ""
		ev.StderrTruncated = ev.StderrTruncated || ev.Stderr != ""
		ev.Stdout, ev.Stderr = "", ""
		line, err = json.Marshal(ev)
		if err != nil {
			return false, err
		}
		if err = s.checkSpaceLocked(int64(len(line)) + 1 + reserve); err != nil {
			return false, err
		}
	}
	if !ev.validRecord() {
		return false, errors.New("invalid transcript record")
	}
	line = append(line, '\n')
	if len(line) > maxTranscriptLineBytes {
		return false, fmt.Errorf("transcript line exceeds %d bytes", maxTranscriptLineBytes)
	}

	if err := fsutil.EnsurePrivateDir(s.dir); err != nil {
		return false, err
	}
	fpath := filepath.Join(s.dir, fname)
	offset, existing := s.offsets[fname]
	flags := os.O_CREATE | os.O_WRONLY | os.O_EXCL
	if existing {
		flags = os.O_CREATE | os.O_WRONLY | os.O_APPEND
	}
	f, err := fsutil.OpenPrivateFile(fpath, flags)
	if err != nil {
		return false, err
	}
	if err := checkTranscriptBoundary(f, offset); err != nil {
		f.Close()
		s.offsets[fname] = damagedTranscript
		err = fmt.Errorf("verify transcript %s: %w", fname, err)
		s.recordWriteFailure(err)
		return false, err
	}
	n, err := f.Write(line)
	s.used += int64(n)
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		s.offsets[fname] = damagedTranscript
		return true, err
	}

	s.offsets[fname] = offset + int64(n)
	s.indexEntry(ev, fname, offset, len(line))
	s.mergeInMemoryLocked(ev, fname)
	return true, nil
}

// The record count bounds fixed overhead. Charge all variable-length fields
// separately, including scripts and both output previews.
func (r *TranscriptRecord) stringBytes() int {
	return len(r.Status) + len(r.PrincipalID) + len(r.ExecID) + len(r.Mode) + len(r.Label) +
		len(r.ApprovalRequestID) + len(r.ApproverLabel) + len(r.CallerLabel) + len(r.TailscaleUser) +
		len(r.RunAsUser) + len(r.WorkingDir) + len(r.Script) + len(r.StartedAt) + len(r.FinishedAt) +
		len(r.KilledReason) + len(r.StdoutFile) + len(r.StderrFile) + len(r.OutputError) +
		len(r.Stdout) + len(r.StdoutSHA256) + len(r.Stderr) + len(r.StderrSHA256) + len(r.Error) + len(r.File)
}

func (s *TranscriptStore) mergeInMemoryLocked(ev TranscriptEntry, fname string) {
	rec, cached := s.records[ev.ExecID]
	if cached {
		s.cachedBytes -= rec.stringBytes()
	} else if loc := s.index[ev.ExecID]; ev.Phase == "finish" && loc.start.size != 0 {
		// Reload may have evicted the start. Read only that line since
		// the finish is already decoded.
		loc.finish = lineLocation{}
		start, ok := s.readIndexedLocked(ev.ExecID, loc)
		if !ok {
			return
		}
		rec = &start
	}
	if !cached || ev.Phase == "start" {
		if cached {
			index := slices.Index(s.order, ev.ExecID)
			s.order = slices.Delete(s.order, index, index+1)
		}
		s.order = append(s.order, ev.ExecID)
	}
	rec = mergeTranscriptRecord(rec, ev, fname)
	s.records[ev.ExecID] = rec
	s.cachedBytes += rec.stringBytes()
	for i := 0; len(s.order) > maxInMemoryTranscripts || s.cachedBytes > maxInMemoryTranscriptBytes; {
		drop := s.order[i]
		if s.running[drop] {
			i++
			continue
		}
		s.cachedBytes -= s.records[drop].stringBytes()
		delete(s.records, drop)
		s.order = slices.Delete(s.order, i, i+1)
	}
}

func mergeTranscriptRecord(rec *TranscriptRecord, ev TranscriptEntry, fname string) *TranscriptRecord {
	if rec == nil || ev.Phase == "start" {
		rec = &TranscriptRecord{
			ExecID:            ev.ExecID,
			PrincipalID:       ev.PrincipalID,
			Mode:              ev.Mode,
			Label:             ev.Label,
			ApprovalRequestID: ev.ApprovalRequestID,
			ApproverLabel:     ev.ApproverLabel,
			CallerLabel:       ev.CallerLabel,
			TailscaleUser:     ev.TailscaleUser,
			RunAsUser:         ev.RunAsUser,
			WorkingDir:        ev.WorkingDir,
			Script:            ev.Script,
			StartedAt:         ev.Timestamp,
			File:              fname,
			PID:               ev.PID,
			StdoutFile:        ev.StdoutFile,
			StderrFile:        ev.StderrFile,
		}
	}
	if ev.Phase == "finish" {
		rec.Status = ev.Status
		rec.StdoutBytes, rec.StderrBytes = ev.StdoutBytes, ev.StderrBytes
		rec.Completed = !ev.transcriptIncomplete
		rec.FinishedAt = ev.Timestamp
		if ev.PID != 0 {
			rec.PID = ev.PID
		}
		rec.DurationMS = ev.DurationMS
		rec.ExitCode = ev.ExitCode
		rec.TimedOut = ev.TimedOut
		rec.KilledReason = ev.KilledReason
		rec.Stdout = ev.Stdout
		rec.StdoutTruncated = ev.StdoutTruncated
		rec.StdoutSHA256 = ev.StdoutSHA256
		rec.Stderr = ev.Stderr
		rec.StderrTruncated = ev.StderrTruncated
		rec.StderrSHA256 = ev.StderrSHA256
		rec.Error = ev.Error
		rec.OutputError = ev.OutputError
		rec.OutputIncomplete = ev.OutputIncomplete
		rec.OutputEncodingLossy = ev.OutputEncodingLossy
		rec.TerminationUnconfirmed = ev.TerminationUnconfirmed
		rec.TranscriptIncomplete = ev.transcriptIncomplete
	}
	return rec
}

func (s *TranscriptStore) loadRecentFromDisk() error {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return err
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() {
			info, err := e.Info()
			if err != nil {
				return err
			}
			s.used += info.Size()
		}
		if !e.IsDir() && strings.HasPrefix(e.Name(), "transcript-") && strings.HasSuffix(e.Name(), ".jsonl") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, fname := range names {
		f, err := fsutil.OpenPrivateFile(filepath.Join(s.dir, fname), os.O_RDONLY)
		if err != nil {
			return err
		}
		if err := errors.Join(s.loadTranscriptFile(f, fname), f.Close()); err != nil {
			return fmt.Errorf("read %s: %w", fname, err)
		}
	}
	return nil
}

func (s *TranscriptStore) loadTranscriptFile(r io.Reader, fname string) error {
	reader := bufio.NewReaderSize(r, 64*1024)
	var line []byte
	oversized := false
	damaged := false
	lineNumber := 1
	var pos, start int64
	for {
		fragment, err := reader.ReadSlice('\n')
		pos += int64(len(fragment))
		if !oversized && len(fragment) > maxTranscriptLineBytes-len(line) {
			oversized = true
			line = nil
			slog.Warn("skipping oversized shell transcript line", "file", fname, "line", lineNumber, "max_bytes", maxTranscriptLineBytes)
		}
		if err == bufio.ErrBufferFull {
			if !oversized {
				line = append(line, fragment...)
			}
			continue
		}
		if err != nil && err != io.EOF {
			return fmt.Errorf("line %d: %w", lineNumber, err)
		}
		if err == io.EOF && pos == start {
			break
		}
		if oversized || err == io.EOF {
			damaged = true
		}
		if !oversized {
			data := fragment
			if len(line) != 0 {
				data = append(line, fragment...)
			}
			var ev TranscriptEntry
			if utf8.Valid(data) && json.Unmarshal(data, &ev) == nil && ev.validRecord() {
				s.indexEntry(ev, fname, start, len(data))
				s.mergeInMemoryLocked(ev, fname)
			} else {
				damaged = true
			}
		}
		if err == io.EOF {
			break
		}
		line = nil
		oversized = false
		lineNumber++
		start = pos
	}
	if damaged {
		slog.Warn("preserving damaged shell transcript without further appends", "file", fname)
		s.offsets[fname] = damagedTranscript
	} else {
		s.offsets[fname] = pos
	}
	return nil
}

// Recent returns up to limit recent merged transcript records (newest first).
func (s *TranscriptStore) Recent(limit int) []TranscriptRecord {
	if limit <= 0 || limit > maxInMemoryTranscripts {
		limit = 50
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]TranscriptRecord, 0, min(limit, len(s.order)))
	for i := len(s.order) - 1; i >= 0 && len(out) < limit; i-- {
		if rec, ok := s.records[s.order[i]]; ok {
			out = append(out, *rec)
		}
	}
	return out
}

// Rebuilt from retained JSONL on startup. Only two offsets per ID are
// needed to recover details outside the bounded UI cache.
type lineLocation struct {
	offset int64
	size   int
}
type recordLocation struct {
	file          string
	start, finish lineLocation
}

func (s *TranscriptStore) indexEntry(ev TranscriptEntry, file string, offset int64, size int) {
	loc := s.index[ev.ExecID]
	if ev.Phase == "start" {
		loc = recordLocation{file: file, start: lineLocation{offset, size}}
	} else {
		loc.file = file
		loc.finish = lineLocation{offset, size}
	}
	s.index[ev.ExecID] = loc
}

func (s *TranscriptStore) readIndexedLocked(id string, loc recordLocation) (TranscriptRecord, bool) {
	f, err := fsutil.OpenPrivateFile(filepath.Join(s.dir, loc.file), os.O_RDONLY)
	if err != nil {
		return TranscriptRecord{}, false
	}
	defer f.Close()
	var rec *TranscriptRecord
	for _, ref := range []struct {
		phase string
		lineLocation
	}{{"start", loc.start}, {"finish", loc.finish}} {
		if ref.size == 0 {
			continue
		}
		line := make([]byte, ref.size)
		var ev TranscriptEntry
		if _, err := f.ReadAt(line, ref.offset); err != nil || !utf8.Valid(line) || json.Unmarshal(line, &ev) != nil ||
			ev.ExecID != id || ev.Phase != ref.phase || !ev.validRecord() {
			return TranscriptRecord{}, false
		}
		rec = mergeTranscriptRecord(rec, ev, loc.file)
	}
	if rec == nil {
		return TranscriptRecord{}, false
	}
	return *rec, true
}

// Get returns a single merged transcript record by exec ID.
func (s *TranscriptStore) Get(execID string) (TranscriptRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec, ok := s.records[execID]; ok {
		return *rec, true
	}
	loc, ok := s.index[execID]
	if !ok {
		return TranscriptRecord{}, false
	}
	return s.readIndexedLocked(execID, loc)
}

// PruneOld removes expired daily records and their streams after active executions finish.
func (s *TranscriptStore) PruneOld(retentionDays int) {
	if retentionDays <= 0 {
		return
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -retentionDays)
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		fsutil.RecordStorageFailure("transcript retention scan failed")
		slog.Error("scan transcripts", "error", err)
		return
	}
	for _, e := range entries {
		name := e.Name()
		daily, suffix, ok := strings.Cut(name, ".jsonl")
		if e.IsDir() || !ok || !strings.HasPrefix(daily, "transcript-") || s.active[daily+".jsonl"] != 0 {
			continue
		}
		if suffix != "" && !isTranscriptOutputSuffix(suffix) {
			continue
		}
		date, part, numbered := strings.Cut(strings.TrimPrefix(daily, "transcript-"), "_")
		if numbered {
			if n, err := strconv.ParseUint(part, 10, 32); err != nil || len(part) != 8 || n == 0 {
				continue
			}
		}
		t, err := time.Parse("2006-01-02", date)
		if err == nil && t.Before(cutoff) {
			info, err := e.Info()
			if err == nil {
				err = os.Remove(filepath.Join(s.dir, name))
			}
			if err != nil {
				fsutil.RecordStorageFailure("transcript removal failed")
				slog.Error("prune transcript", "file", name, "error", err)
				continue
			}
			s.used -= info.Size()
			if suffix == "" {
				delete(s.offsets, name)
				for id, loc := range s.index {
					if loc.file == name {
						delete(s.index, id)
						if rec := s.records[id]; rec != nil {
							s.cachedBytes -= rec.stringBytes()
							delete(s.records, id)
						}
					}
				}
				s.order = slices.DeleteFunc(s.order, func(id string) bool { return s.records[id] == nil })
			}
		}
	}
}

func isTranscriptOutputSuffix(suffix string) bool {
	id, stream, ok := strings.Cut(strings.TrimPrefix(suffix, "-"), ".")
	if !strings.HasPrefix(suffix, "-") || !ok || (stream != "stdout" && stream != "stderr") {
		return false
	}
	_, err := httputil.ValidateUUID(id)
	return err == nil
}
