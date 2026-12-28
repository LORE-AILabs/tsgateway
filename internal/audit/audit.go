package audit

import (
	"encoding/json"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/LORE-AILabs/tsgateway/internal/fsutil"
	"github.com/LORE-AILabs/tsgateway/internal/shell"
)

const (
	maxFileBytes = 2 * 1024 * 1024 // 2 MiB per log file
	maxBackups   = 5
	ringCapacity = 500
)

// Event is a structured audit record. It must NEVER contain tokens, API keys, prompts, or response bodies.
type Event struct {
	RequesterID    string              `json:"requester_id,omitempty"`
	ApprovalID     string              `json:"approval_id,omitempty"`
	ApprovalSource string              `json:"approval_source,omitempty"`
	Timestamp      string              `json:"ts"`
	Kind           string              `json:"kind"` // "request", "auth_denied", "lifecycle", "exposure", "config", "admin"
	Service        string              `json:"service,omitempty"`
	Method         string              `json:"method,omitempty"`
	Path           string              `json:"path,omitempty"`
	Status         int                 `json:"status,omitempty"`
	ErrorCode      string              `json:"error,omitempty"`
	LatencyMS      int64               `json:"latency_ms,omitempty"`
	TokenLabel     string              `json:"token,omitempty"`
	TailscaleUser  string              `json:"tailscale_user,omitempty"`
	VerifiedUser   string              `json:"verified_user,omitempty"`
	VerifiedNode   string              `json:"verified_node,omitempty"`
	Transport      string              `json:"transport,omitempty"`
	TokenID        string              `json:"token_id,omitempty"`
	Action         string              `json:"action,omitempty"`
	Detail         string              `json:"detail,omitempty"`
	ShellWorkDir   *shell.WorkDirAudit `json:"shell_workdir,omitempty"`
}

// Logger writes rotating JSONL audit records and maintains an in-memory ring buffer for the Admin UI.
type Logger struct {
	mu       sync.Mutex
	path     string
	file     *os.File
	written  int64
	ring     []Event
	ringNext int
	ringFull bool
}

// Open initializes an audit logger at path (empty path creates an in-memory-only logger for tests).
func Open(path string) (*Logger, error) {
	l := &Logger{
		path: path,
		ring: make([]Event, ringCapacity),
	}
	if path == "" {
		return l, nil
	}
	if err := fsutil.EnsurePrivateDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	if err := l.openFile(); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *Logger) openFile() error {
	f, err := fsutil.OpenPrivateFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	l.file = f
	l.written = info.Size()
	return nil
}

func (l *Logger) rotateLocked() error {
	if l.file != nil {
		err := l.file.Close()
		l.file = nil
		if err != nil {
			return err
		}
	}
	if err := fsutil.RotateLog(l.path, maxBackups); err != nil {
		return err
	}
	return l.openFile()
}

// Record appends an audit event to both the in-memory ring buffer and rotating JSONL file.
func (l *Logger) Record(ev Event) {
	if l == nil {
		return
	}
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return
	}
	line = append(line, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()

	l.ring[l.ringNext] = ev
	l.ringNext = (l.ringNext + 1) % ringCapacity
	if l.ringNext == 0 {
		l.ringFull = true
	}

	if l.path == "" {
		return
	}
	if l.file == nil {
		if err := l.openFile(); err != nil {
			fsutil.RecordStorageFailure("audit open failed")
			log.Printf("Open audit log: %v", err)
			return
		}
	}
	if l.written+int64(len(line)) > maxFileBytes {
		if err := l.rotateLocked(); err != nil {
			fsutil.RecordStorageFailure("audit rotation failed")
			log.Printf("Reopen audit log after rotation: %v", err)
			return
		}
	}
	if l.file != nil {
		n, err := l.file.Write(line)
		if err == nil && n != len(line) {
			err = io.ErrShortWrite
		}
		if err != nil {
			fsutil.RecordStorageFailure("audit write failed")
			log.Printf("Write audit log: %v", err)
		}
		l.written += int64(n)
	}
}

// Recent returns up to limit recent events (newest first), optionally filtered by kind and/or service.
func (l *Logger) Recent(limit int, kind, service string) []Event {
	if l == nil {
		return nil
	}
	if limit <= 0 || limit > ringCapacity {
		limit = 200
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	total := l.ringNext
	if l.ringFull {
		total = ringCapacity
	}
	out := make([]Event, 0, min(limit, total))
	for i := 0; i < total && len(out) < limit; i++ {
		idx := (l.ringNext - 1 - i + ringCapacity) % ringCapacity
		ev := l.ring[idx]
		if kind != "" && ev.Kind != kind {
			continue
		}
		if service != "" && ev.Service != service {
			continue
		}
		out = append(out, ev)
	}
	return out
}

// Close closes the underlying log file.
func (l *Logger) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		err := l.file.Close()
		l.file = nil
		return err
	}
	return nil
}
