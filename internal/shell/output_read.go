package shell

import (
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/LORE-AILabs/tsgateway/internal/fsutil"
	"github.com/LORE-AILabs/tsgateway/internal/httputil"
)

// StreamSize returns the current byte size of a persisted transcript output stream.
func (s *TranscriptStore) StreamSize(fileName string) (int64, error) {
	if s == nil || fileName == "" || filepath.Base(fileName) != fileName {
		return 0, os.ErrNotExist
	}
	f, err := fsutil.OpenPrivateFile(filepath.Join(s.dir, fileName), os.O_RDONLY)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return 0, err
	}
	return info.Size(), nil
}

// ReadStreamSlice reads up to length bytes starting at offset from a persisted transcript
// output stream file. Safe while the stream is still being written to by a running job.
func (s *TranscriptStore) ReadStreamSlice(fileName string, offset, length int64) ([]byte, int64, error) {
	if s == nil || fileName == "" || filepath.Base(fileName) != fileName {
		return nil, 0, os.ErrNotExist
	}
	f, err := fsutil.OpenPrivateFile(filepath.Join(s.dir, fileName), os.O_RDONLY)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	total := info.Size()
	if offset >= total || length <= 0 {
		return nil, total, nil
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, total, err
	}
	want := min(length, total-offset)
	buf := make([]byte, want)
	var readTotal int
	for readTotal < len(buf) {
		n, rerr := f.Read(buf[readTotal:])
		readTotal += n
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return nil, total, rerr
		}
	}
	return buf[:readTotal], total, nil
}

// ReadJobOutput returns an incremental slice of a job's persisted stdout or stderr stream.
// Works for running and completed jobs across sync, async, and background modes, as well as
// historical jobs reloaded from TranscriptStore after pruning or restart.
func (r *Runner) ReadJobOutput(id, stream string, offset, length int64, encoding string) (JobOutputChunk, error) {
	stream = strings.ToLower(strings.TrimSpace(stream))
	if stream == "" {
		stream = "stdout"
	}
	if stream != "stdout" && stream != "stderr" {
		return JobOutputChunk{}, httputil.NewError(http.StatusBadRequest, "invalid_input", "stream must be stdout or stderr.")
	}
	encoding = strings.ToLower(strings.TrimSpace(encoding))
	if encoding == "" {
		encoding = "utf-8"
	}
	if encoding != "utf-8" && encoding != "base64" {
		return JobOutputChunk{}, httputil.NewError(http.StatusBadRequest, "invalid_input", "encoding must be utf-8 or base64.")
	}
	if offset < 0 {
		return JobOutputChunk{}, httputil.NewError(http.StatusBadRequest, "invalid_input", "offset must be >= 0.")
	}
	if length == 0 {
		length = DefaultJobOutputLength
	}
	if length < 1 || length > MaxJobOutputLength {
		return JobOutputChunk{}, httputil.NewError(http.StatusBadRequest, "invalid_input", fmt.Sprintf("length must be between 1 and %d.", MaxJobOutputLength))
	}

	if r.transcripts == nil {
		return JobOutputChunk{}, httputil.NewError(http.StatusInternalServerError, "transcript_unavailable", "Transcript store is not initialized.")
	}
	// Snapshot live status first. Look up the transcript only once, even
	// when it has aged out of both in-memory caches.
	r.mu.RLock()
	var status string
	if j := r.jobs[id]; j != nil {
		status = j.Status
	}
	r.mu.RUnlock()
	tr, hasTr := r.transcripts.Get(id)
	if status == "" {
		if !hasTr {
			return JobOutputChunk{}, httputil.NewError(http.StatusNotFound, "job_not_found", "")
		}
		status = inferTranscriptStatus(tr)
	}
	completed := status != "running" && status != "stopping"

	streamFile := tr.StdoutFile
	if stream == "stderr" {
		streamFile = tr.StderrFile
	}
	if streamFile == "" {
		return JobOutputChunk{}, httputil.NewError(http.StatusNotFound, "output_not_found", "Output stream is not available for this job.")
	}

	readLen := length
	if encoding == "utf-8" {
		readLen = max(length, utf8.UTFMax)
	}
	raw, totalBytes, err := r.transcripts.ReadStreamSlice(streamFile, offset, readLen)
	if int64(len(raw)) > length {
		_, size := utf8.DecodeRune(raw)
		raw = raw[:max(int(length), size)]
	}
	if err != nil {
		if os.IsNotExist(err) {
			return JobOutputChunk{}, httputil.NewError(http.StatusNotFound, "output_not_found", "Output stream file no longer exists.")
		}
		return JobOutputChunk{}, httputil.NewError(http.StatusInternalServerError, "output_read_failed", "Failed to read job output stream.")
	}

	effectiveOffset := min(offset, totalBytes)
	if encoding == "utf-8" && len(raw) > 0 && (!completed || effectiveOffset+int64(len(raw)) < totalBytes) {
		raw = trimIncompleteUTF8Suffix(raw)
	}

	returned := int64(len(raw))
	nextOffset := effectiveOffset + returned
	hasMore := nextOffset < totalBytes
	eof := completed && nextOffset >= totalBytes

	var data string
	var lossy bool
	if encoding == "base64" {
		data = base64.StdEncoding.EncodeToString(raw)
	} else {
		data = string(raw)
		lossy = !utf8.Valid(raw)
	}

	return JobOutputChunk{
		JobID:         id,
		Status:        status,
		Completed:     completed,
		Stream:        stream,
		Encoding:      encoding,
		Offset:        offset,
		Length:        length,
		ReturnedBytes: returned,
		NextOffset:    nextOffset,
		TotalBytes:    totalBytes,
		HasMore:       hasMore,
		EOF:           eof,
		Data:          data,
		EncodingLossy: lossy,
	}, nil
}

// ReadProcessOutput is the background-process alias for ReadJobOutput, returning 404 process_not_found
// when id does not correspond to a tracked or persisted background process.
func (r *Runner) ReadProcessOutput(id, stream string, offset, length int64, encoding string) (JobOutputChunk, error) {
	isBg := false
	if _, ok := r.GetProcess(id); ok {
		isBg = true
	} else if r.transcripts != nil {
		if tr, ok := r.transcripts.Get(id); ok && tr.Mode == "background" {
			isBg = true
		}
	}
	if !isBg {
		return JobOutputChunk{}, httputil.NewError(http.StatusNotFound, "process_not_found", "")
	}
	return r.ReadJobOutput(id, stream, offset, length, encoding)
}

func inferTranscriptStatus(tr TranscriptRecord) string {
	switch {
	case tr.OutputIncomplete || tr.TranscriptIncomplete || !tr.Completed:
		return "failed"
	case tr.Status != "":
		return tr.Status
	case tr.TimedOut:
		return "timed_out"
	case tr.KilledReason != "":
		return "killed"
	case tr.Error != "":
		return "failed"
	case tr.ExitCode != nil && *tr.ExitCode != 0:
		return "failed"
	default:
		return "completed"
	}
}

// trimIncompleteUTF8Suffix trims up to 3 trailing bytes if they form an incomplete
// multi-byte UTF-8 sequence at the end of a chunk, preventing spurious U+FFFD splits
// across incremental reads. An incomplete first rune consumes no bytes.
func trimIncompleteUTF8Suffix(b []byte) []byte {
	n := len(b)
	if n == 0 {
		return b
	}
	maxBack := min(3, n)
	for k := 1; k <= maxBack; k++ {
		c := b[n-k]
		if c < 0x80 {
			// Trailing byte is ASCII or we already passed a complete rune.
			return b
		}
		if c&0xC0 == 0x80 {
			// Continuation byte; keep scanning backwards for the lead byte.
			continue
		}
		var expected int
		switch {
		case c&0xE0 == 0xC0:
			expected = 2
		case c&0xF0 == 0xE0:
			expected = 3
		case c&0xF8 == 0xF0:
			expected = 4
		default:
			// Invalid lead byte (0xF8..0xFF); do not trim.
			return b
		}
		if k < expected && !utf8.FullRune(b[n-k:]) {
			return b[:n-k]
		}
		return b
	}
	return b
}

func restoredJob(tr TranscriptRecord) JobRecord {
	started, _ := time.Parse(time.RFC3339Nano, tr.StartedAt)
	job := JobRecord{
		ID:                     tr.ExecID,
		Mode:                   tr.Mode,
		Label:                  tr.Label,
		Status:                 inferTranscriptStatus(tr),
		RunAsUser:              tr.RunAsUser,
		WorkingDir:             tr.WorkingDir,
		PID:                    tr.PID,
		StartedAt:              started,
		DurationMS:             tr.DurationMS,
		ExitCode:               tr.ExitCode,
		TimedOut:               tr.TimedOut,
		KilledReason:           tr.KilledReason,
		Stdout:                 tr.Stdout,
		StdoutBytes:            tr.StdoutBytes,
		StdoutTruncated:        tr.StdoutTruncated,
		StdoutSHA256:           tr.StdoutSHA256,
		Stderr:                 tr.Stderr,
		StderrBytes:            tr.StderrBytes,
		StderrTruncated:        tr.StderrTruncated,
		StderrSHA256:           tr.StderrSHA256,
		OutputIncomplete:       tr.OutputIncomplete,
		OutputEncodingLossy:    tr.OutputEncodingLossy,
		TerminationUnconfirmed: tr.TerminationUnconfirmed,
		TranscriptIncomplete:   tr.TranscriptIncomplete || !tr.Completed,
		TranscriptFile:         tr.File,
		Error:                  tr.Error,
		ApprovalRequestID:      tr.ApprovalRequestID,
	}
	if finished, err := time.Parse(time.RFC3339Nano, tr.FinishedAt); err == nil {
		job.FinishedAt = &finished
	}
	return job
}
