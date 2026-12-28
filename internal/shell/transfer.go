package shell

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/LORE-AILabs/tsgateway/internal/config"
	"github.com/LORE-AILabs/tsgateway/internal/httputil"
)

const (
	DefaultTransferChunkBytes = 1024 * 1024
	MinTransferChunkBytes     = 64 * 1024
	MaxTransferChunkBytes     = 4 * 1024 * 1024
	MaxTransferFileBytes      = 2 * 1024 * 1024 * 1024 // 2 GiB
	MaxTransferChunks         = 32768
	MaxActiveUploadSessions   = 16
	MaxUploadStagingBytes     = 4 << 30
	MinUploadFreeBytes        = transcriptFreeMargin + maxTranscriptJobBytes
	DefaultUploadSessionTTL   = 1 * time.Hour
	MaxTransferPathDepth      = 32
	MaxTransferPathUTF16      = 200
)

// UploadInitRequest is the JSON body for POST /shell/files/uploads.
type UploadInitRequest struct {
	Path      string `json:"path"`
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256"`
	ChunkSize int64  `json:"chunk_size,omitempty"`
	Overwrite bool   `json:"overwrite,omitempty"`
}

// UploadSessionInfo describes an active or resumable chunked upload session.
type UploadSessionInfo struct {
	UploadID       string    `json:"upload_id"`
	Path           string    `json:"path"`
	Size           int64     `json:"size"`
	SHA256         string    `json:"sha256"`
	ChunkSize      int64     `json:"chunk_size"`
	TotalChunks    int       `json:"total_chunks"`
	ReceivedChunks []int     `json:"received_chunks"`
	MissingChunks  []int     `json:"missing_chunks"`
	ReceivedBytes  int64     `json:"received_bytes"`
	Overwrite      bool      `json:"overwrite"`
	Status         string    `json:"status"`
	CreatedAt      time.Time `json:"created_at"`
	ExpiresAt      time.Time `json:"expires_at"`
}

// UploadChunkResult is returned by PUT /shell/files/uploads/{id}/chunks/{index}.
type UploadChunkResult struct {
	UploadID            string `json:"upload_id"`
	ChunkIndex          int    `json:"chunk_index"`
	Offset              int64  `json:"offset"`
	BytesWritten        int64  `json:"bytes_written"`
	ChunkSHA256         string `json:"chunk_sha256"`
	ReceivedChunksCount int    `json:"received_chunks_count"`
	TotalChunks         int    `json:"total_chunks"`
	ReceivedBytes       int64  `json:"received_bytes"`
	Complete            bool   `json:"complete"`
}

// UploadCommitResult is returned by POST /shell/files/uploads/{id}/commit.
type UploadCommitResult struct {
	OK          bool      `json:"ok"`
	UploadID    string    `json:"upload_id"`
	Path        string    `json:"path"`
	Size        int64     `json:"size"`
	SHA256      string    `json:"sha256"`
	CommittedAt time.Time `json:"committed_at"`
}

// UploadIncompleteError is returned when CommitUpload is called while chunks are still missing.
type UploadIncompleteError struct {
	MissingChunks []int
	Detail        string
}

func (e *UploadIncompleteError) Error() string {
	if e.Detail != "" {
		return "upload_incomplete: " + e.Detail
	}
	return "upload_incomplete"
}

// FileStatResult is returned by GET /shell/files/stat.
type FileStatResult struct {
	Path    string    `json:"path"`
	Size    int64     `json:"size"`
	SHA256  string    `json:"sha256"`
	ModTime time.Time `json:"mod_time"`
}

// FileDownloadChunk holds one chunk read from GET /shell/files/download.
type FileDownloadChunk struct {
	Path          string
	Size          int64
	Offset        int64
	ReturnedBytes int64
	NextOffset    int64
	EOF           bool
	ChunkSHA256   string
	FileSHA256    string
	Data          []byte
}

// transferRoot abstracts OS-safe, symlink/junction-proof file operations confined
// strictly within the enrolled /shell working directory (e.g., D:\work).
type transferRoot interface {
	Close()
	StagingDir() (string, error)
	TargetExists(parts []string) (exists bool, isDir bool, err error)
	CreateStaging(stagingName string, identity *os.FileInfo) error
	WriteStagingAt(stagingName string, offset int64, data []byte, identity os.FileInfo, check func() error) error
	HashStaging(stagingName string, identity os.FileInfo, check func() error) (size int64, sha string, err error)
	RemoveStaging(stagingName string) error
	CleanupStagingParts(keep map[string]bool) (int, error)
	CommitStaging(stagingName string, targetParts []string, overwrite bool, check func() error) error
	OpenForRead(parts []string) (file *os.File, size int64, modTime time.Time, err error)
}

func isStagingPartFile(name string) bool {
	if len(name) <= len(".part") || !strings.HasSuffix(strings.ToLower(name), ".part") {
		return false
	}
	return validateComponent(name) == nil
}

type uploadSession struct {
	mu          sync.Mutex
	identity    os.FileInfo
	cfg         config.ShellConfig // original enrollment, including for cleanup retries
	written     int64              // unique chunk bytes, guarded by transferManager.spaceMu
	epoch       uint64
	id          string
	path        string
	parts       []string
	stagingName string
	size        int64
	sha256      string
	chunkSize   int64
	totalChunks int
	received    []bool
	overwrite   bool
	status      string // "uploading", "committed", "aborted", "expired", "failed", "cleanup_pending"
	createdAt   time.Time
	expiresAt   time.Time
}

func (s *uploadSession) expectedChunkLen(index int) (offset int64, length int64, ok bool) {
	if index < 0 || index >= s.totalChunks {
		return 0, 0, false
	}
	offset = int64(index) * s.chunkSize
	length = min(s.chunkSize, s.size-offset)
	return offset, length, true
}

func (s *uploadSession) snapshotLocked() UploadSessionInfo {
	received := make([]int, 0, s.totalChunks)
	missing := make([]int, 0, s.totalChunks)
	var receivedBytes int64
	for i := 0; i < s.totalChunks; i++ {
		_, clen, _ := s.expectedChunkLen(i)
		if s.received[i] {
			received = append(received, i)
			receivedBytes += clen
		} else {
			missing = append(missing, i)
		}
	}
	return UploadSessionInfo{
		UploadID:       s.id,
		Path:           s.path,
		Size:           s.size,
		SHA256:         s.sha256,
		ChunkSize:      s.chunkSize,
		TotalChunks:    s.totalChunks,
		ReceivedChunks: received,
		MissingChunks:  missing,
		ReceivedBytes:  receivedBytes,
		Overwrite:      s.overwrite,
		Status:         s.status,
		CreatedAt:      s.createdAt,
		ExpiresAt:      s.expiresAt,
	}
}

type transferManager struct {
	mu               sync.Mutex
	sessions         map[string]*uploadSession
	ttl              time.Duration
	spaceMu          sync.Mutex // serialize space checks with staging creation and writes
	free             func(string) (uint64, error)
	sweepOnce        sync.Once
	retryOrphans     bool
	onCleanupFailure func(id, reason string)
}

func newTransferManager() *transferManager {
	return &transferManager{
		sessions: make(map[string]*uploadSession),
		ttl:      DefaultUploadSessionTTL,
		free:     availableSpace,
	}
}

// validateTransferPath validates a caller-supplied relative path under the enrolled /shell root.
// Rejects traversal, drive prefixes, absolute/UNC paths, control characters, reserved device names,
// excessive depth/length, and Gateway-internal staging/script directories.
func validateTransferPath(raw string) ([]string, string, error) {
	if raw == "" {
		return nil, "", httputil.NewError(http.StatusBadRequest, "invalid_path", "path is required.")
	}
	if !utf8.ValidString(raw) {
		return nil, "", httputil.NewError(http.StatusBadRequest, "invalid_path", "path must be valid UTF-8.")
	}
	parts, err := splitWorkDir(raw)
	if err != nil || len(parts) == 0 {
		return nil, "", httputil.NewError(http.StatusBadRequest, "invalid_path", "path must be a safe relative path under the configured /shell working directory.")
	}
	if len(parts) > MaxTransferPathDepth {
		return nil, "", httputil.NewError(http.StatusBadRequest, "invalid_path", fmt.Sprintf("path depth exceeds maximum (%d).", MaxTransferPathDepth))
	}
	first := strings.ToLower(parts[0])
	if first == internalScriptsDirName || first == internalUploadsDirName {
		return nil, "", httputil.NewError(http.StatusBadRequest, "invalid_path", "path targets a reserved gateway internal directory.")
	}
	norm := strings.Join(parts, "/")
	if len(utf16.Encode([]rune(norm))) > MaxTransferPathUTF16 {
		return nil, "", httputil.NewError(http.StatusBadRequest, "invalid_path", fmt.Sprintf("path length exceeds maximum (%d UTF-16 code units).", MaxTransferPathUTF16))
	}
	return parts, norm, nil
}

func validateSHA256Hex(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if len(s) != 64 {
		return "", httputil.NewError(http.StatusBadRequest, "invalid_input", "sha256 must be a 64-character hex digest.")
	}
	if _, err := hex.DecodeString(s); err != nil {
		return "", httputil.NewError(http.StatusBadRequest, "invalid_input", "sha256 must be valid hexadecimal.")
	}
	return s, nil
}

// pathsOverlap reports whether a and b refer to the same directory or one is nested inside the other.
func pathsOverlap(a, b string) bool {
	if strings.TrimSpace(a) == "" || strings.TrimSpace(b) == "" {
		return false
	}
	absA, errA := filepath.Abs(a)
	absB, errB := filepath.Abs(b)
	if errA != nil || errB != nil {
		return true
	}
	if evalA, err := filepath.EvalSymlinks(absA); err == nil {
		absA = evalA
	}
	if evalB, err := filepath.EvalSymlinks(absB); err == nil {
		absB = evalB
	}
	cleanA := filepath.Clean(absA)
	cleanB := filepath.Clean(absB)
	if runtime.GOOS == "windows" {
		cleanA = strings.ToLower(cleanA)
		cleanB = strings.ToLower(cleanB)
	}
	if cleanA == cleanB {
		return true
	}
	sep := string(os.PathSeparator)
	return strings.HasPrefix(cleanA, cleanB+sep) || strings.HasPrefix(cleanB, cleanA+sep)
}

func (r *Runner) SetProtectedStateDir(dir string) {
	r.mu.Lock()
	r.protectedStateDir = strings.TrimSpace(dir)
	r.mu.Unlock()
}

func (r *Runner) SetUploadSessionTTL(d time.Duration) {
	if r.transfers == nil || d <= 0 {
		return
	}
	r.transfers.mu.Lock()
	r.transfers.ttl = d
	r.transfers.mu.Unlock()
}

func (r *Runner) openVerifiedTransferRoot() (transferRoot, error) {
	r.mu.RLock()
	cfg := r.cfg
	stateDir := r.protectedStateDir
	workDirBlocked := r.workDirBlocked
	r.mu.RUnlock()

	if !cfg.Enabled || strings.TrimSpace(cfg.WorkingDir) == "" {
		return nil, httputil.NewError(http.StatusServiceUnavailable, "shell_not_configured", "/shell working directory is not configured.")
	}
	if workDirBlocked {
		return nil, rejectWorkDir("admission", "root_requires_verification", unavailableWorkDir, true, nil).apiError()
	}
	return openTransferRoot(r.backend, cfg, stateDir)
}

// Transfers are admitted under the same epoch as launches. Keep slow I/O
// outside the runner and map locks. A stop can revoke admission immediately
// and report outstanding operations even if a system call is stalled.
type transferOp struct {
	r      *Runner
	epoch  uint64
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
}

func (r *Runner) trackTransferLocked() *transferOp {
	ctx, cancel := context.WithCancel(context.Background())
	op := &transferOp{r, r.epoch, ctx, cancel, make(chan struct{})}
	if r.transferOps == nil {
		r.transferOps = make(map[*transferOp]bool)
	}
	r.transferOps[op] = true
	return op
}

func (r *Runner) beginTransfer(epoch uint64) (*transferOp, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.disabled || r.restartPaused || r.epoch != epoch || !r.cfg.Enabled || r.workDirBlocked {
		return nil, transferDisabled()
	}
	return r.trackTransferLocked(), nil
}

// BeginFileRequest covers HTTP body reads and response writes as well as
// the operation itself, so a request cannot straddle two approval periods.
func (r *Runner) BeginFileRequest(epoch uint64, interrupt func()) (func(), error) {
	op, err := r.beginTransfer(epoch)
	if err != nil {
		return nil, err
	}
	interrupted := make(chan struct{})
	stop := context.AfterFunc(op.ctx, func() { defer close(interrupted); interrupt() })
	return func() {
		if !stop() {
			<-interrupted
		}
		op.finish()
	}, nil
}

func transferDisabled() error {
	return httputil.NewError(http.StatusServiceUnavailable, "shell_disabled", "File transfer admission closed.")
}

func (op *transferOp) check() error {
	op.r.mu.RLock()
	defer op.r.mu.RUnlock()
	if op.ctx.Err() != nil || op.r.epoch != op.epoch || op.r.disabled || op.r.restartPaused || op.r.workDirBlocked {
		return transferDisabled()
	}
	return nil
}

func (op *transferOp) finish() {
	op.r.mu.Lock()
	delete(op.r.transferOps, op)
	op.cancel()
	close(op.done)
	drained := op.r.disabled && len(op.r.transferOps) == 0
	op.r.mu.Unlock()
	if drained {
		op.r.notifyChange()
	}
}

type checkedReader struct {
	source io.Reader
	check  func() error
}

func (c checkedReader) Read(p []byte) (int, error) {
	if err := c.check(); err != nil {
		return 0, err
	}
	return c.source.Read(p)
}

// checkSpace accounts for outstanding writes, including holes when the last
// chunk arrives first. Hold spaceMu through the write and accounting update.
func (m *transferManager) checkSpace(root transferRoot, extra int64, init bool) error {
	m.mu.Lock()
	total, needed := extra, extra
	for _, s := range m.sessions {
		total += s.size
		needed += s.size - s.written
	}
	full := len(m.sessions) >= MaxActiveUploadSessions
	pending := m.retryOrphans
	m.mu.Unlock()
	if init && full {
		return httputil.NewError(http.StatusTooManyRequests, "too_many_uploads", fmt.Sprintf("maximum %d concurrent upload sessions reached.", MaxActiveUploadSessions))
	}
	if init && (total > MaxUploadStagingBytes || pending) {
		return httputil.NewError(http.StatusInsufficientStorage, "upload_staging_limit", "Upload staging capacity exceeded or cleanup pending.")
	}
	dir, err := root.StagingDir()
	if err != nil {
		return err
	}
	free, err := m.free(dir)
	if err != nil {
		return httputil.NewError(http.StatusServiceUnavailable, "upload_space_unavailable", "Cannot check staging volume free space.")
	}
	if free < MinUploadFreeBytes+uint64(needed) {
		return httputil.NewError(http.StatusInsufficientStorage, "insufficient_storage", "Insufficient staging volume free space.")
	}
	return nil
}

// Never wait for a session mutex while holding the map lock.
func (m *transferManager) release(s *uploadSession) {
	remove := s.status != "uploading" && s.status != "cleanup_pending"
	s.mu.Unlock()
	if remove {
		m.mu.Lock()
		if m.sessions[s.id] == s {
			delete(m.sessions, s.id)
		}
		m.mu.Unlock()
	}
}

func (r *Runner) SetUploadCleanupAuditHook(hook func(id, reason string)) {
	r.transfers.mu.Lock()
	defer r.transfers.mu.Unlock()
	r.transfers.onCleanupFailure = hook
}

func (r *Runner) auditUploadCleanupFailure(id, reason string) {
	r.transfers.mu.Lock()
	hook := r.transfers.onCleanupFailure
	r.transfers.mu.Unlock()
	if hook != nil {
		hook(id, reason)
	}
}

// removeUpload runs with the session locked. Keep failed removals inactive
// but charged to both limits until deletion (or absence) is confirmed.
func (r *Runner) removeUpload(s *uploadSession, reason string) error {
	r.mu.RLock()
	stateDir := r.protectedStateDir
	r.mu.RUnlock()
	root, err := openTransferRoot(r.backend, s.cfg, stateDir)
	if err == nil {
		err = root.RemoveStaging(s.stagingName)
		root.Close()
		if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
	}
	s.status = reason
	if err != nil {
		s.status = "cleanup_pending"
		r.auditUploadCleanupFailure(s.id, reason)
		return httputil.NewError(http.StatusInternalServerError, "upload_cleanup_failed", "Staging cleanup will be retried.")
	}
	return nil
}

func (r *Runner) snapshotUploads() map[string]*uploadSession {
	if r.transfers == nil {
		return nil
	}
	r.transfers.mu.Lock()
	defer r.transfers.mu.Unlock()
	return maps.Clone(r.transfers.sessions)
}

func (r *Runner) pruneExpiredUploads(now time.Time) {
	r.sweepUploads(now, false)
}

func (r *Runner) sweepUploads(now time.Time, retry bool) {
	for _, s := range r.snapshotUploads() {
		if !s.mu.TryLock() {
			continue
		}
		if s.status == "uploading" && now.After(s.expiresAt) {
			r.removeUpload(s, "expired")
		} else if retry && s.status == "cleanup_pending" {
			r.removeUpload(s, "retry")
		}
		r.transfers.release(s)
	}
}

func (r *Runner) startUploadSweep() {
	m := r.transfers
	m.sweepOnce.Do(func() {
		go func() {
			ticker := time.NewTicker(time.Minute)
			defer ticker.Stop()
			for {
				select {
				case <-r.shutdownCh:
					return
				case now := <-ticker.C:
					m.mu.Lock()
					retry, count := m.retryOrphans, len(m.sessions)
					m.mu.Unlock()
					if count == 0 && !retry {
						continue
					}
					op, err := r.beginTransfer(r.AdmissionEpoch())
					if err != nil {
						continue
					}
					r.sweepUploads(now, true)
					if retry {
						r.CleanupOrphanedUploads()
					}
					op.finish()
				}
			}
		}()
	})
}

func (r *Runner) cleanUploads(all map[string]*uploadSession) {
	for _, s := range all {
		s.mu.Lock()
		if s.status == "uploading" || s.status == "cleanup_pending" {
			r.removeUpload(s, "aborted")
		}
		r.transfers.release(s)
	}
}

func (r *Runner) cancelTransfersLocked() {
	for op := range r.transferOps {
		op.cancel()
	}
	r.startUploadCleanupLocked()
}

func (r *Runner) startUploadCleanupLocked() {
	if old := r.snapshotUploads(); len(old) > 0 {
		op := r.trackTransferLocked()
		go func() { defer op.finish(); r.cleanUploads(old) }()
	}
}

// CleanupOrphanedUploads removes leftover .part files inside <root>/.tgw-uploads
// that do not belong to any active in-memory upload session (for example after
// a Gateway restart or unexpected exit). Fail-closed when /shell is disabled,
// working_dir is unconfigured/blocked, or overlaps protectedStateDir.
func (r *Runner) CleanupOrphanedUploads() int {
	m := r.transfers
	m.spaceMu.Lock() // no new .part may appear after taking the keep snapshot
	defer m.spaceMu.Unlock()
	if !r.Config().Enabled {
		return 0
	}
	var removed int
	root, err := r.openVerifiedTransferRoot()
	if err == nil {
		keep := make(map[string]bool)
		for _, s := range r.snapshotUploads() {
			keep[strings.ToLower(s.stagingName)] = true
		}
		removed, err = root.CleanupStagingParts(keep)
		root.Close()
	}
	m.mu.Lock()
	m.retryOrphans = err != nil
	m.mu.Unlock()
	if err != nil {
		r.auditUploadCleanupFailure("", "orphaned")
		r.startUploadSweep()
	}
	return removed
}

// InitUpload creates a new resumable chunked upload session targeting a path inside the enrolled /shell root.
func (r *Runner) InitUpload(req UploadInitRequest) (UploadSessionInfo, error) {
	op, err := r.beginTransfer(r.AdmissionEpoch())
	if err != nil {
		return UploadSessionInfo{}, err
	}
	defer op.finish()

	parts, normPath, err := validateTransferPath(req.Path)
	if err != nil {
		return UploadSessionInfo{}, err
	}
	if req.Size < 0 || req.Size > MaxTransferFileBytes {
		return UploadSessionInfo{}, httputil.NewError(http.StatusBadRequest, "invalid_input", fmt.Sprintf("size must be between 0 and %d bytes.", MaxTransferFileBytes))
	}
	wantSHA, err := validateSHA256Hex(req.SHA256)
	if err != nil {
		return UploadSessionInfo{}, err
	}
	chunkSize := req.ChunkSize
	if chunkSize == 0 {
		chunkSize = DefaultTransferChunkBytes
	}
	if chunkSize < MinTransferChunkBytes || chunkSize > MaxTransferChunkBytes {
		return UploadSessionInfo{}, httputil.NewError(http.StatusBadRequest, "invalid_input", fmt.Sprintf("chunk_size must be between %d and %d bytes.", MinTransferChunkBytes, MaxTransferChunkBytes))
	}
	totalChunks := 0
	if req.Size > 0 {
		n := (req.Size + chunkSize - 1) / chunkSize
		if n > MaxTransferChunks {
			return UploadSessionInfo{}, httputil.NewError(http.StatusBadRequest, "invalid_input", fmt.Sprintf("file requires more than %d chunks; increase chunk_size.", MaxTransferChunks))
		}
		totalChunks = int(n)
	}

	now := time.Now().UTC()
	r.pruneExpiredUploads(now)

	root, err := r.openVerifiedTransferRoot()
	if err != nil {
		return UploadSessionInfo{}, err
	}
	defer root.Close()

	exists, isDir, err := root.TargetExists(parts)
	if err != nil {
		return UploadSessionInfo{}, err
	}
	if exists {
		if isDir {
			return UploadSessionInfo{}, httputil.NewError(http.StatusBadRequest, "invalid_path", "target path is an existing directory.")
		}
		if !req.Overwrite {
			return UploadSessionInfo{}, httputil.NewError(http.StatusConflict, "file_exists", "target file already exists and overwrite is false.")
		}
	}

	id, err := newShellUUID()
	if err != nil {
		return UploadSessionInfo{}, httputil.NewError(http.StatusInternalServerError, "internal_error", "failed to generate upload id")
	}
	stagingName := id + ".part"

	sess := &uploadSession{
		id:          id,
		epoch:       op.epoch,
		path:        normPath,
		parts:       parts,
		stagingName: stagingName,
		size:        req.Size,
		sha256:      wantSHA,
		chunkSize:   chunkSize,
		totalChunks: totalChunks,
		received:    make([]bool, totalChunks),
		overwrite:   req.Overwrite,
		status:      "uploading",
		createdAt:   now,
	}
	m := r.transfers
	m.spaceMu.Lock()
	defer m.spaceMu.Unlock()
	if err := op.check(); err != nil {
		return UploadSessionInfo{}, err
	}
	if err := m.checkSpace(root, req.Size, true); err != nil {
		return UploadSessionInfo{}, err
	}
	sess.mu.Lock() // private until published
	defer m.release(sess)
	r.mu.RLock()
	if r.disabled || r.epoch != op.epoch || r.restartPaused {
		r.mu.RUnlock()
		return UploadSessionInfo{}, transferDisabled()
	}
	sess.cfg = r.cfg
	m.mu.Lock()
	sess.expiresAt = now.Add(m.ttl)
	m.sessions[id] = sess
	m.mu.Unlock()
	r.mu.RUnlock()
	r.startUploadSweep()
	if err := op.check(); err != nil {
		return UploadSessionInfo{}, err
	}
	if err := root.CreateStaging(stagingName, &sess.identity); err != nil {
		sess.status = "failed"
		return UploadSessionInfo{}, err
	}
	if err := op.check(); err != nil {
		return UploadSessionInfo{}, err
	}
	info := sess.snapshotLocked()
	return info, nil
}

// GetUpload returns the current progress of an upload session for resume discovery.
func (r *Runner) GetUpload(uploadID string) (UploadSessionInfo, error) {
	r.transfers.mu.Lock()
	sess, ok := r.transfers.sessions[uploadID]
	r.transfers.mu.Unlock()
	if !ok {
		return UploadSessionInfo{}, httputil.NewError(http.StatusNotFound, "upload_not_found", "")
	}
	op, err := r.beginTransfer(sess.epoch)
	if err != nil {
		return UploadSessionInfo{}, err
	}
	defer op.finish()
	r.pruneExpiredUploads(time.Now().UTC())
	sess.mu.Lock()
	defer r.transfers.release(sess)
	if sess.status != "uploading" || sess.epoch != r.AdmissionEpoch() {
		return UploadSessionInfo{}, httputil.NewError(http.StatusNotFound, "upload_not_found", "")
	}
	return sess.snapshotLocked(), nil
}

// WriteUploadChunk stores a single chunk of an active upload session idempotently,
// verifying exact chunk length and optional X-Chunk-SHA256 digest.
func (r *Runner) WriteUploadChunk(uploadID string, chunkIndex int, body io.Reader, expectedChunkSHA string) (UploadChunkResult, error) {
	op, err := r.beginTransfer(r.AdmissionEpoch())
	if err != nil {
		return UploadChunkResult{}, err
	}
	defer op.finish()

	now := time.Now().UTC()
	r.pruneExpiredUploads(now)

	var wantChunkSHA string
	if strings.TrimSpace(expectedChunkSHA) != "" {
		var err error
		wantChunkSHA, err = validateSHA256Hex(expectedChunkSHA)
		if err != nil {
			return UploadChunkResult{}, httputil.NewError(http.StatusBadRequest, "invalid_input", "X-Chunk-SHA256 must be a 64-character hex digest.")
		}
	}

	r.transfers.mu.Lock()
	sess, ok := r.transfers.sessions[uploadID]
	ttl := r.transfers.ttl
	r.transfers.mu.Unlock()
	if !ok {
		return UploadChunkResult{}, httputil.NewError(http.StatusNotFound, "upload_not_found", "")
	}
	if ttl <= 0 {
		ttl = DefaultUploadSessionTTL
	}

	offset, expectedLen, validIdx := sess.expectedChunkLen(chunkIndex)
	if !validIdx {
		return UploadChunkResult{}, httputil.NewError(http.StatusBadRequest, "invalid_chunk_index", fmt.Sprintf("chunk index %d is out of range (total_chunks=%d).", chunkIndex, sess.totalChunks))
	}

	data, err := io.ReadAll(io.LimitReader(checkedReader{body, op.check}, expectedLen+1))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return UploadChunkResult{}, httputil.NewError(http.StatusRequestEntityTooLarge, "body_too_large", "")
		}
		return UploadChunkResult{}, httputil.NewError(http.StatusRequestTimeout, "request_timeout", "failed to read chunk body")
	}
	if int64(len(data)) != expectedLen {
		return UploadChunkResult{}, httputil.NewError(http.StatusBadRequest, "invalid_chunk_size", fmt.Sprintf("expected %d bytes for chunk %d, got %d.", expectedLen, chunkIndex, len(data)))
	}

	sum := sha256.Sum256(data)
	chunkSHA := hex.EncodeToString(sum[:])
	if wantChunkSHA != "" && chunkSHA != wantChunkSHA {
		return UploadChunkResult{}, httputil.NewError(http.StatusBadRequest, "checksum_mismatch", "chunk SHA-256 does not match X-Chunk-SHA256.")
	}

	sess.mu.Lock()
	defer r.transfers.release(sess)
	if sess.status != "uploading" || sess.epoch != r.AdmissionEpoch() {
		return UploadChunkResult{}, httputil.NewError(http.StatusConflict, "upload_not_active", fmt.Sprintf("upload session is %s.", sess.status))
	}
	if time.Now().UTC().After(sess.expiresAt) {
		r.removeUpload(sess, "expired")
		return UploadChunkResult{}, httputil.NewError(http.StatusNotFound, "upload_not_found", "upload session expired.")
	}

	root, err := r.openVerifiedTransferRoot()
	if err != nil {
		return UploadChunkResult{}, err
	}
	defer root.Close()

	m := r.transfers
	m.spaceMu.Lock()
	defer m.spaceMu.Unlock()
	var extra int64
	if sess.received[chunkIndex] {
		extra = expectedLen // a rewrite isn't included in the unwritten budget
	}
	if err := m.checkSpace(root, extra, false); err != nil {
		return UploadChunkResult{}, err
	}
	if err := root.WriteStagingAt(sess.stagingName, offset, data, sess.identity, op.check); err != nil {
		return UploadChunkResult{}, err
	}
	if err := op.check(); err != nil {
		return UploadChunkResult{}, err
	}
	if !sess.received[chunkIndex] {
		sess.written += expectedLen
		sess.received[chunkIndex] = true
	}
	sess.expiresAt = time.Now().UTC().Add(ttl)

	receivedCount := 0
	for _, received := range sess.received {
		if received {
			receivedCount++
		}
	}

	return UploadChunkResult{
		UploadID:            sess.id,
		ChunkIndex:          chunkIndex,
		Offset:              offset,
		BytesWritten:        int64(len(data)),
		ChunkSHA256:         chunkSHA,
		ReceivedChunksCount: receivedCount,
		TotalChunks:         sess.totalChunks,
		ReceivedBytes:       sess.written,
		Complete:            receivedCount == sess.totalChunks,
	}, nil
}

// CommitUpload verifies completeness and whole-file SHA-256, then atomically places the
// file at its validated destination path under the enrolled /shell root.
func (r *Runner) CommitUpload(uploadID string) (UploadCommitResult, error) {
	op, err := r.beginTransfer(r.AdmissionEpoch())
	if err != nil {
		return UploadCommitResult{}, err
	}
	defer op.finish()

	now := time.Now().UTC()
	r.pruneExpiredUploads(now)

	r.transfers.mu.Lock()
	sess, ok := r.transfers.sessions[uploadID]
	r.transfers.mu.Unlock()
	if !ok {
		return UploadCommitResult{}, httputil.NewError(http.StatusNotFound, "upload_not_found", "")
	}

	sess.mu.Lock()
	defer r.transfers.release(sess)
	if sess.status != "uploading" || sess.epoch != r.AdmissionEpoch() {
		return UploadCommitResult{}, httputil.NewError(http.StatusConflict, "upload_not_active", fmt.Sprintf("upload session is %s.", sess.status))
	}

	snap := sess.snapshotLocked()
	if len(snap.MissingChunks) > 0 {
		return UploadCommitResult{}, &UploadIncompleteError{
			MissingChunks: snap.MissingChunks,
			Detail:        fmt.Sprintf("%d chunk(s) still missing.", len(snap.MissingChunks)),
		}
	}

	root, err := r.openVerifiedTransferRoot()
	if err != nil {
		return UploadCommitResult{}, err
	}
	defer func() {
		root.Close() // revert Windows impersonation before writing the audit log
		if sess.status == "cleanup_pending" {
			r.auditUploadCleanupFailure(sess.id, "checksum_mismatch")
		}
	}()

	if err := op.check(); err != nil {
		return UploadCommitResult{}, err
	}
	actualSize, actualSHA, err := root.HashStaging(sess.stagingName, sess.identity, op.check)
	if err != nil {
		return UploadCommitResult{}, err
	}
	if actualSize != sess.size || actualSHA != sess.sha256 {
		sess.status = "failed"
		if err := root.RemoveStaging(sess.stagingName); err != nil && !errors.Is(err, os.ErrNotExist) {
			sess.status = "cleanup_pending"
		}

		return UploadCommitResult{}, httputil.NewError(http.StatusUnprocessableEntity, "checksum_mismatch", "uploaded file size or SHA-256 does not match expected metadata.")
	}

	if err := op.check(); err != nil {
		return UploadCommitResult{}, err
	}
	if err := root.CommitStaging(sess.stagingName, sess.parts, sess.overwrite, op.check); err != nil {
		return UploadCommitResult{}, err
	}

	sess.status = "committed"

	return UploadCommitResult{
		OK:          true,
		UploadID:    sess.id,
		Path:        sess.path,
		Size:        sess.size,
		SHA256:      sess.sha256,
		CommittedAt: time.Now().UTC(),
	}, nil
}

// AbortUpload cancels an active upload session and deletes its staging file.
func (r *Runner) AbortUpload(uploadID string) (string, error) {
	op, err := r.beginTransfer(r.AdmissionEpoch())
	if err != nil {
		return "", err
	}
	defer op.finish()

	r.transfers.mu.Lock()
	sess, ok := r.transfers.sessions[uploadID]
	r.transfers.mu.Unlock()
	if !ok {
		return "", httputil.NewError(http.StatusNotFound, "upload_not_found", "")
	}

	sess.mu.Lock()
	defer r.transfers.release(sess)
	if sess.status != "uploading" || sess.epoch != r.AdmissionEpoch() {
		return "", httputil.NewError(http.StatusConflict, "upload_not_active", fmt.Sprintf("upload session is %s.", sess.status))
	}
	if err := r.removeUpload(sess, "aborted"); err != nil {
		return "", err
	}
	return sess.path, nil
}

// copyTransferBytes bounds reads to the initial size, even for a growing file.
func copyTransferBytes(dst io.Writer, f *os.File, size, count int64, check func() error) error {
	_, err := io.CopyN(dst, checkedReader{f, check}, count)
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return changedTransferFile()
	}
	if err != nil {
		var apiErr *httputil.ApiError
		if errors.As(err, &apiErr) {
			return apiErr
		}
		return httputil.NewError(http.StatusInternalServerError, "file_read_failed", "failed to read file")
	}
	info, err := f.Stat()
	if err != nil {
		return httputil.NewError(http.StatusInternalServerError, "file_stat_failed", "failed to inspect file.")
	}
	if info.Size() != size {
		return changedTransferFile()
	}
	return check()
}

func changedTransferFile() error {
	return httputil.NewError(http.StatusConflict, "file_changed", "File size changed during transfer.")
}

// StatFile returns size, SHA-256 digest, and modification time for a regular file under the enrolled /shell root.
func (r *Runner) StatFile(relPath string) (FileStatResult, error) {
	op, err := r.beginTransfer(r.AdmissionEpoch())
	if err != nil {
		return FileStatResult{}, err
	}
	defer op.finish()

	parts, normPath, err := validateTransferPath(relPath)
	if err != nil {
		return FileStatResult{}, err
	}
	root, err := r.openVerifiedTransferRoot()
	if err != nil {
		return FileStatResult{}, err
	}
	defer root.Close()

	f, size, modTime, err := root.OpenForRead(parts)
	if err != nil {
		return FileStatResult{}, err
	}
	defer f.Close()

	h := sha256.New()
	if err := copyTransferBytes(h, f, size, size, op.check); err != nil {
		return FileStatResult{}, err
	}
	return FileStatResult{
		Path:    normPath,
		Size:    size,
		SHA256:  hex.EncodeToString(h.Sum(nil)),
		ModTime: modTime.UTC(),
	}, nil
}

// DownloadFileChunk reads up to length bytes starting at offset from a regular file under the enrolled /shell root.
func (r *Runner) DownloadFileChunk(relPath string, offset, length int64) (FileDownloadChunk, error) {
	op, err := r.beginTransfer(r.AdmissionEpoch())
	if err != nil {
		return FileDownloadChunk{}, err
	}
	defer op.finish()

	parts, normPath, err := validateTransferPath(relPath)
	if err != nil {
		return FileDownloadChunk{}, err
	}
	if offset < 0 {
		return FileDownloadChunk{}, httputil.NewError(http.StatusBadRequest, "invalid_input", "offset must be >= 0.")
	}
	if length == 0 {
		length = DefaultTransferChunkBytes
	}
	if length < 1 || length > MaxTransferChunkBytes {
		return FileDownloadChunk{}, httputil.NewError(http.StatusBadRequest, "invalid_input", fmt.Sprintf("length must be between 1 and %d bytes.", MaxTransferChunkBytes))
	}

	root, err := r.openVerifiedTransferRoot()
	if err != nil {
		return FileDownloadChunk{}, err
	}
	defer root.Close()

	f, totalSize, _, err := root.OpenForRead(parts)
	if err != nil {
		return FileDownloadChunk{}, err
	}
	defer f.Close()

	if offset > totalSize {
		return FileDownloadChunk{}, httputil.NewError(http.StatusRequestedRangeNotSatisfiable, "range_not_satisfiable", fmt.Sprintf("offset %d exceeds file size %d.", offset, totalSize))
	}

	if offset > 0 && offset < totalSize {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return FileDownloadChunk{}, httputil.NewError(http.StatusInternalServerError, "file_read_failed", "failed to seek file")
		}
	}
	want := min(length, totalSize-offset)
	buf := bytes.NewBuffer(make([]byte, 0, want+bytes.MinRead))
	if err := copyTransferBytes(buf, f, totalSize, want, op.check); err != nil {
		return FileDownloadChunk{}, err
	}
	data := buf.Bytes()
	sum := sha256.Sum256(data)
	chunkSHA := hex.EncodeToString(sum[:])
	nextOffset := offset + int64(len(data))
	eof := nextOffset >= totalSize
	fileSHA := ""
	if offset == 0 && eof {
		fileSHA = chunkSHA
	}

	return FileDownloadChunk{
		Path:          normPath,
		Size:          totalSize,
		Offset:        offset,
		ReturnedBytes: int64(len(data)),
		NextOffset:    nextOffset,
		EOF:           eof,
		ChunkSHA256:   chunkSHA,
		FileSHA256:    fileSHA,
		Data:          data,
	}, nil
}

func changedStaging() error {
	return httputil.NewError(http.StatusConflict, "upload_changed", "Staging file identity changed.")
}

func verifyStagingIdentity(f *os.File, identity os.FileInfo) error {
	current, err := f.Stat()
	if err != nil || identity == nil || !os.SameFile(current, identity) || !singleLink(current) {
		return changedStaging()
	}
	return nil
}
