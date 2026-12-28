package shell

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/LORE-AILabs/tsgateway/internal/config"
)

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func newTransferTestRunner(t *testing.T) (*Runner, string, string) {
	t.Helper()
	workDir := t.TempDir()
	stateDir := t.TempDir()
	cfg := config.DefaultShellConfig()
	cfg.Enabled = true
	cfg.RunAsUser = `.\muse-shell`
	cfg.WorkingDir = workDir
	r, err := NewRunner(cfg, filepath.Join(stateDir, "transcripts"), newFakeBackend())
	if err != nil {
		t.Fatal(err)
	}
	r.SetProtectedStateDir(stateDir)
	t.Cleanup(func() { r.Close() })
	return r, workDir, stateDir
}

func TestTransferChunkedUploadResumeCommitStatAndDownload(t *testing.T) {
	r, workDir, _ := newTransferTestRunner(t)

	// 150 KiB payload with 64 KiB chunks -> 3 chunks (64K, 64K, 22K).
	payload := make([]byte, 150*1024)
	for i := range payload {
		payload[i] = byte((i*31 + 7) & 0xff)
	}
	wantSHA := sha256Hex(payload)
	chunkSize := int64(MinTransferChunkBytes)

	sess, err := r.InitUpload(UploadInitRequest{
		Path:      "audio/sub/sample.wav",
		Size:      int64(len(payload)),
		SHA256:    wantSHA,
		ChunkSize: chunkSize,
		Overwrite: false,
	})
	if err != nil {
		t.Fatalf("InitUpload failed: %v", err)
	}
	if sess.TotalChunks != 3 || len(sess.ReceivedChunks) != 0 || len(sess.MissingChunks) != 3 {
		t.Fatalf("unexpected initial session: %+v", sess)
	}

	// Upload chunk 0 and chunk 2 (out of order) with X-Chunk-SHA256 verification.
	c0 := payload[:chunkSize]
	c1 := payload[chunkSize : 2*chunkSize]
	c2 := payload[2*chunkSize:]

	res0, err := r.WriteUploadChunk(sess.UploadID, 0, bytes.NewReader(c0), sha256Hex(c0))
	if err != nil || res0.Complete || res0.ReceivedChunksCount != 1 {
		t.Fatalf("chunk 0 failed: res=%+v err=%v", res0, err)
	}
	res2, err := r.WriteUploadChunk(sess.UploadID, 2, bytes.NewReader(c2), sha256Hex(c2))
	if err != nil || res2.Complete || res2.ReceivedChunksCount != 2 {
		t.Fatalf("chunk 2 failed: res=%+v err=%v", res2, err)
	}

	// Resume query reports missing chunk [1].
	status, err := r.GetUpload(sess.UploadID)
	if err != nil {
		t.Fatalf("GetUpload failed: %v", err)
	}
	if len(status.ReceivedChunks) != 2 || len(status.MissingChunks) != 1 || status.MissingChunks[0] != 1 {
		t.Fatalf("unexpected resume status: %+v", status)
	}

	// Commit while incomplete returns UploadIncompleteError with MissingChunks=[1].
	_, err = r.CommitUpload(sess.UploadID)
	var incErr *UploadIncompleteError
	if !errors.As(err, &incErr) || len(incErr.MissingChunks) != 1 || incErr.MissingChunks[0] != 1 {
		t.Fatalf("expected UploadIncompleteError([1]), got %v", err)
	}

	// Idempotent re-upload of chunk 0 succeeds without inflating counts.
	res0Again, err := r.WriteUploadChunk(sess.UploadID, 0, bytes.NewReader(c0), sha256Hex(c0))
	if err != nil || res0Again.ReceivedChunksCount != 2 || res0Again.ReceivedBytes != int64(len(c0)+len(c2)) {
		t.Fatalf("idempotent resend chunk 0 failed: res=%+v err=%v", res0Again, err)
	}

	// Wrong chunk checksum fails 400 checksum_mismatch.
	_, err = r.WriteUploadChunk(sess.UploadID, 1, bytes.NewReader(c1), strings.Repeat("0", 64))
	assertAPIError(t, err, http.StatusBadRequest, "checksum_mismatch")

	// Upload missing chunk 1.
	res1, err := r.WriteUploadChunk(sess.UploadID, 1, bytes.NewReader(c1), sha256Hex(c1))
	if err != nil || !res1.Complete || res1.ReceivedBytes != int64(len(payload)) {
		t.Fatalf("chunk 1 failed: res=%+v err=%v", res1, err)
	}

	// Commit succeeds and places file atomically at target path.
	committed, err := r.CommitUpload(sess.UploadID)
	if err != nil {
		t.Fatalf("CommitUpload failed: %v", err)
	}
	if !committed.OK || committed.Path != "audio/sub/sample.wav" || committed.Size != int64(len(payload)) || committed.SHA256 != wantSHA {
		t.Fatalf("unexpected commit result: %+v", committed)
	}
	// Staging file must be gone.
	if _, err := os.Stat(filepath.Join(workDir, internalUploadsDirName, sess.UploadID+".part")); !os.IsNotExist(err) {
		t.Fatalf("staging file still exists after commit: %v", err)
	}

	// StatFile verifies size & SHA-256.
	st, err := r.StatFile("audio/sub/sample.wav")
	if err != nil {
		t.Fatalf("StatFile failed: %v", err)
	}
	if st.Size != int64(len(payload)) || st.SHA256 != wantSHA || st.Path != "audio/sub/sample.wav" {
		t.Fatalf("unexpected stat: %+v", st)
	}

	// Chunked download reassembles exact payload and matches SHA-256.
	var downloaded []byte
	var offset int64
	for {
		ch, err := r.DownloadFileChunk("audio/sub/sample.wav", offset, 50*1024)
		if err != nil {
			t.Fatalf("DownloadFileChunk failed at offset %d: %v", offset, err)
		}
		if sha256Hex(ch.Data) != ch.ChunkSHA256 {
			t.Fatalf("chunk sha mismatch at offset %d", offset)
		}
		if ch.FileSHA256 != "" {
			t.Fatalf("multi-chunk download must not set FileSHA256: %+v", ch)
		}
		if !ch.EOF && ch.NextOffset <= offset {
			t.Fatalf("download stalled at offset %d", offset)
		}
		downloaded = append(downloaded, ch.Data...)
		offset = ch.NextOffset
		if ch.EOF {
			break
		}
	}
	if !bytes.Equal(downloaded, payload) || sha256Hex(downloaded) != wantSHA {
		t.Fatal("downloaded payload does not match uploaded payload")
	}

	// Single-chunk download populates X-File-SHA256.
	single, err := r.DownloadFileChunk("audio/sub/sample.wav", 0, DefaultTransferChunkBytes)
	if err != nil {
		t.Fatalf("single-chunk download failed: %v", err)
	}
	if !single.EOF || single.FileSHA256 != wantSHA || !bytes.Equal(single.Data, payload) {
		t.Fatalf("unexpected single-chunk download: eof=%v sha=%s", single.EOF, single.FileSHA256)
	}

	// Offset beyond EOF returns 416 range_not_satisfiable.
	_, err = r.DownloadFileChunk("audio/sub/sample.wav", int64(len(payload))+1, 1024)
	assertAPIError(t, err, http.StatusRequestedRangeNotSatisfiable, "range_not_satisfiable")
}

func TestTransferStopRefreshesAfterLastOperation(t *testing.T) {
	r, _, _ := newTransferTestRunner(t)
	op, err := r.beginTransfer(r.AdmissionEpoch())
	if err != nil {
		t.Fatal(err)
	}
	res := r.DisableAndKillAll("test", time.Millisecond)
	if res.AllTerminated || res.RemainingTransfers != 1 {
		t.Fatalf("stop result: %+v", res)
	}
	refreshed := false
	r.SetHooks(func() { refreshed = r.StatusSnapshot().ActiveTransfers == 0 }, nil)
	op.finish()
	if !refreshed {
		t.Fatal("tray was not notified when transfer shutdown completed")
	}
}

func TestTransferReadRejectsSizeChanges(t *testing.T) {
	for _, tc := range []struct {
		name                string
		offset, count, size int64
		want                string
	}{
		{"EOF at chunk start", 2, 2, 2, ""},
		{"partial chunk", 2, 2, 3, "c"},
		{"shrink beyond chunk", 0, 2, 3, "ab"},
		{"growth while hashing", 0, 4, 6, "abcd"},
		{"growth at original EOF", 4, 0, 6, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, err := os.CreateTemp(t.TempDir(), "download")
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if _, err := f.WriteString("abcd"); err != nil {
				t.Fatal(err)
			}
			info, err := f.Stat()
			if err != nil {
				t.Fatal(err)
			}
			if err := f.Truncate(tc.size); err != nil {
				t.Fatal(err)
			}
			if _, err := f.Seek(tc.offset, 0); err != nil {
				t.Fatal(err)
			}
			var buf bytes.Buffer
			err = copyTransferBytes(&buf, f, info.Size(), tc.count, func() error { return nil })
			assertAPIError(t, err, http.StatusConflict, "file_changed")
			if buf.String() != tc.want {
				t.Fatalf("read %q, want %q", buf.String(), tc.want)
			}
		})
	}
}

func TestTransferZeroByteOverwriteAbortMismatchExpiryAndConfigChange(t *testing.T) {
	r, workDir, _ := newTransferTestRunner(t)

	// 0-byte file upload & download.
	emptySHA := sha256Hex(nil)
	zeroSess, err := r.InitUpload(UploadInitRequest{
		Path:   "empty.bin",
		Size:   0,
		SHA256: emptySHA,
	})
	if err != nil || zeroSess.TotalChunks != 0 {
		t.Fatalf("0-byte InitUpload failed: sess=%+v err=%v", zeroSess, err)
	}
	if _, err := r.CommitUpload(zeroSess.UploadID); err != nil {
		t.Fatalf("0-byte CommitUpload failed: %v", err)
	}
	zeroDL, err := r.DownloadFileChunk("empty.bin", 0, 1024)
	if err != nil || !zeroDL.EOF || zeroDL.Size != 0 || len(zeroDL.Data) != 0 || zeroDL.FileSHA256 != emptySHA {
		t.Fatalf("0-byte download unexpected: %+v err=%v", zeroDL, err)
	}

	// overwrite: false rejects existing target with 409 file_exists.
	_, err = r.InitUpload(UploadInitRequest{
		Path:      "empty.bin",
		Size:      4,
		SHA256:    sha256Hex([]byte("test")),
		Overwrite: false,
	})
	assertAPIError(t, err, http.StatusConflict, "file_exists")

	// overwrite: true replaces existing target atomically.
	newData := []byte("replaced-content")
	ovSess, err := r.InitUpload(UploadInitRequest{
		Path:      "empty.bin",
		Size:      int64(len(newData)),
		SHA256:    sha256Hex(newData),
		Overwrite: true,
	})
	if err != nil {
		t.Fatalf("overwrite InitUpload failed: %v", err)
	}
	if _, err := r.WriteUploadChunk(ovSess.UploadID, 0, bytes.NewReader(newData), ""); err != nil {
		t.Fatalf("overwrite chunk write failed: %v", err)
	}
	if _, err := r.CommitUpload(ovSess.UploadID); err != nil {
		t.Fatalf("overwrite commit failed: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(workDir, "empty.bin"))
	if err != nil || !bytes.Equal(got, newData) {
		t.Fatalf("overwritten content = %q, want %q (err=%v)", string(got), string(newData), err)
	}

	// Whole-file SHA-256 mismatch at commit discards .part and returns 422 checksum_mismatch.
	badSess, err := r.InitUpload(UploadInitRequest{
		Path:   "bad.bin",
		Size:   5,
		SHA256: sha256Hex([]byte("right")),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.WriteUploadChunk(badSess.UploadID, 0, bytes.NewReader([]byte("wrong")), ""); err != nil {
		t.Fatal(err)
	}
	_, err = r.CommitUpload(badSess.UploadID)
	assertAPIError(t, err, http.StatusUnprocessableEntity, "checksum_mismatch")
	if _, statErr := os.Stat(filepath.Join(workDir, internalUploadsDirName, badSess.UploadID+".part")); !os.IsNotExist(statErr) {
		t.Fatalf("mismatched staging file was not deleted: %v", statErr)
	}

	// AbortUpload removes session and deletes .part file.
	abSess, err := r.InitUpload(UploadInitRequest{
		Path:   "aborted.bin",
		Size:   10,
		SHA256: sha256Hex(make([]byte, 10)),
	})
	if err != nil {
		t.Fatal(err)
	}
	rel, err := r.AbortUpload(abSess.UploadID)
	if err != nil || rel != "aborted.bin" {
		t.Fatalf("AbortUpload failed: rel=%q err=%v", rel, err)
	}
	if _, statErr := os.Stat(filepath.Join(workDir, internalUploadsDirName, abSess.UploadID+".part")); !os.IsNotExist(statErr) {
		t.Fatalf("aborted staging file still exists: %v", statErr)
	}
	_, err = r.GetUpload(abSess.UploadID)
	assertAPIError(t, err, http.StatusNotFound, "upload_not_found")

	// Session expiry automatically prunes session and removes .part file.
	r.SetUploadSessionTTL(25 * time.Millisecond)
	expSess, err := r.InitUpload(UploadInitRequest{
		Path:   "expire.bin",
		Size:   8,
		SHA256: sha256Hex(make([]byte, 8)),
	})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(40 * time.Millisecond)
	_, err = r.GetUpload(expSess.UploadID)
	assertAPIError(t, err, http.StatusNotFound, "upload_not_found")
	if _, statErr := os.Stat(filepath.Join(workDir, internalUploadsDirName, expSess.UploadID+".part")); !os.IsNotExist(statErr) {
		t.Fatalf("expired staging file still exists: %v", statErr)
	}

	// Changing shell.working_dir aborts all active sessions and cleans old staging files.
	r.SetUploadSessionTTL(time.Hour)
	cfgSess, err := r.InitUpload(UploadInitRequest{
		Path:   "before-change.bin",
		Size:   8,
		SHA256: sha256Hex(make([]byte, 8)),
	})
	if err != nil {
		t.Fatal(err)
	}
	newWorkDir := t.TempDir()
	newCfg := r.Config()
	newCfg.WorkingDir = newWorkDir
	if err := r.UpdateConfig(newCfg); err != nil {
		t.Fatalf("UpdateConfig failed: %v", err)
	}
	_, err = r.GetUpload(cfgSess.UploadID)
	assertAPIError(t, err, http.StatusNotFound, "upload_not_found")
	if _, statErr := os.Stat(filepath.Join(workDir, internalUploadsDirName, cfgSess.UploadID+".part")); !os.IsNotExist(statErr) {
		t.Fatalf("old staging file was not cleaned on working_dir change: %v", statErr)
	}
}

func TestAbortUploadCannotUndoCommit(t *testing.T) {
	r, dir, _ := newTransferTestRunner(t)
	info, err := r.InitUpload(UploadInitRequest{Path: "committed.bin", SHA256: sha256Hex(nil)})
	if err != nil {
		t.Fatal(err)
	}
	sess := r.transfers.sessions[info.UploadID]
	if _, err := r.CommitUpload(info.UploadID); err != nil {
		t.Fatal(err)
	}

	// Recreate the window in release between unlocking the committed session
	// and removing it from the map. A waiting abort sees the same session.
	r.transfers.sessions[info.UploadID] = sess
	_, err = r.AbortUpload(info.UploadID)
	assertAPIError(t, err, http.StatusConflict, "upload_not_active")
	if sess.status != "committed" {
		t.Fatalf("abort changed committed status to %q", sess.status)
	}
	// Shutdown can also have captured the session before commit finished.
	r.cleanUploads(map[string]*uploadSession{sess.id: sess})
	if sess.status != "committed" {
		t.Fatalf("cleanup changed committed status to %q", sess.status)
	}
	if _, err := os.Stat(filepath.Join(dir, info.Path)); err != nil {
		t.Fatal(err)
	}
}

func TestAbortUploadRejectsStaleEpoch(t *testing.T) {
	r, dir, _ := newTransferTestRunner(t)
	info, err := r.InitUpload(UploadInitRequest{Path: "stale.bin", SHA256: sha256Hex(nil)})
	if err != nil {
		t.Fatal(err)
	}
	sess := r.transfers.sessions[info.UploadID]
	r.mu.Lock()
	r.epoch++
	r.mu.Unlock()

	_, err = r.AbortUpload(info.UploadID)
	assertAPIError(t, err, http.StatusConflict, "upload_not_active")
	if sess.status != "uploading" || r.transfers.sessions[info.UploadID] != sess {
		t.Fatal("rejected abort changed or removed the session")
	}
	if _, err := os.Stat(filepath.Join(dir, internalUploadsDirName, sess.stagingName)); err != nil {
		t.Fatal(err)
	}
}

func TestTransferSecurityPathValidationSymlinksAndStateDirOverlap(t *testing.T) {
	r, workDir, stateDir := newTransferTestRunner(t)

	badPaths := []string{
		"",
		".",
		"..",
		"../secret.txt",
		"a/../b.txt",
		"/etc/passwd",
		`\Windows\win.ini`,
		`C:\work\file.txt`,
		`\\server\share\file.txt`,
		"file.txt:ads",
		"a//b.txt",
		"a/b/",
		"/a/b.txt",
		"trailing.",
		"trailing ",
		"bad<char>.txt",
		"bad\x01ctrl.txt",
		"CON",
		"sub/nul.txt",
		"COM1",
		"LPT9.log",
		".tgw-scripts/exec-1.ps1",
		".TGW-SCRIPTS/exec-1.ps1",
		".tgw-uploads/abc.part",
		".TGW-UPLOADS/abc.part",
		strings.Repeat("a/", MaxTransferPathDepth+1) + "leaf.txt",
		strings.Repeat("x", MaxTransferPathUTF16+1),
	}
	for _, p := range badPaths {
		if _, _, err := validateTransferPath(p); err == nil {
			t.Fatalf("validateTransferPath(%q) unexpectedly succeeded", p)
		}
	}

	// Symlink escape tests (POSIX).
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("top-secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Symlink file inside workDir pointing outside.
	if err := os.Symlink(outsideFile, filepath.Join(workDir, "link-file.txt")); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	_, err := r.StatFile("link-file.txt")
	assertAPIError(t, err, http.StatusBadRequest, "invalid_path")
	_, err = r.DownloadFileChunk("link-file.txt", 0, 1024)
	assertAPIError(t, err, http.StatusBadRequest, "invalid_path")
	_, err = r.InitUpload(UploadInitRequest{
		Path:      "link-file.txt",
		Size:      4,
		SHA256:    sha256Hex([]byte("test")),
		Overwrite: true,
	})
	assertAPIError(t, err, http.StatusBadRequest, "invalid_path")

	// 2. Symlink parent directory inside workDir pointing outside.
	if err := os.Symlink(outsideDir, filepath.Join(workDir, "link-dir")); err != nil {
		t.Fatal(err)
	}
	_, err = r.StatFile("link-dir/secret.txt")
	assertAPIError(t, err, http.StatusBadRequest, "invalid_path")
	_, err = r.InitUpload(UploadInitRequest{
		Path:   "link-dir/new.txt",
		Size:   4,
		SHA256: sha256Hex([]byte("test")),
	})
	assertAPIError(t, err, http.StatusBadRequest, "invalid_path")

	// 3. WorkingDir overlapping protected Gateway StateDir must fail-closed with 503 shell_workdir_unavailable.
	overlapCfg := r.Config()
	overlapCfg.WorkingDir = stateDir
	if err := r.UpdateConfig(overlapCfg); err != nil {
		t.Fatal(err)
	}
	if err := r.SetAdmitting(true); err != nil {
		t.Fatal(err)
	}
	_, err = r.InitUpload(UploadInitRequest{
		Path:   "should-fail.txt",
		Size:   0,
		SHA256: sha256Hex(nil),
	})
	assertAPIError(t, err, http.StatusServiceUnavailable, "shell_workdir_unavailable")

	// Nested child of StateDir also rejected.
	nestedState := filepath.Join(stateDir, "sub")
	if err := os.MkdirAll(nestedState, 0o700); err != nil {
		t.Fatal(err)
	}
	overlapCfg.WorkingDir = nestedState
	if err := r.UpdateConfig(overlapCfg); err != nil {
		t.Fatal(err)
	}
	if err := r.SetAdmitting(true); err != nil {
		t.Fatal(err)
	}
	_, err = r.StatFile("anything.txt")
	assertAPIError(t, err, http.StatusServiceUnavailable, "shell_workdir_unavailable")
}

func TestTransferMaxConcurrentSessionsLimit(t *testing.T) {
	r, _, _ := newTransferTestRunner(t)
	emptySHA := sha256Hex(nil)
	for i := 0; i < MaxActiveUploadSessions; i++ {
		if _, err := r.InitUpload(UploadInitRequest{
			Path:   filepath.ToSlash(filepath.Join("batch", "f"+string(rune('a'+i))+".bin")),
			Size:   0,
			SHA256: emptySHA,
		}); err != nil {
			t.Fatalf("session %d init failed: %v", i, err)
		}
	}
	_, err := r.InitUpload(UploadInitRequest{
		Path:   "batch/overflow.bin",
		Size:   0,
		SHA256: emptySHA,
	})
	assertAPIError(t, err, http.StatusTooManyRequests, "too_many_uploads")
}

func TestTransferStagingLimitAndCleanupRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, workDir, _ := newTransferTestRunner(t)
		r.transfers.free = func(string) (uint64, error) { return 10 << 30, nil }
		req := UploadInitRequest{Path: "large", Size: MaxTransferFileBytes, SHA256: sha256Hex(nil)}
		first, err := r.InitUpload(req)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.InitUpload(req); err != nil {
			t.Fatal(err)
		}
		req.Size = 1
		_, err = r.InitUpload(req)
		assertAPIError(t, err, http.StatusInsufficientStorage, "upload_staging_limit")

		// Make removal fail even for privileged test users.
		part := filepath.Join(workDir, internalUploadsDirName, first.UploadID+".part")
		if err := os.Rename(part, part+".saved"); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(part, 0700); err != nil {
			t.Fatal(err)
		}
		var id, reason string
		r.SetUploadCleanupAuditHook(func(i, why string) { id, reason = i, why })
		_, err = r.AbortUpload(first.UploadID)
		assertAPIError(t, err, http.StatusInternalServerError, "upload_cleanup_failed")
		if id != first.UploadID || reason != "aborted" {
			t.Fatalf("unexpected cleanup audit: %q %q", id, reason)
		}
		_, err = r.GetUpload(first.UploadID)
		assertAPIError(t, err, http.StatusNotFound, "upload_not_found")
		_, err = r.InitUpload(req)
		assertAPIError(t, err, http.StatusInsufficientStorage, "upload_staging_limit")
		if err := os.Remove(part); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(part+".saved", part); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if _, err := os.Stat(part); !os.IsNotExist(err) {
			t.Fatalf("staging file not reclaimed by retry: %v", err)
		}
		if _, err := r.InitUpload(req); err != nil {
			t.Fatalf("staging reservation was not released: %v", err)
		}
	})
}

func TestTransferCleanupBeforeWorkDirReenrollment(t *testing.T) {
	r, oldDir, stateDir := newTransferTestRunner(t)
	backend := &workDirAdmissionBackend{fakeBackend: newFakeBackend()}
	r.backend = backend
	r.transfers.free = func(string) (uint64, error) { return 10 << 30, nil }
	req := UploadInitRequest{Path: "large", Size: MaxTransferFileBytes, SHA256: sha256Hex(nil)}
	info, err := r.InitUpload(req)
	if err != nil {
		t.Fatal(err)
	}
	part := filepath.Join(oldDir, internalUploadsDirName, info.UploadID+".part")
	writes := 0
	backend.validate = func(mode enrollmentMode, commit commitWorkDirPin) (WorkDirStatus, *workDirError) {
		if mode != replacePin {
			t.Fatalf("unexpected enrollment mode: %v", mode)
		}
		err := commit(func() error {
			writes++
			if _, err := os.Stat(part); !os.IsNotExist(err) || len(r.snapshotUploads()) != 0 {
				t.Fatal("pin replaced before old staging file and reservation were reclaimed")
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return WorkDirStatus{Enrolled: true}, nil
	}

	// Make the original root unavailable to cleanup across a config change.
	r.SetProtectedStateDir(oldDir)
	_, err = r.AbortUpload(info.UploadID)
	assertAPIError(t, err, http.StatusInternalServerError, "upload_cleanup_failed")
	cfg := r.Config()
	cfg.WorkingDir = t.TempDir()
	cfg.WorkDirGeneration = "new-local-generation"
	if err := r.UpdateConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if err := r.SetAdmitting(false); err != nil {
		t.Fatal(err)
	}
	epoch := r.AdmissionEpoch()
	assertAPIError(t, r.ReenrollWorkDir(epoch), http.StatusConflict, "upload_cleanup_pending")
	if writes != 0 || r.snapshotUploads()[info.UploadID] == nil {
		t.Fatal("failed cleanup must retain both the old pin and the reservation")
	}

	r.SetProtectedStateDir(stateDir)
	if err := r.ReenrollWorkDir(epoch); err != nil {
		t.Fatal(err)
	}
	if writes != 1 {
		t.Fatalf("pin writes = %d, want 1", writes)
	}
	if err := r.SetAdmittingIfCurrent(epoch); err != nil {
		t.Fatal(err)
	}
	for range MaxUploadStagingBytes / MaxTransferFileBytes {
		if _, err := r.InitUpload(req); err != nil {
			t.Fatalf("old reservation reduced new staging capacity: %v", err)
		}
	}
}

func TestTransferOrphanCleanupRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, dir, _ := newTransferTestRunner(t)
		staging := filepath.Join(dir, internalUploadsDirName)
		if err := os.WriteFile(staging, nil, 0600); err != nil {
			t.Fatal(err)
		}
		r.CleanupOrphanedUploads()
		if err := os.Remove(staging); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(staging, 0700); err != nil {
			t.Fatal(err)
		}
		orphan := filepath.Join(staging, "old.part")
		if err := os.WriteFile(orphan, nil, 0600); err != nil {
			t.Fatal(err)
		}
		req := UploadInitRequest{Path: "new", SHA256: sha256Hex(nil)}
		_, err := r.InitUpload(req)
		assertAPIError(t, err, http.StatusInsufficientStorage, "upload_staging_limit")
		time.Sleep(time.Minute)
		synctest.Wait()
		if _, err := os.Stat(orphan); !os.IsNotExist(err) {
			t.Fatalf("orphan was not reclaimed: %v", err)
		}
		if _, err := r.InitUpload(req); err != nil {
			t.Fatal(err)
		}
	})
}

func TestTransferPeriodicExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, dir, _ := newTransferTestRunner(t)
		r.SetUploadSessionTTL(time.Second)
		info, err := r.InitUpload(UploadInitRequest{Path: "idle", SHA256: sha256Hex(nil)})
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if _, err := os.Stat(filepath.Join(dir, internalUploadsDirName, info.UploadID+".part")); !os.IsNotExist(err) {
			t.Fatalf("idle session was not pruned: %v", err)
		}
		if len(r.snapshotUploads()) != 0 {
			t.Fatal("expired session still reserved")
		}
	})
}

func TestTransferFreeSpaceBeforeInitAndWrite(t *testing.T) {
	r, dir, _ := newTransferTestRunner(t)
	req := UploadInitRequest{Path: "out", Size: MinTransferChunkBytes + 1, ChunkSize: MinTransferChunkBytes, SHA256: sha256Hex(nil)}
	free := uint64(MinUploadFreeBytes) + uint64(req.Size)
	var probeErr error
	r.transfers.free = func(string) (uint64, error) { return free, probeErr }
	info, err := r.InitUpload(req)
	if err != nil {
		t.Fatal(err)
	}
	// The first session has not written anything, but its full size is reserved.
	_, err = r.InitUpload(req)
	assertAPIError(t, err, http.StatusInsufficientStorage, "insufficient_storage")
	free--
	_, err = r.WriteUploadChunk(info.UploadID, 1, strings.NewReader("x"), "")
	assertAPIError(t, err, http.StatusInsufficientStorage, "insufficient_storage")
	probeErr = os.ErrPermission
	_, err = r.InitUpload(req)
	assertAPIError(t, err, http.StatusServiceUnavailable, "upload_space_unavailable")
	_, err = r.WriteUploadChunk(info.UploadID, 1, strings.NewReader("x"), "")
	assertAPIError(t, err, http.StatusServiceUnavailable, "upload_space_unavailable")
	part := filepath.Join(dir, internalUploadsDirName, info.UploadID+".part")
	if fi, err := os.Stat(part); err != nil || fi.Size() != 0 {
		t.Fatalf("rejected write changed staging: %v %v", fi, err)
	}
	probeErr = nil
	free++
	if _, err := r.WriteUploadChunk(info.UploadID, 1, strings.NewReader("x"), ""); err != nil {
		t.Fatal(err)
	}
}

func TestTransferNoStagingPreallocationAndOutOfOrderWrite(t *testing.T) {
	r, workDir, _ := newTransferTestRunner(t)

	r.transfers.free = func(string) (uint64, error) { return 10 << 30, nil }
	// 1. Declaring the maximum file size (2 GiB) must NOT preallocate disk space at init time.
	largeSess, err := r.InitUpload(UploadInitRequest{
		Path:      "large/declared-2gib.bin",
		Size:      MaxTransferFileBytes,
		SHA256:    strings.Repeat("a", 64),
		ChunkSize: MaxTransferChunkBytes,
	})
	if err != nil {
		t.Fatalf("large InitUpload failed: %v", err)
	}
	largeStaging := filepath.Join(workDir, internalUploadsDirName, largeSess.UploadID+".part")
	fi, err := os.Stat(largeStaging)
	if err != nil {
		t.Fatalf("stat large staging file: %v", err)
	}
	if fi.Size() != 0 {
		t.Fatalf("expected 0-byte staging file after init (no preallocation), got %d bytes", fi.Size())
	}
	if _, err := r.AbortUpload(largeSess.UploadID); err != nil {
		t.Fatalf("AbortUpload large session failed: %v", err)
	}

	// 2. Writing chunks strictly out of order (last chunk first, then middle, then first)
	// must work cleanly without preallocation and produce exact content + SHA-256 on commit.
	chunkSize := int64(MinTransferChunkBytes)
	payload := make([]byte, 2*chunkSize+12345)
	for i := range payload {
		payload[i] = byte((i*17 + 53) & 0xff)
	}
	wantSHA := sha256Hex(payload)
	sess, err := r.InitUpload(UploadInitRequest{
		Path:      "out-of-order/file.bin",
		Size:      int64(len(payload)),
		SHA256:    wantSHA,
		ChunkSize: chunkSize,
	})
	if err != nil {
		t.Fatalf("InitUpload failed: %v", err)
	}
	stagingPath := filepath.Join(workDir, internalUploadsDirName, sess.UploadID+".part")
	if fi, err := os.Stat(stagingPath); err != nil || fi.Size() != 0 {
		t.Fatalf("expected 0-byte staging file before chunks, got fi=%v err=%v", fi, err)
	}

	c0 := payload[:chunkSize]
	c1 := payload[chunkSize : 2*chunkSize]
	c2 := payload[2*chunkSize:]

	// Write chunk 2 (last) first, then chunk 0, then chunk 1.
	if _, err := r.WriteUploadChunk(sess.UploadID, 2, bytes.NewReader(c2), sha256Hex(c2)); err != nil {
		t.Fatalf("write chunk 2 first failed: %v", err)
	}
	if _, err := r.WriteUploadChunk(sess.UploadID, 0, bytes.NewReader(c0), sha256Hex(c0)); err != nil {
		t.Fatalf("write chunk 0 second failed: %v", err)
	}
	if _, err := r.WriteUploadChunk(sess.UploadID, 1, bytes.NewReader(c1), sha256Hex(c1)); err != nil {
		t.Fatalf("write chunk 1 third failed: %v", err)
	}

	res, err := r.CommitUpload(sess.UploadID)
	if err != nil {
		t.Fatalf("CommitUpload failed: %v", err)
	}
	if !res.OK || res.Size != int64(len(payload)) || res.SHA256 != wantSHA {
		t.Fatalf("unexpected commit result: %+v", res)
	}
	got, err := os.ReadFile(filepath.Join(workDir, "out-of-order", "file.bin"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("committed file content mismatch (len=%d, err=%v)", len(got), err)
	}
}

func TestTransferCleanupOrphanedUploads(t *testing.T) {
	r, workDir, stateDir := newTransferTestRunner(t)

	// When .tgw-uploads does not exist yet, CleanupOrphanedUploads must return 0 and NOT create it.
	if removed := r.CleanupOrphanedUploads(); removed != 0 {
		t.Fatalf("expected 0 removed when .tgw-uploads absent, got %d", removed)
	}
	uploadsDir := filepath.Join(workDir, internalUploadsDirName)
	if _, err := os.Stat(uploadsDir); !os.IsNotExist(err) {
		t.Fatalf(".tgw-uploads should not be created by CleanupOrphanedUploads, stat err=%v", err)
	}

	// Start an active session (must be preserved by CleanupOrphanedUploads).
	activeSess, err := r.InitUpload(UploadInitRequest{
		Path:   "active.bin",
		Size:   16,
		SHA256: sha256Hex(make([]byte, 16)),
	})
	if err != nil {
		t.Fatalf("InitUpload active session failed: %v", err)
	}

	// Plant leftover .part files, a non-.part file, a .part subdirectory, and a .part symlink.
	orphan1 := filepath.Join(uploadsDir, "550e8400-e29b-41d4-a716-446655440000.part")
	orphan2 := filepath.Join(uploadsDir, "stale-session.part")
	nonPart := filepath.Join(uploadsDir, "notes.txt")
	subDirPart := filepath.Join(uploadsDir, "nested.part")
	if err := os.WriteFile(orphan1, []byte("orphan1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(orphan2, []byte("orphan2"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nonPart, []byte("keep-me"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(subDirPart, 0o755); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outsideFile, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlinkPart := filepath.Join(uploadsDir, "escape.part")
	hasSymlink := os.Symlink(outsideFile, symlinkPart) == nil

	removed := r.CleanupOrphanedUploads()
	if removed != 2 {
		t.Fatalf("CleanupOrphanedUploads removed = %d, want 2", removed)
	}
	for _, gone := range []string{orphan1, orphan2} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Fatalf("expected orphan %s to be removed, stat err=%v", gone, err)
		}
	}
	activePart := filepath.Join(uploadsDir, activeSess.UploadID+".part")
	for _, kept := range []string{activePart, nonPart, subDirPart} {
		if _, err := os.Lstat(kept); err != nil {
			t.Fatalf("expected %s to remain untouched, err=%v", kept, err)
		}
	}
	if hasSymlink {
		if _, err := os.Lstat(symlinkPart); err != nil {
			t.Fatalf("symlink %s should not be removed: %v", symlinkPart, err)
		}
		if _, err := os.Stat(outsideFile); err != nil {
			t.Fatalf("symlink target %s must remain untouched: %v", outsideFile, err)
		}
	}

	// Fail-closed: when /shell is disabled, CleanupOrphanedUploads must not touch leftover .part files.
	if _, err := r.AbortUpload(activeSess.UploadID); err != nil {
		t.Fatal(err)
	}
	disabledOrphan := filepath.Join(uploadsDir, "when-disabled.part")
	if err := os.WriteFile(disabledOrphan, []byte("stay"), 0o644); err != nil {
		t.Fatal(err)
	}
	disabledCfg := r.Config()
	disabledCfg.Enabled = false
	if err := r.UpdateConfig(disabledCfg); err != nil {
		t.Fatal(err)
	}
	if removed := r.CleanupOrphanedUploads(); removed != 0 {
		t.Fatalf("expected 0 removed when /shell disabled, got %d", removed)
	}
	if _, err := os.Stat(disabledOrphan); err != nil {
		t.Fatalf("orphan should not be touched when /shell disabled: %v", err)
	}

	// Fail-closed: when working_dir overlaps protectedStateDir, CleanupOrphanedUploads must not touch files.
	stateUploads := filepath.Join(stateDir, internalUploadsDirName)
	if err := os.MkdirAll(stateUploads, 0o700); err != nil {
		t.Fatal(err)
	}
	statePart := filepath.Join(stateUploads, "state.part")
	if err := os.WriteFile(statePart, []byte("protected"), 0o600); err != nil {
		t.Fatal(err)
	}
	overlapCfg := r.Config()
	overlapCfg.Enabled = true
	overlapCfg.WorkingDir = stateDir
	if err := r.UpdateConfig(overlapCfg); err != nil {
		t.Fatal(err)
	}
	if removed := r.CleanupOrphanedUploads(); removed != 0 {
		t.Fatalf("expected 0 removed when working_dir overlaps StateDir, got %d", removed)
	}
	if _, err := os.Stat(statePart); err != nil {
		t.Fatalf("file inside StateDir must never be deleted: %v", err)
	}
}
