package httputil

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/LORE-AILabs/tsgateway/internal/config"
)

// RequestReadTimeout bounds the time to read both request headers and body.
const RequestReadTimeout = 15 * time.Second

// IgnoreRequestBody keeps HTTP/1.1 from draining an unused body before replying.
func IgnoreRequestBody(w http.ResponseWriter, r *http.Request) {
	if r.Body == nil || r.Body == http.NoBody {
		return
	}
	w.Header().Set("Connection", "close")
	_ = http.NewResponseController(w).SetReadDeadline(time.Now())
}

var canonicalUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ApiError maps cleanly onto gateway JSON error responses.
type ApiError struct {
	Status int
	Code   string
	Detail string
}

func (e *ApiError) Error() string {
	if e.Detail != "" {
		return e.Code + ": " + e.Detail
	}
	return e.Code
}

func NewError(status int, code, detail string) *ApiError {
	return &ApiError{Status: status, Code: code, Detail: detail}
}

// WriteJSON writes a JSON response with security headers.
func WriteJSON(w http.ResponseWriter, status int, data any) {
	_ = WriteJSONErr(w, status, data)
}

// WriteJSONErr writes a JSON response with security headers and returns any write error.
func WriteJSONErr(w http.ResponseWriter, status int, data any) error {
	raw, err := json.Marshal(data)
	if err != nil {
		raw = []byte(`{"error":"internal_error"}`)
		status = http.StatusInternalServerError
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	w.WriteHeader(status)
	n, werr := w.Write(raw)
	if werr != nil {
		return werr
	}
	if n < len(raw) {
		return io.ErrShortWrite
	}
	return nil
}

// WriteError writes an ApiError or generic 500 JSON error response.
func WriteError(w http.ResponseWriter, err error) (int, string) {
	var apiErr *ApiError
	if errors.As(err, &apiErr) {
		body := map[string]any{"error": apiErr.Code}
		if apiErr.Detail != "" {
			body["detail"] = apiErr.Detail
		}
		WriteJSON(w, apiErr.Status, body)
		return apiErr.Status, apiErr.Code
	}
	WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "internal_error"})
	return http.StatusInternalServerError, "internal_error"
}

// WriteBytes writes raw bytes with security headers.
func WriteBytes(w http.ResponseWriter, status int, contentType string, data []byte) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

// ReadBodyBytes reads a request body up to limit bytes using MaxBytesReader (works for both Content-Length and chunked HTTP/1.1+HTTP/2).
func ReadBodyBytes(w http.ResponseWriter, r *http.Request, limit int64, requireJSON bool) ([]byte, error) {
	if requireJSON {
		ct := r.Header.Get("Content-Type")
		mediaType, _, err := mime.ParseMediaType(ct)
		if err != nil || strings.ToLower(mediaType) != "application/json" {
			return nil, NewError(http.StatusUnsupportedMediaType, "unsupported_content_type", "")
		}
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return nil, NewError(http.StatusRequestEntityTooLarge, "body_too_large", "")
		}
		return nil, NewError(http.StatusRequestTimeout, "request_timeout", "")
	}
	return raw, nil
}

// ReadStrictJSONBody reads and validates a strict JSON object/value body.
func ReadStrictJSONBody(w http.ResponseWriter, r *http.Request, limit int64, dst any) ([]byte, error) {
	raw, err := ReadBodyBytes(w, r, limit, true)
	if err != nil {
		return nil, err
	}
	if err := config.DecodeStrictJSON(raw, dst); err != nil {
		return nil, NewError(http.StatusBadRequest, "invalid_json", "")
	}
	return raw, nil
}

// ValidateUUID checks for a canonical lowercase hyphenated UUID.
func ValidateUUID(value string) (string, error) {
	if canonicalUUID.MatchString(value) {
		return value, nil
	}
	return "", NewError(http.StatusBadRequest, "invalid_job_id", "")
}

// IdempotencyKey extracts and validates a single Idempotency-Key header.
func IdempotencyKey(r *http.Request) (string, error) {
	vals := r.Header.Values("Idempotency-Key")
	if len(vals) != 1 {
		return "", NewError(http.StatusBadRequest, "invalid_job_id", "")
	}
	return ValidateUUID(vals[0])
}

// Fingerprint computes a canonical SHA-256 hex digest over a JSON-serializable value (Go json.Marshal sorts map keys deterministically).
func Fingerprint(v any) string {
	raw, _ := json.Marshal(v)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
