package httputil

import (
	"net/http"
	"sync"
	"time"
)

// Start the write budget only when the response is ready. In particular,
// synchronous shell execution has its own timeout independent of the client.
func WithWriteDeadline(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		budget := 30 * time.Second
		if r.URL.Path == "/shell/files/download" {
			budget = time.Minute
		}
		next.ServeHTTP(&deadlineWriter{ResponseWriter: w, budget: budget}, r)
	})
}

type deadlineWriter struct {
	http.ResponseWriter
	budget time.Duration
	once   sync.Once
}

func (w *deadlineWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *deadlineWriter) arm() {
	w.once.Do(func() {
		_ = http.NewResponseController(w.ResponseWriter).SetWriteDeadline(time.Now().Add(w.budget))
	})
}

// A concurrent shell disable can expire the deadline before the first
// response byte. Never extend that deadline when the handler starts writing.
func (w *deadlineWriter) SetWriteDeadline(deadline time.Time) error {
	w.once.Do(func() {})
	return http.NewResponseController(w.ResponseWriter).SetWriteDeadline(deadline)
}
func (w *deadlineWriter) WriteHeader(code int)        { w.arm(); w.ResponseWriter.WriteHeader(code) }
func (w *deadlineWriter) Write(p []byte) (int, error) { w.arm(); return w.ResponseWriter.Write(p) }
