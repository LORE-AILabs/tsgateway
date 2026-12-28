package httputil

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type timedRecorder struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (w *timedRecorder) SetWriteDeadline(d time.Time) error { w.deadline = d; return nil }

func TestDisableDeadlineWinsBeforeResponse(t *testing.T) {
	w := &timedRecorder{ResponseRecorder: httptest.NewRecorder()}
	expired := time.Now().Add(-time.Second)
	WithWriteDeadline(http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
		if err := http.NewResponseController(out).SetWriteDeadline(expired); err != nil {
			t.Fatal(err)
		}
		WriteJSON(out, 200, true)
	})).ServeHTTP(w, httptest.NewRequest("GET", "/shell/files/download", nil))
	if !w.deadline.Equal(expired) {
		t.Fatal("response extended a revoked transfer deadline")
	}
}

func TestDeadlineStartsAtResponse(t *testing.T) {
	for _, path := range []string{"/shell/exec", "/shell/files/download", "/api/status"} {
		w := &timedRecorder{ResponseRecorder: httptest.NewRecorder()}
		WithWriteDeadline(http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
			if !w.deadline.IsZero() {
				t.Fatal("deadline includes execution")
			}
			WriteJSON(out, 200, true)
		})).ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		budget := 30 * time.Second
		if path == "/shell/files/download" {
			budget = time.Minute
		}
		if left := time.Until(w.deadline); left <= budget-time.Second || left > budget {
			t.Fatalf("%s: %s", path, left)
		}
	}
}
