package gateway

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/LORE-AILabs/tsgateway/internal/audit"
	"github.com/LORE-AILabs/tsgateway/internal/auth"
	"github.com/LORE-AILabs/tsgateway/internal/config"
)

type unreadEmergencyBody struct{ t *testing.T }

func (b unreadEmergencyBody) Read([]byte) (int, error) {
	b.t.Error("handler tried to read an emergency request body")
	return 0, io.ErrUnexpectedEOF
}

type emergencyRecorder struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (w *emergencyRecorder) SetReadDeadline(deadline time.Time) error {
	w.deadline = deadline
	return nil
}

func TestEmergencyDisableHasIndependentCapacityAndSkipsBody(t *testing.T) {
	paths := config.BuildPaths(t.TempDir(), t.TempDir())
	cfg := config.DefaultGatewayConfig()
	cfg.Shell.Enabled, cfg.Shell.RunAsUser, cfg.Shell.WorkingDir = true, `.\test-user`, t.TempDir()
	authMgr, _, err := auth.NewManager(paths.MasterTokenFile, paths.ScopedTokensFile, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	auditLog, err := audit.Open(paths.AuditLogFile)
	if err != nil {
		t.Fatal(err)
	}
	defer auditLog.Close()
	mgr, err := NewManagerWithShellBackend(paths, cfg, authMgr, auditLog, &stubShellBackend{})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	if err := mgr.ToggleRemoteConfig(true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := mgr.ToggleShell(true); err != nil {
		t.Fatal(err)
	}
	_, manageToken, err := authMgr.CreateScoped("manage-approver", []string{"approve:manage"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, shellToken, err := authMgr.CreateScoped("shell-approver", []string{"approve:shell"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{mgr: mgr, slots: make(chan struct{}, 1), manageDisable: make(chan struct{}, 1), shellDisable: make(chan struct{}, 1)}
	srv.slots <- struct{}{}
	srv.shellDisable <- struct{}{}

	call := func(method, path, token string, wantStatus int) {
		t.Helper()
		r := httptest.NewRequest(method, path, unreadEmergencyBody{t})
		r.Header.Set("Authorization", "Bearer "+token)
		w := &emergencyRecorder{ResponseRecorder: httptest.NewRecorder()}
		srv.ServeHTTP(w, r)
		if w.Code != wantStatus || w.Result().Header.Get("Connection") != "close" || w.deadline.IsZero() {
			t.Fatalf("%s %s: status=%d deadline=%v headers=%v body=%s", method, path, w.Code, w.deadline, w.Header(), w.Body)
		}
	}
	call(http.MethodPost, "/shell/exec", shellToken, http.StatusServiceUnavailable)
	call(http.MethodGet, "/shell/disable", shellToken, http.StatusServiceUnavailable)
	call(http.MethodPost, "/shell/disable", manageToken, http.StatusForbidden)
	call(http.MethodPost, "/manage/disable", manageToken, http.StatusOK)
	if mgr.RemoteConfigEnabled() || !mgr.ShellEnabled() {
		t.Fatal("manage disable did not close its own gate")
	}
	<-srv.shellDisable
	call(http.MethodPost, "/shell/disable", shellToken, http.StatusOK)
	if mgr.ShellEnabled() {
		t.Fatal("shell disable did not close its gate")
	}
}
