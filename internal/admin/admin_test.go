package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/LORE-AILabs/tsgateway/internal/audit"
	"github.com/LORE-AILabs/tsgateway/internal/auth"
	"github.com/LORE-AILabs/tsgateway/internal/config"
	"github.com/LORE-AILabs/tsgateway/internal/gateway"
	"github.com/LORE-AILabs/tsgateway/internal/shell"
)

// The Admin test exercises approvals without requiring a Windows logon or
// an enrolled directory. Only the generic backend operations are exposed.
type adminTestShellBackend struct{ shell.Backend }

func testManager(t *testing.T) *gateway.Manager {
	t.Helper()
	return testManagerWithPaths(t, config.BuildPaths(t.TempDir(), t.TempDir()))
}

func testManagerWithPaths(t *testing.T, paths config.Paths) *gateway.Manager {
	t.Helper()
	cfg := config.DefaultGatewayConfig()
	authMgr, _, err := auth.NewManager(paths.MasterTokenFile, paths.ScopedTokensFile, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	auditLog, _ := audit.Open("")
	backend := adminTestShellBackend{Backend: shell.NewDefaultBackend(paths.ShellWorkDirPinFile)}
	mgr, err := gateway.NewManagerWithShellBackend(paths, cfg, authMgr, auditLog, backend)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mgr.Close)
	return mgr
}

func TestAdminOneTimeLoginCSRFAndMutations(t *testing.T) {
	mgr := testManager(t)
	adm := testAdmin(t, mgr)
	requireAdminError(t, serve(adm, adminRequest(adm, http.MethodGet, "/api/status", "")), http.StatusUnauthorized, "admin_auth_required")

	code := issueCode(t, adm)
	login := loginRequest(adm, code)
	cookie, proof := requireLogin(t, serve(adm, login))
	requireAdminError(t, serve(adm, loginRequest(adm, code)), http.StatusUnauthorized, "invalid_or_expired_code")

	session := apiRequest(adm, http.MethodGet, "/api/session", "", cookie, proof, "")
	response := serve(adm, session)
	requireStatus(t, response, http.StatusOK)
	var metadata struct {
		CSRF     string `json:"csrf_token"`
		Version  string `json:"version"`
		StateDir string `json:"state_dir"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &metadata); err != nil {
		t.Fatal(err)
	}
	csrf := metadata.CSRF
	requireSecret(t, csrf)
	if metadata.Version != "test" || metadata.StateDir != mgr.Paths().StateDir || csrf == proof || csrf == cookie.Value {
		t.Fatal("session metadata or credential separation is invalid")
	}
	if response.Header().Get("Set-Cookie") != "" || strings.Contains(response.Body.String(), proof) {
		t.Fatal("session endpoint returned unexpected credentials")
	}

	if err := mgr.ToggleRemoteConfig(true); err != nil {
		t.Fatal(err)
	}
	for _, badCSRF := range []string{"", "wrong"} {
		req := apiRequest(adm, http.MethodPost, "/api/remote-config/toggle", `{"enabled":false}`, cookie, proof, badCSRF)
		requireAdminError(t, serve(adm, req), http.StatusForbidden, "csrf_invalid")
		if !mgr.RemoteConfigEnabled() {
			t.Fatal("remote-config state changed after CSRF rejection")
		}
	}

	postAdmin := func(path, body string) int {
		return serve(adm, apiRequest(adm, http.MethodPost, path, body, cookie, proof, csrf)).Code
	}
	if st := postAdmin("/api/remote-config/toggle", `{"enabled":false}`); st != http.StatusOK || mgr.RemoteConfigEnabled() {
		t.Fatalf("remote-config toggle OFF expected 200+disabled, got %d", st)
	}
	if st := postAdmin("/api/remote-config/toggle", `{"enabled":true}`); st != http.StatusOK || !mgr.RemoteConfigEnabled() {
		t.Fatalf("remote-config toggle ON expected 200+enabled, got %d", st)
	}
	if st := postAdmin("/api/remote-config/toggle", `{"enabled":false}`); st != http.StatusOK || mgr.RemoteConfigEnabled() {
		t.Fatalf("remote-config toggle OFF expected 200+disabled, got %d", st)
	}

	// Pending /manage request can be rejected or approved locally from Admin UI with CSRF protection.
	req1, _, err := mgr.RequestManageAccess("admin reject test", "muse", "")
	if err != nil {
		t.Fatalf("RequestManageAccess 1: %v", err)
	}
	if st := postAdmin("/api/remote-config/reject", `{"request_id":"`+req1.ID+`","reason":"nope"}`); st != http.StatusOK {
		t.Fatalf("admin reject expected 200, got %d", st)
	}
	if mgr.RemoteConfigEnabled() || mgr.Snapshot().PendingManageRequest != nil {
		t.Fatal("expected manage OFF and no pending request after local reject")
	}

	req2, _, err := mgr.RequestManageAccess("admin approve test", "muse", "")
	if err != nil {
		t.Fatalf("RequestManageAccess 2: %v", err)
	}
	if st := postAdmin("/api/remote-config/approve", `{"request_id":"`+req2.ID+`"}`); st != http.StatusOK {
		t.Fatalf("admin approve expected 200, got %d", st)
	}
	if !mgr.RemoteConfigEnabled() || mgr.Snapshot().PendingManageRequest != nil {
		t.Fatal("expected manage ON and pending request consumed after local approve")
	}

	// Opt-in without run_as_user / working_dir must be rejected with 400.
	if st := postAdmin("/api/shell/config", `{"enabled":true}`); st != http.StatusBadRequest {
		t.Fatalf("opt-in without run_as_user/working_dir expected 400, got %d", st)
	}

	// Local Admin /shell config opt-in, approval/rejection, toggle OFF, kill-all, and transcripts API.
	workDir := t.TempDir()
	shellCfgBody := `{"enabled":true,"run_as_user":".\\muse-shell","working_dir":` + func() string { b, _ := json.Marshal(workDir); return string(b) }() + `,"shell_binary":"powershell.exe"}`
	if st := postAdmin("/api/shell/config", shellCfgBody); st != http.StatusOK {
		t.Fatalf("admin /api/shell/config expected 200, got %d", st)
	}
	if mgr.Snapshot().Shell.HasExecToken {
		t.Fatal("expected HasExecToken=false before issuing shell token")
	}
	if st := postAdmin("/api/tokens/scoped/create", `{"label":"muse-shell-exec","scopes":["shell"],"ttl_hours":0}`); st != http.StatusOK {
		t.Fatalf("create shell token expected 200, got %d", st)
	}
	if !mgr.Snapshot().Shell.HasExecToken {
		t.Fatal("expected HasExecToken=true after issuing shell token")
	}
	shReq1, _, err := mgr.RequestShellAccess("shell reject test", "", "muse-shell", "")
	if err != nil {
		t.Fatalf("RequestShellAccess 1: %v", err)
	}
	if st := postAdmin("/api/shell/reject", `{"request_id":"`+shReq1.ID+`","reason":"no"}`); st != http.StatusOK {
		t.Fatalf("admin /api/shell/reject expected 200, got %d", st)
	}
	shReq2, _, err := mgr.RequestShellAccess("shell approve test", "whoami", "muse-shell", "")
	if err != nil {
		t.Fatalf("RequestShellAccess 2: %v", err)
	}
	if st := postAdmin("/api/shell/approve", `{"request_id":"`+shReq2.ID+`"}`); st != http.StatusOK || !mgr.ShellEnabled() {
		t.Fatalf("admin /api/shell/approve expected 200+enabled, got %d", st)
	}
	if st := postAdmin("/api/shell/kill-all", `{}`); st != http.StatusOK {
		t.Fatalf("admin /api/shell/kill-all expected 200, got %d", st)
	}
	if st := postAdmin("/api/shell/toggle", `{"enabled":false}`); st != http.StatusOK || mgr.ShellEnabled() {
		t.Fatalf("admin /api/shell/toggle OFF expected 200+disabled, got %d", st)
	}
	requireStatus(t, serve(adm, apiRequest(adm, http.MethodGet, "/api/shell/transcripts", "", cookie, proof, "")), http.StatusOK)

	// Deleted admin endpoints must return 404.
	for _, retired := range []string{"/api/comfyui/toggle", "/api/comfyui/edits-policy", "/api/services/upsert", "/api/experiments"} {
		if st := postAdmin(retired, `{}`); st != http.StatusNotFound {
			t.Fatalf("retired admin endpoint %s expected 404, got %d", retired, st)
		}
	}
}

func TestTokenListAndTTLBounds(t *testing.T) {
	mgr := testManager(t)
	adm := testAdmin(t, mgr)
	cookie, proof := requireLogin(t, serve(adm, loginRequest(adm, issueCode(t, adm))))
	secret, err := mgr.Auth().RotateMaster("")
	if err != nil {
		t.Fatal(err)
	}
	response := serve(adm, apiRequest(adm, http.MethodGet, "/api/tokens", "", cookie, proof, ""))
	requireStatus(t, response, 200)
	if text := response.Body.String(); strings.Contains(text, "master_token") || strings.Contains(text, secret) {
		t.Fatal("list exposed master")
	}
	for _, tc := range []struct {
		hours int
		valid bool
	}{{-1, false}, {0, true}, {1, true}, {2562047, true}, {2562048, false}} {
		ttl, ok := tokenTTL(tc.hours)
		if ok != tc.valid || ok && tc.hours > 0 && ttl <= 0 {
			t.Fatalf("hours %d -> %s (%v)", tc.hours, ttl, ok)
		}
	}
}

func TestCreateScopedTokenTTL(t *testing.T) {
	mgr := testManager(t)
	adm := testAdmin(t, mgr)
	create := func(ttl string) *httptest.ResponseRecorder {
		if ttl != "" {
			ttl = `,"ttl_hours":` + ttl
		}
		body := `{"label":"test","scopes":["provision"]` + ttl + `}`
		w := httptest.NewRecorder()
		adm.serveAPI(w, httptest.NewRequest(http.MethodPost, "/api/tokens/scoped/create", strings.NewReader(body)), nil)
		return w
	}
	for _, ttl := range []string{"", "null", `""`, "0.5", "-1", "2562048"} {
		if w := create(ttl); w.Code != http.StatusBadRequest || len(mgr.Auth().ListScoped()) != 0 {
			t.Fatalf("invalid TTL %q: expected 400 and no token, got %d", ttl, w.Code)
		}
	}
	requireStatus(t, create("24"), http.StatusOK)
	requireStatus(t, create("0"), http.StatusOK)
	tokens := mgr.Auth().ListScoped()
	if len(tokens) != 2 || tokens[0].ExpiresAt == nil || tokens[0].ExpiresAt.Sub(tokens[0].CreatedAt) != 24*time.Hour {
		t.Fatal("expected the first token to expire after 24 hours")
	}
	if tokens[1].ExpiresAt != nil {
		t.Fatal("expected explicit zero to issue a token without expiry")
	}
}

func TestAdminTokenTTLUI(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is required for the token TTL UI test")
	}
	if out, err := exec.Command(node, "testdata/tokens.js").CombinedOutput(); err != nil {
		t.Fatalf("token TTL UI: %v\n%s", err, out)
	}
}

func TestAdminPanicResult(t *testing.T) {
	m := testManager(t)
	s := testAdmin(t, m)
	if err := m.ToggleRemoteConfig(true); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.serveAPI(w, httptest.NewRequest("POST", "/api/experimental/panic-off", nil), nil)
	if m.RemoteConfigEnabled() || !strings.Contains(w.Body.String(), `"all_terminated":true`) || !strings.Contains(w.Body.String(), `"termination_retrying":false`) {
		t.Fatal(w.Body.String())
	}
}

func TestAdminStartupSettingsUI(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is required for the startup UI test")
	}
	if out, err := exec.Command(node, "testdata/startup.js").CombinedOutput(); err != nil {
		t.Fatalf("startup UI: %v\n%s", err, out)
	}
}

func TestAdminStartupSettingsRoundTrip(t *testing.T) {
	mgr := testManager(t)
	adm := testAdmin(t, mgr)
	code := issueCode(t, adm)
	cookie, proof := requireLogin(t, serve(adm, loginRequest(adm, code)))
	session := serve(adm, apiRequest(adm, http.MethodGet, "/api/session", "", cookie, proof, ""))
	requireStatus(t, session, http.StatusOK)
	var metadata struct {
		CSRF string `json:"csrf_token"`
	}
	if err := json.Unmarshal(session.Body.Bytes(), &metadata); err != nil {
		t.Fatal(err)
	}

	get := func() config.StartupSettings {
		w := serve(adm, apiRequest(adm, http.MethodGet, "/api/startup", "", cookie, proof, ""))
		requireStatus(t, w, http.StatusOK)
		var s config.StartupSettings
		if err := json.Unmarshal(w.Body.Bytes(), &s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	if s := get(); s.AutoEnableShell || s.AutoEnableManage {
		t.Fatalf("defaults must be off, got %+v", s)
	}
	// Mutation without CSRF must be rejected and not persist.
	w := serve(adm, apiRequest(adm, http.MethodPost, "/api/startup", `{"auto_enable_shell":true}`, cookie, proof, ""))
	requireAdminError(t, w, http.StatusForbidden, "csrf_invalid")
	if s := get(); s.AutoEnableShell {
		t.Fatal("startup settings changed after CSRF rejection")
	}
	w = serve(adm, apiRequest(adm, http.MethodPost, "/api/startup", `{"auto_enable_shell":true,"auto_enable_manage":true}`, cookie, proof, metadata.CSRF))
	requireStatus(t, w, http.StatusOK)
	if s := get(); !s.AutoEnableShell || !s.AutoEnableManage {
		t.Fatalf("settings did not persist, got %+v", s)
	}
	loaded, err := config.LoadStartupSettings(mgr.Paths().StartupFile)
	if err != nil || !loaded.AutoEnableShell || !loaded.AutoEnableManage {
		t.Fatalf("stored settings mismatch: %+v, %v", loaded, err)
	}
	if saved, err := config.ParseStartupSettings(w.Body.Bytes()); err != nil || saved != loaded {
		t.Fatalf("POST response differs from stored settings: %+v, %v", saved, err)
	}
	// Unknown keys are rejected by strict parsing.
	w = serve(adm, apiRequest(adm, http.MethodPost, "/api/startup", `{"auto_enable_shell":false,"bogus":true}`, cookie, proof, metadata.CSRF))
	requireAdminError(t, w, http.StatusBadRequest, "invalid_startup_settings")
}

func TestMasterRecoveryWarningUntilRotation(t *testing.T) {
	paths := config.BuildPaths(t.TempDir(), t.TempDir())
	if err := os.WriteFile(paths.MasterTokenFile, []byte("tgw-dpapi-v1:!!!"), 0o600); err != nil {
		t.Fatal(err)
	}
	mgr := testManagerWithPaths(t, paths)
	adm := testAdmin(t, mgr)
	cookie, proof := requireLogin(t, serve(adm, loginRequest(adm, issueCode(t, adm))))
	check := func(want bool) {
		t.Helper()
		w := serve(adm, apiRequest(adm, http.MethodGet, "/api/tokens", "", cookie, proof, ""))
		requireStatus(t, w, http.StatusOK)
		var response struct {
			Recovered *bool `json:"master_recovered"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || response.Recovered == nil || *response.Recovered != want {
			t.Fatalf("expected master_recovered=%t, got %s", want, w.Body)
		}
	}
	check(true)
	if _, err := mgr.Auth().RotateMaster("invalid"); err == nil {
		t.Fatal("invalid rotation succeeded")
	}
	check(true)
	if _, err := mgr.Auth().RotateMaster(""); err != nil {
		t.Fatal(err)
	}
	check(false)
}

func TestAdminPendingCardLayout(t *testing.T) {
	data, err := os.ReadFile("ui/style.css")
	if err != nil {
		t.Fatal(err)
	}
	css := regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(string(data), "")
	for selector, declarations := range map[string][]string{
		".pending-card":                {"flex-direction: column", "align-items: stretch"},
		".pending-card > :first-child": {"flex: 0 1 auto", "min-width: 0"},
		".pending-card .btn-row":       {"align-self: flex-end"},
	} {
		rule := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(selector) + `\s*\{([^{}]*)\}`)
		match := rule.FindStringSubmatch(css)
		if match == nil {
			t.Errorf("missing CSS rule %s", selector)
			continue
		}
		for _, declaration := range declarations {
			if !strings.Contains(match[1], declaration+";") {
				t.Errorf("%s missing %q", selector, declaration)
			}
		}
	}
}
