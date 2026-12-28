package auth

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestMasterAndScopedTokens(t *testing.T) {
	dir := t.TempDir()
	masterPath := filepath.Join(dir, "token")
	scopedPath := filepath.Join(dir, "tokens.json")

	mgr, result, err := NewManager(masterPath, scopedPath, nil, true)
	if err != nil || result != MasterCreated {
		t.Fatalf("NewManager: result=%v err=%v", result, err)
	}
	master, err := mgr.RotateMaster("")
	if err != nil {
		t.Fatal(err)
	}
	if len(master) != 43 {
		t.Fatalf("expected 43-char master token, got %d", len(master))
	}

	req := httptest.NewRequest(http.MethodGet, "/system/info", nil)
	if _, err := mgr.Authenticate(req); err == nil {
		t.Fatal("expected unauthenticated request to fail")
	}

	req.Header.Set("Authorization", "Bearer "+master)
	p, err := mgr.Authenticate(req)
	if err != nil || !p.IsMaster || !p.Allows("provision", "") {
		t.Fatalf("master auth failed: %+v err=%v", p, err)
	}

	// Retired scopes must be rejected at issuance.
	for _, retired := range []string{"comfyui", "experiments", "service:opencode", "tier:experimental"} {
		if _, _, err := mgr.CreateScoped("retired", []string{retired}, time.Hour); err == nil {
			t.Fatalf("retired scope %q must be rejected at issuance", retired)
		}
	}

	rec, plain, err := mgr.CreateScoped("muse-prov", []string{"provision"}, time.Hour)
	if err != nil {
		t.Fatalf("CreateScoped: %v", err)
	}

	// Reload from disk to ensure persistence.
	mgr2, result, err := NewManager(masterPath, scopedPath, nil, false)
	if err != nil || result != MasterLoaded {
		t.Fatalf("reload failed: result=%v err=%v", result, err)
	}

	req2 := httptest.NewRequest(http.MethodGet, "/manage/status", nil)
	req2.Header.Set("Authorization", "Bearer "+plain)
	p2, err := mgr2.Authenticate(req2)
	if err != nil {
		t.Fatalf("scoped auth failed: %v", err)
	}
	if p2.IsMaster || p2.Label != "muse-prov" {
		t.Fatalf("unexpected principal: %+v", p2)
	}
	if p2.AllowsRestart() || p2.AllowsShell() {
		t.Fatal("provision token must NOT allow restart or shell")
	}
	if !p2.Allows("provision", "") {
		t.Fatal("scoped token must allow granted scopes")
	}

	// Revoke token.
	if err := mgr2.RevokeScoped(rec.ID, false); err != nil {
		t.Fatalf("RevokeScoped: %v", err)
	}
	if _, err := mgr2.Authenticate(req2); err == nil {
		t.Fatal("revoked token must be rejected")
	}

	// Tailscale-User-Login allowlist check.
	mgr2.SetAllowedTailscaleUsers([]string{"alice@example.com"})
	if _, err := mgr2.Authenticate(req); err == nil {
		t.Fatal("missing Tailscale-User-Login must be rejected when allowlist is set")
	}
	req.Header.Set("Tailscale-User-Login", "Alice@Example.com")
	p3, err := mgr2.Authenticate(req)
	if err != nil || p3.TailscaleUser != "Alice@Example.com" {
		t.Fatalf("expected allowed Tailscale user, got %+v err=%v", p3, err)
	}
}

func TestApproverAndShellScopeIsolation(t *testing.T) {
	dir := t.TempDir()
	mgr, _, err := NewManager(filepath.Join(dir, "token"), filepath.Join(dir, "tokens.json"), nil, true)
	if err != nil {
		t.Fatal(err)
	}

	master, err := mgr.RotateMaster("")
	if err != nil {
		t.Fatal(err)
	}
	// Master and "*" tokens must NEVER inherit approve:manage, approve:shell, or shell scopes.
	masterReq := httptest.NewRequest(http.MethodPost, "/manage/enable", nil)
	masterReq.Header.Set("Authorization", "Bearer "+master)
	mp, err := mgr.Authenticate(masterReq)
	if err != nil {
		t.Fatalf("master auth: %v", err)
	}
	if mp.IsManageApprover() || mp.IsShellApprover() || mp.AllowsShell() || mp.IsApprover() {
		t.Fatalf("master must NEVER inherit approver or shell scopes: %+v", mp)
	}

	_, starTok, err := mgr.CreateScoped("wildcard", []string{"*"}, time.Hour)
	if err != nil {
		t.Fatalf("create wildcard: %v", err)
	}
	starReq := httptest.NewRequest(http.MethodPost, "/manage/enable", nil)
	starReq.Header.Set("Authorization", "Bearer "+starTok)
	sp, err := mgr.Authenticate(starReq)
	if err != nil {
		t.Fatalf("wildcard auth: %v", err)
	}
	if sp.IsManageApprover() || sp.IsShellApprover() || sp.AllowsShell() || sp.IsApprover() {
		t.Fatalf("wildcard token must NEVER inherit approver or shell scopes: %+v", sp)
	}

	for _, scopes := range [][]string{
		{"approve:manage", "provision"},
		{"approve:shell", "provision"},
		{"approve:manage", "approve:shell"},
		{"approve:shell", "shell"},
		{"shell", "*"},
		{"shell", "provision"},
		{"service:llama", " shell "},
		{"shell", "tier:regular"},
	} {
		if _, _, err := mgr.CreateScoped("mixed", scopes, 0); err == nil {
			t.Errorf("issued token with mixed scopes %v", scopes)
		}
	}

	// Valid standalone tokens: approve:manage, approve:shell, shell.
	_, appManageTok, err := mgr.CreateScoped("iphone-manage", []string{"approve:manage"}, 0)
	if err != nil {
		t.Fatalf("create approve:manage: %v", err)
	}
	_, appShellTok, err := mgr.CreateScoped("iphone-shell", []string{"approve:shell"}, 0)
	if err != nil {
		t.Fatalf("create approve:shell: %v", err)
	}
	_, shellTok, err := mgr.CreateScoped("muse-shell", []string{"shell"}, 0)
	if err != nil {
		t.Fatalf("create shell: %v", err)
	}

	authWith := func(tok, tsUser string) Principal {
		r := httptest.NewRequest(http.MethodGet, "/manage/requests", nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		if tsUser != "" {
			r.Header.Set("Tailscale-User-Login", tsUser)
		}
		p, err := mgr.Authenticate(r)
		if err != nil {
			t.Fatalf("auth failed: %v", err)
		}
		return p
	}

	pm := authWith(appManageTok, "")
	if !pm.IsManageApprover() || !pm.IsApprover() || pm.IsShellApprover() || pm.AllowsShell() {
		t.Fatalf("unexpected approve:manage principal: %+v", pm)
	}
	if pm.Allows("provision", "") || pm.Allows("comfyui", "permanent") || pm.Allows("experiments", "") {
		t.Fatalf("approve:manage must not allow operational routes: %+v", pm)
	}

	ps := authWith(appShellTok, "")
	if !ps.IsShellApprover() || !ps.IsApprover() || ps.IsManageApprover() || ps.AllowsShell() {
		t.Fatalf("unexpected approve:shell principal: %+v", ps)
	}
	if ps.Allows("provision", "") {
		t.Fatalf("approve:shell must not allow operational routes: %+v", ps)
	}

	psh := authWith(shellTok, "")
	if !psh.AllowsShell() || psh.IsManageApprover() || psh.IsShellApprover() || psh.IsApprover() {
		t.Fatalf("unexpected shell principal: %+v", psh)
	}

	// Approver-specific Tailscale-User-Login allowlist check.
	if !mgr.CheckApproverTailscaleUser(pm) {
		t.Fatal("empty approverTSUsers should allow")
	}
	mgr.SetApproverTailscaleUsers([]string{"owner@example.com"})
	if mgr.CheckApproverTailscaleUser(pm) {
		t.Fatal("empty Tailscale-User-Login must be denied when approverTSUsers is configured")
	}
	if mgr.CheckApproverTailscaleUser(authWith(appManageTok, "other@example.com")) {
		t.Fatal("non-matching Tailscale-User-Login must be denied")
	}
	if !mgr.CheckApproverTailscaleUser(authWith(appManageTok, "Owner@Example.com")) {
		t.Fatal("case-insensitive matching Tailscale-User-Login must be allowed")
	}

	// CountActiveStrictScope counts active explicit scopes only (ignores master, "*", and revoked tokens).
	if got := mgr.CountActiveStrictScope("shell"); got != 1 {
		t.Fatalf("expected 1 active shell token, got %d", got)
	}
	if got := mgr.CountActiveStrictScope("approve:shell"); got != 1 {
		t.Fatalf("expected 1 active approve:shell token, got %d", got)
	}
	if got := mgr.CountActiveStrictScope("approve:manage"); got != 1 {
		t.Fatalf("expected 1 active approve:manage token, got %d", got)
	}
	for _, rec := range mgr.ListScoped() {
		if len(rec.Scopes) == 1 && rec.Scopes[0] == "shell" {
			if err := mgr.RevokeScoped(rec.ID, false); err != nil {
				t.Fatalf("revoke shell token: %v", err)
			}
		}
	}
	if got := mgr.CountActiveStrictScope("shell"); got != 0 {
		t.Fatalf("revoked shell token must not be counted, got %d", got)
	}
}

func TestRestartScopeIsolation(t *testing.T) {
	dir := t.TempDir()
	mgr, _, err := NewManager(filepath.Join(dir, "token"), filepath.Join(dir, "tokens.json"), nil, true)
	if err != nil {
		t.Fatal(err)
	}

	// Disallowed combinations with restart scope: restart MUST be standalone (no mixing with ANY other scope).
	mixedRestartCases := [][]string{
		{"restart", "*"},
		{"restart", "shell"},
		{"restart", "approve:manage"},
		{"restart", "approve:shell"},
		{"restart", "comfyui"},
		{"restart", "provision"},
		{"restart", "service:llama"},
		{"restart", "experiments"},
		{"restart", "tier:permanent"},
		{"restart", "tier:experimental"},
	}
	for _, scopes := range mixedRestartCases {
		if _, _, err := mgr.CreateScoped("bad-mixed", scopes, 0); err == nil {
			t.Fatalf("combining restart with %v must fail at issuance", scopes)
		}
	}

	_, restartTok, err := mgr.CreateScoped("ops-restart", []string{"restart"}, 0)
	if err != nil {
		t.Fatalf("create restart token: %v", err)
	}
	_, starTok, _ := mgr.CreateScoped("wildcard", []string{"*"}, time.Hour)
	_, provTok, _ := mgr.CreateScoped("prov", []string{"provision"}, time.Hour)
	_, shellTok, _ := mgr.CreateScoped("sh", []string{"shell"}, 0)
	_, appManageTok, _ := mgr.CreateScoped("am", []string{"approve:manage"}, 0)
	_, appShellTok, _ := mgr.CreateScoped("as", []string{"approve:shell"}, 0)

	master, err := mgr.RotateMaster("")
	if err != nil {
		t.Fatal(err)
	}
	authTok := func(tok string) Principal {
		r := httptest.NewRequest(http.MethodPost, "/system/restart", nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		p, err := mgr.Authenticate(r)
		if err != nil {
			t.Fatalf("authenticate failed: %v", err)
		}
		return p
	}

	if !authTok(master).AllowsRestart() {
		t.Fatal("master token must allow restart")
	}
	pr := authTok(restartTok)
	if !pr.AllowsRestart() {
		t.Fatal("restart token must allow restart")
	}
	if pr.Allows("provision", "") || pr.AllowsShell() || pr.IsApprover() {
		t.Fatalf("restart token must not allow non-restart routes: %+v", pr)
	}

	for name, tok := range map[string]string{
		"wildcard":       starTok,
		"provision":      provTok,
		"shell":          shellTok,
		"approve:manage": appManageTok,
		"approve:shell":  appShellTok,
	} {
		if authTok(tok).AllowsRestart() {
			t.Fatalf("%s token must NOT allow restart", name)
		}
	}

	// Defense-in-depth: even a synthetic mixed-scope Principal must not allow restart.
	if (Principal{Label: "synthetic", Scopes: []string{"restart", "provision"}}).AllowsRestart() {
		t.Fatal("synthetic mixed-scope principal must not allow restart")
	}

	// AllowsManageRestart: master and explicit provision only (never wildcard, restart, shell, or approvers).
	if !authTok(master).AllowsManageRestart() {
		t.Fatal("master token must allow manage restart")
	}
	if !authTok(provTok).AllowsManageRestart() {
		t.Fatal("provision token must allow manage restart")
	}
	for name, tok := range map[string]string{
		"wildcard":       starTok,
		"restart":        restartTok,
		"shell":          shellTok,
		"approve:manage": appManageTok,
		"approve:shell":  appShellTok,
	} {
		if authTok(tok).AllowsManageRestart() {
			t.Fatalf("%s token must NOT allow manage restart", name)
		}
	}

	// AuthenticateHeader / AuthenticateBearerHeader verify named headers consistently.
	reqSec := httptest.NewRequest(http.MethodGet, "/approvals/requests", nil)
	reqSec.Header.Set("X-Secondary-Authorization", "Bearer "+appShellTok)
	secP, err := mgr.AuthenticateHeader(reqSec, "X-Secondary-Authorization")
	if err != nil || !secP.IsShellApprover() {
		t.Fatalf("AuthenticateHeader failed: p=%+v err=%v", secP, err)
	}
	secPB, err := mgr.AuthenticateBearerHeader(reqSec, "X-Secondary-Authorization")
	if err != nil || !secPB.IsShellApprover() {
		t.Fatalf("AuthenticateBearerHeader failed: p=%+v err=%v", secPB, err)
	}
}

func TestPersistedMixedStandaloneScopesRevokedOnLoad(t *testing.T) {
	dir := t.TempDir()
	masterPath := filepath.Join(dir, "token")
	scopedPath := filepath.Join(dir, "tokens.json")

	mgr, _, err := NewManager(masterPath, scopedPath, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	_, validRestartTok, err := mgr.CreateScoped("valid-restart", []string{"restart"}, 0)
	if err != nil {
		t.Fatalf("create valid restart token: %v", err)
	}
	_, validProvTok, err := mgr.CreateScoped("valid-prov", []string{"provision"}, 0)
	if err != nil {
		t.Fatalf("create valid provision token: %v", err)
	}

	validTokens := map[string]string{
		"shell":          "",
		"approve:shell":  "",
		"approve:manage": "",
	}
	for scope := range validTokens {
		_, plain, err := mgr.CreateScoped("standalone "+scope, []string{scope}, 0)
		if err != nil {
			t.Fatal(err)
		}
		validTokens[scope] = plain
	}

	// Insert legacy retired-scope and invalid mixed records directly because issuance rejects them.
	doc := tokenStoreFile{Version: 1, Tokens: mgr.ListScoped()}
	mixedScopes := map[string][]string{
		"legacy-comfy":         {"comfyui"},
		"legacy-experiments":   {"experiments"},
		"legacy-service":       {"service:llama"},
		"legacy-tier":          {"tier:experimental"},
		"mixed-star":           {"restart", "*"},
		"legacy-shell":         {"shell", "provision"},
		"mixed-approve-shell":  {"approve:shell", "provision"},
		"mixed-approve-manage": {"approve:manage", "provision"},
	}
	mixedTokens := make(map[string]string, len(mixedScopes))
	for id, scopes := range mixedScopes {
		plain, err := GenerateToken()
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(plain))
		doc.Tokens = append(doc.Tokens, ScopedToken{
			ID:        id,
			Label:     id,
			Hash:      hex.EncodeToString(sum[:]),
			Prefix:    plain[:6],
			Scopes:    scopes,
			CreatedAt: time.Now().UTC(),
		})
		mixedTokens[id] = plain
	}
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(scopedPath, out, 0o600); err != nil {
		t.Fatal(err)
	}

	reloaded, _, err := NewManager(masterPath, scopedPath, nil, false)
	if err != nil {
		t.Fatalf("reload NewManager: %v", err)
	}

	revoked := make(map[string]bool)
	for _, rec := range reloaded.ListScoped() {
		revoked[rec.ID] = rec.Revoked
	}
	authenticate := func(tok string) (Principal, error) {
		req := httptest.NewRequest(http.MethodGet, "/system/info", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		return reloaded.Authenticate(req)
	}
	for id, tok := range mixedTokens {
		if _, err := authenticate(tok); err != ErrUnauthorized || !revoked[id] {
			t.Errorf("invalid/retired record %s: auth error = %v, revoked = %v", id, err, revoked[id])
		}
	}
	for scope, tok := range validTokens {
		p, err := authenticate(tok)
		if err != nil || !p.HasStrictScope(scope) {
			t.Errorf("valid %s token failed after reload: p=%+v err=%v", scope, p, err)
		}
	}
	for _, scope := range []string{"restart", "shell", "approve:shell", "approve:manage"} {
		if got := reloaded.CountActiveStrictScope(scope); got != 1 {
			t.Errorf("active %s tokens = %d, want 1", scope, got)
		}
	}

	// Unrelated valid tokens must still authenticate and work normally.
	reqR := httptest.NewRequest(http.MethodPost, "/system/restart", nil)
	reqR.Header.Set("Authorization", "Bearer "+validRestartTok)
	pr, err := reloaded.Authenticate(reqR)
	if err != nil || !pr.AllowsRestart() {
		t.Fatalf("valid standalone restart token must still work: p=%+v err=%v", pr, err)
	}

	reqP := httptest.NewRequest(http.MethodGet, "/manage/status", nil)
	reqP.Header.Set("Authorization", "Bearer "+validProvTok)
	pp, err := reloaded.Authenticate(reqP)
	if err != nil || !pp.Allows("provision", "") {
		t.Fatalf("valid provision token must still work: p=%+v err=%v", pp, err)
	}
}

func TestMasterVerifierMigrationAndRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	legacy, err := GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(legacy+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	check := func(token string, want MasterLoadResult) *Manager {
		t.Helper()
		m, result, err := NewManager(path, "", nil, false)
		if err != nil || result != want {
			t.Fatalf("reload %v, result %v, want %v", err, result, want)
		}
		raw, err := os.ReadFile(path)
		if err != nil || string(raw) != string(masterVerifier(token)) {
			t.Fatal("unexpected verifier file")
		}
		req := httptest.NewRequest("GET", "/system/info", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		if p, err := m.Authenticate(req); err != nil || !p.IsMaster || p.AllowsShell() {
			t.Fatal("wrong master privileges")
		}
		req.Header.Set("Authorization", "Bearer "+string(raw[7:len(raw)-1]))
		if _, err := m.Authenticate(req); err == nil {
			t.Fatal("accepted verifier as credential")
		}
		return m
	}
	m := check(legacy, MasterMigrated)
	next, err := m.RotateMaster("")
	if err != nil {
		t.Fatal(err)
	}
	m = check(next, MasterLoaded)
	if _, _, err := m.CreateScoped("negative", []string{"shell"}, -time.Hour); err == nil {
		t.Fatal("accepted negative TTL")
	}
	if rec, _, err := m.CreateScoped("finite", []string{"shell"}, time.Hour); err != nil || rec.ExpiresAt == nil {
		t.Fatalf("missing expiry: %v", err)
	}
}

func TestInitMasterReturnsSecretOnlyOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	secret, err := InitMasterToken(path)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || string(raw) != string(masterVerifier(secret)) {
		t.Fatal("incorrect master verifier")
	}
	if _, err := InitMasterToken(path); !os.IsExist(err) {
		t.Fatal("overwrote existing master")
	}
}
