package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/LORE-AILabs/tsgateway/internal/fsutil"
)

var (
	// MasterTokenPattern matches Python secrets.token_urlsafe(32) (43 URL-safe base64 chars)
	// as well as longer tokens if imported by the user.
	MasterTokenPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{32,128}$`)
	scopePattern       = regexp.MustCompile(`^(?:\*|provision|restart|shell|approve:manage|approve:shell)$`)
	labelPattern       = regexp.MustCompile(`^[\p{L}\p{N}_ .:-]{1,64}$`)

	ErrUnauthorized = errors.New("unauthorized")
	ErrForbidden    = errors.New("forbidden")
)

// ScopedToken represents a hashed optional scoped token stored in tokens.json.
type ScopedToken struct {
	ID        string     `json:"id"`
	Label     string     `json:"label"`
	Hash      string     `json:"sha256"`
	Prefix    string     `json:"prefix"` // non-secret first 6 chars for UI display
	Scopes    []string   `json:"scopes"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Revoked   bool       `json:"revoked"`
}

type tokenStoreFile struct {
	Version int           `json:"version"`
	Tokens  []ScopedToken `json:"tokens"`
}

// Principal identifies an authenticated caller.
type Principal struct {
	VerifiedDevice bool // set only after attested enrollment checks
	ID             string
	Label          string
	IsMaster       bool
	Scopes         []string
	TailscaleUser  string
}

// IsApprover reports whether the principal holds an explicit approver scope.
func (p Principal) IsApprover() bool {
	if p.IsMaster {
		return false
	}
	return slices.Contains(p.Scopes, "approve:manage") || slices.Contains(p.Scopes, "approve:shell")
}

// HasStrictScope checks for an explicit scope WITHOUT master or "*" wildcard inheritance.
func (p Principal) HasStrictScope(target string) bool {
	if p.IsMaster {
		return false
	}
	return slices.Contains(p.Scopes, target)
}

// IsManageApprover reports whether the principal is an explicit /manage approver (never master or "*").
func (p Principal) IsManageApprover() bool { return p.HasStrictScope("approve:manage") }

// IsShellApprover reports whether the principal is an explicit /shell approver (never master or "*").
func (p Principal) IsShellApprover() bool { return p.HasStrictScope("approve:shell") }

// AllowsShell reports whether the principal holds the explicit /shell execution scope (never master or "*").
func (p Principal) AllowsShell() bool { return p.HasStrictScope("shell") }

// AllowsRestart reports whether the principal is the master token or explicitly holds the standalone "restart" scope.
// Wildcard ("*") tokens, mixed-scope tokens, service/provision/shell tokens, and approver tokens are NOT allowed.
func (p Principal) AllowsRestart() bool {
	if p.IsApprover() {
		return false
	}
	if p.IsMaster {
		return true
	}
	return len(p.Scopes) == 1 && p.Scopes[0] == "restart"
}

// AllowsManageRestart reports whether the principal is allowed to call /manage/restart or
// GET /manage/system/info (master token or explicit "provision" scope; never "*", approver,
// shell, or legacy standalone restart tokens).
func (p Principal) AllowsManageRestart() bool {
	if p.IsApprover() {
		return false
	}
	if p.IsMaster {
		return true
	}
	return p.HasStrictScope("provision")
}

// Allows checks whether the principal has permission for targetScope and optional tier.
// Approver tokens are strictly isolated and never allowed on operational/provisioning routes.
func (p Principal) Allows(serviceScope, tier string) bool {
	if p.IsApprover() {
		return false
	}
	if p.IsMaster {
		return true
	}
	for _, s := range p.Scopes {
		if s == "*" || s == serviceScope {
			return true
		}
		if tier != "" && s == "tier:"+tier {
			return true
		}
	}
	return false
}

// Manager validates Bearer tokens (master + scoped) and optional Tailscale-User-Login allowlists.
type Manager struct {
	mu              sync.RWMutex
	masterPath      string
	scopedPath      string
	masterHash      [sha256.Size]byte
	masterRecovered bool
	scoped          []ScopedToken
	allowedTSUsers  []string
	approverTSUsers []string
}

// MasterLoadResult describes what happened to the master credential at startup.
type MasterLoadResult string

const (
	MasterLoaded    MasterLoadResult = "loaded"
	MasterCreated   MasterLoadResult = "created"
	MasterMigrated  MasterLoadResult = "migrated"
	MasterRecovered MasterLoadResult = "recovered"
)

// NewManager loads or initializes the token manager. Only createMasterIfMissing
// permits issuing a new credential, including recovery of corrupt DPAPI data.
func NewManager(masterPath, scopedPath string, allowedTSUsers []string, createMasterIfMissing bool) (*Manager, MasterLoadResult, error) {
	m := &Manager{
		masterPath:     masterPath,
		scopedPath:     scopedPath,
		allowedTSUsers: normalizeUsers(allowedTSUsers),
	}
	masterDir := filepath.Dir(masterPath)
	if err := fsutil.VerifyPrivateDir(masterDir); err != nil {
		if !createMasterIfMissing || !os.IsNotExist(err) {
			return nil, "", fmt.Errorf("verify master token directory: %w", err)
		}
		if err := fsutil.EnsurePrivateDir(masterDir); err != nil {
			return nil, "", err
		}
	}
	if scopedPath != "" && filepath.Dir(scopedPath) != masterDir {
		if err := fsutil.VerifyPrivateDir(filepath.Dir(scopedPath)); err != nil {
			return nil, "", fmt.Errorf("verify scoped token directory: %w", err)
		}
	}
	// Validate scoped tokens before committing a one-time master recovery.
	if scopedPath != "" {
		if err := m.loadScopedLocked(); err != nil {
			return nil, "", err
		}
	}
	result, err := m.loadMaster(createMasterIfMissing, unprotectMasterToken, fsutil.WriteFileAtomic)
	if err != nil {
		return nil, "", err
	}
	m.masterRecovered = result == MasterRecovered
	return m, result, nil
}

func (m *Manager) loadMaster(allowCreate bool, unprotect func([]byte) (string, error), writeAtomic func(string, []byte, bool) error) (MasterLoadResult, error) {
	raw, err := fsutil.ReadPrivateFile(m.masterPath)
	if err != nil && !(os.IsNotExist(err) && allowCreate) {
		return "", fmt.Errorf("read master token: %w", err)
	}
	token := strings.TrimSpace(string(raw))
	result := MasterMigrated
	if err != nil {
		result = MasterCreated
	} else if payload, ok := strings.CutPrefix(token, dpapiMasterPrefix); ok {
		token, err = readDPAPIMaster(payload, unprotect)
		if err != nil {
			if !allowCreate || !errors.Is(err, errInvalidDPAPIData) {
				return "", fmt.Errorf("read DPAPI master token: %w", err)
			}
			result = MasterRecovered
		}
	} else if encoded, ok := strings.CutPrefix(token, "sha256:"); ok {
		digest, err := hex.DecodeString(encoded)
		if err != nil || len(digest) != sha256.Size {
			return "", errors.New("invalid master token verifier")
		}
		copy(m.masterHash[:], digest)
		return MasterLoaded, nil
	} else if !MasterTokenPattern.MatchString(token) {
		return "", errors.New("invalid master token format")
	}

	if result == MasterCreated || result == MasterRecovered {
		token, err = GenerateToken()
		if err != nil {
			return "", err
		}
	}
	if result == MasterRecovered {
		if err := backupDPAPIMaster(m.masterPath, raw); err != nil {
			return "", fmt.Errorf("preserve unreadable master token: %w", err)
		}
	}
	if err := writeAtomic(m.masterPath, masterVerifier(token), true); err != nil {
		return "", fmt.Errorf("write master token: %w", err)
	}
	m.setMasterLocked(token)
	return result, nil
}

// NewMemoryManager creates an in-memory manager for tests.
func NewMemoryManager(masterToken string, allowedTSUsers []string) *Manager {
	m := &Manager{allowedTSUsers: normalizeUsers(allowedTSUsers)}
	m.setMasterLocked(masterToken)
	return m
}

func (m *Manager) setMasterLocked(token string) {
	m.masterHash = sha256.Sum256([]byte(token))
}

func masterVerifier(token string) []byte {
	return []byte(fmt.Sprintf("sha256:%x\n", sha256.Sum256([]byte(token))))
}

func normalizeUsers(users []string) []string {
	out := make([]string, 0, len(users))
	for _, u := range users {
		u = strings.TrimSpace(strings.ToLower(u))
		if u != "" {
			out = append(out, u)
		}
	}
	return out
}

// GenerateToken generates a 32-byte (256-bit) URL-safe base64 token (43 chars, compatible with Python secrets.token_urlsafe(32)).
func GenerateToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// InitMasterToken creates masterPath exclusively (fails if it already exists).
func InitMasterToken(masterPath string) (string, error) {
	if _, err := os.Lstat(masterPath); err == nil {
		return "", os.ErrExist
	} else if !os.IsNotExist(err) {
		return "", err
	}
	if err := fsutil.EnsurePrivateDir(filepath.Dir(masterPath)); err != nil {
		return "", err
	}
	token, err := GenerateToken()
	if err != nil {
		return "", err
	}
	f, err := fsutil.OpenPrivateFile(masterPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY)
	if err != nil {
		return "", err
	}
	_, writeErr := f.Write(masterVerifier(token))
	closeErr := f.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		_ = os.Remove(masterPath)
		return "", err
	}
	return token, nil
}

func (m *Manager) loadScopedLocked() error {
	raw, err := fsutil.ReadPrivateFile(m.scopedPath)
	if err != nil {
		if os.IsNotExist(err) {
			m.scoped = nil
			return nil
		}
		return fmt.Errorf("read tokens.json: %w", err)
	}
	var doc tokenStoreFile
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("parse tokens.json: %w", err)
	}
	if doc.Version != 1 {
		return fmt.Errorf("unsupported tokens.json version %d", doc.Version)
	}
	for i := range doc.Tokens {
		cleanScopes, err := ValidateScopedTokenScopes(doc.Tokens[i].Scopes)
		if err != nil {
			// Apply the issuance rules to persisted records and preserve other valid tokens.
			doc.Tokens[i].Revoked = true
		} else {
			doc.Tokens[i].Scopes = cleanScopes
		}
	}
	m.scoped = doc.Tokens
	return nil
}

func (m *Manager) saveScopedLocked() error {
	if m.scopedPath == "" {
		return nil
	}
	doc := tokenStoreFile{Version: 1, Tokens: m.scoped}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return fsutil.WriteFileAtomic(m.scopedPath, data, true)
}

// SetAllowedTailscaleUsers updates the optional Tailscale-User-Login allowlist live.
func (m *Manager) SetAllowedTailscaleUsers(users []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.allowedTSUsers = normalizeUsers(users)
}

// SetApproverTailscaleUsers updates the optional Tailscale-User-Login allowlist enforced specifically on approver routes.
func (m *Manager) SetApproverTailscaleUsers(users []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.approverTSUsers = normalizeUsers(users)
}

// CheckApproverTailscaleUser verifies p.TailscaleUser against approverTSUsers when configured.
func (m *Manager) CheckApproverTailscaleUser(p Principal) bool {
	m.mu.RLock()
	allowed := m.approverTSUsers
	m.mu.RUnlock()
	if len(allowed) == 0 {
		return true
	}
	u := strings.ToLower(strings.TrimSpace(p.TailscaleUser))
	return u != "" && slices.Contains(allowed, u)
}

// MasterPath returns the path to the master token file.
func (m *Manager) MasterPath() string { return m.masterPath }

// MasterRecovered reports whether this startup recovered the master and it
// has not yet been rotated by the owner.
func (m *Manager) MasterRecovered() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.masterRecovered
}

// RotateMaster replaces the master token atomically.
func (m *Manager) RotateMaster(custom string) (string, error) {
	token := strings.TrimSpace(custom)
	if token == "" {
		var err error
		token, err = GenerateToken()
		if err != nil {
			return "", err
		}
	} else if !MasterTokenPattern.MatchString(token) {
		return "", errors.New("token must be 32-128 URL-safe base64 characters")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.masterPath != "" {
		if err := fsutil.WriteFileAtomic(m.masterPath, masterVerifier(token), true); err != nil {
			return "", err
		}
	}
	m.setMasterLocked(token)
	m.masterRecovered = false
	return token, nil
}

// ValidateScopedTokenScopes normalizes and validates a non-master scoped token's scope list.
// Both token issuance and persisted-token loading share this validation so isolated scopes
// ("approve:manage", "approve:shell", "restart", and "shell") cannot be mixed with other scopes.
func ValidateScopedTokenScopes(scopes []string) ([]string, error) {
	if len(scopes) == 0 || len(scopes) > 32 {
		return nil, errors.New("supply 1 to 32 scopes")
	}
	cleanScopes := make([]string, 0, len(scopes))
	for _, s := range scopes {
		s = strings.TrimSpace(s)
		if !scopePattern.MatchString(s) {
			return nil, fmt.Errorf("invalid scope %q", s)
		}
		if !slices.Contains(cleanScopes, s) {
			cleanScopes = append(cleanScopes, s)
		}
	}
	if len(cleanScopes) > 1 {
		for _, s := range []string{"approve:manage", "approve:shell", "restart", "shell"} {
			if slices.Contains(cleanScopes, s) {
				return nil, fmt.Errorf("%s must be issued as a standalone single-scope token", s)
			}
		}
	}
	return cleanScopes, nil
}

// CreateScoped issues a new scoped token, persists its SHA-256 hash, and returns the record + one-time plaintext token.
func (m *Manager) CreateScoped(label string, scopes []string, ttl time.Duration) (ScopedToken, string, error) {
	if ttl < 0 {
		return ScopedToken{}, "", errors.New("token TTL cannot be negative")
	}
	label = strings.TrimSpace(label)
	if !labelPattern.MatchString(label) {
		return ScopedToken{}, "", errors.New("invalid token label")
	}
	cleanScopes, err := ValidateScopedTokenScopes(scopes)
	if err != nil {
		return ScopedToken{}, "", err
	}
	plain, err := GenerateToken()
	if err != nil {
		return ScopedToken{}, "", err
	}
	idBytes := make([]byte, 8)
	if _, err := rand.Read(idBytes); err != nil {
		return ScopedToken{}, "", err
	}
	sum := sha256.Sum256([]byte(plain))
	now := time.Now().UTC()
	rec := ScopedToken{
		ID:        hex.EncodeToString(idBytes),
		Label:     label,
		Hash:      hex.EncodeToString(sum[:]),
		Prefix:    plain[:6],
		Scopes:    cleanScopes,
		CreatedAt: now,
	}
	if ttl > 0 {
		exp := now.Add(ttl)
		rec.ExpiresAt = &exp
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.scoped) >= 64 {
		return ScopedToken{}, "", errors.New("maximum 64 scoped tokens reached; delete unused tokens first")
	}
	m.scoped = append(m.scoped, rec)
	if err := m.saveScopedLocked(); err != nil {
		m.scoped = m.scoped[:len(m.scoped)-1]
		return ScopedToken{}, "", err
	}
	return rec, plain, nil
}

// ListScoped returns copies of all stored scoped token metadata (never plaintext).
func (m *Manager) ListScoped() []ScopedToken {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]ScopedToken, len(m.scoped))
	copy(out, m.scoped)
	return out
}

// CountActiveStrictScope returns the number of non-revoked, non-expired scoped tokens
// that explicitly contain targetScope (master and "*" wildcard are never counted).
func (m *Manager) CountActiveStrictScope(targetScope string) int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	now := time.Now().UTC()
	count := 0
	for _, t := range m.scoped {
		if t.Revoked {
			continue
		}
		if t.ExpiresAt != nil && now.After(*t.ExpiresAt) {
			continue
		}
		if slices.Contains(t.Scopes, targetScope) {
			count++
		}
	}
	return count
}

// RevokeScoped revokes (or deletes if remove==true) a scoped token by ID.
func (m *Manager) RevokeScoped(id string, remove bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	idx := -1
	for i := range m.scoped {
		if m.scoped[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return os.ErrNotExist
	}
	backup := slices.Clone(m.scoped)
	if remove {
		m.scoped = append(m.scoped[:idx], m.scoped[idx+1:]...)
	} else {
		m.scoped[idx].Revoked = true
	}
	if err := m.saveScopedLocked(); err != nil {
		m.scoped = backup
		return err
	}
	return nil
}

// Authenticate verifies Authorization: Bearer <token> and optional Tailscale-User-Login.
func (m *Manager) Authenticate(r *http.Request) (Principal, error) {
	return m.authenticate(r.Header.Values("Authorization"), strings.TrimSpace(r.Header.Get("Tailscale-User-Login")), true)
}

// AuthenticateBearer checks the credential alone. Attested approval separately
// applies the global login policy to its authenticated transport assertion.
func (m *Manager) AuthenticateBearer(r *http.Request) (Principal, error) {
	return m.authenticate(r.Header.Values("Authorization"), "", false)
}

// AuthenticateHeader verifies a named Bearer header (such as X-Secondary-Authorization)
// along with optional Tailscale-User-Login.
func (m *Manager) AuthenticateHeader(r *http.Request, headerName string) (Principal, error) {
	return m.authenticate(r.Header.Values(headerName), strings.TrimSpace(r.Header.Get("Tailscale-User-Login")), true)
}

// AuthenticateBearerHeader checks a named Bearer header credential alone (for attested mTLS requests).
func (m *Manager) AuthenticateBearerHeader(r *http.Request, headerName string) (Principal, error) {
	return m.authenticate(r.Header.Values(headerName), "", false)
}

// CheckAllowedTailscaleUser applies the optional global login allowlist.
func (m *Manager) CheckAllowedTailscaleUser(user string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return allowsTailscaleUser(m.allowedTSUsers, strings.TrimSpace(user))
}

func allowsTailscaleUser(allowed []string, user string) bool {
	return len(allowed) == 0 || (user != "" && slices.Contains(allowed, strings.ToLower(user)))
}

func (m *Manager) authenticate(headers []string, tsUser string, checkLegacyUser bool) (Principal, error) {
	if len(headers) != 1 {
		return Principal{}, ErrUnauthorized
	}
	authHeader := headers[0]

	m.mu.RLock()
	defer m.mu.RUnlock()

	if checkLegacyUser && !allowsTailscaleUser(m.allowedTSUsers, tsUser) {
		return Principal{TailscaleUser: tsUser}, ErrUnauthorized
	}

	if !strings.HasPrefix(authHeader, "Bearer ") {
		return Principal{TailscaleUser: tsUser}, ErrUnauthorized
	}
	raw := authHeader[len("Bearer "):]
	if len(raw) < 32 || len(raw) > 256 {
		return Principal{TailscaleUser: tsUser}, ErrUnauthorized
	}
	sum := sha256.Sum256([]byte(raw))
	if subtle.ConstantTimeCompare(sum[:], m.masterHash[:]) == 1 {
		return Principal{
			ID:            "master",
			Label:         "master",
			IsMaster:      true,
			Scopes:        []string{"*"},
			TailscaleUser: tsUser,
		}, nil
	}

	digestHex := hex.EncodeToString(sum[:])
	now := time.Now().UTC()

	// Constant-time scan over all scoped tokens.
	var matched *ScopedToken
	for i := range m.scoped {
		if subtle.ConstantTimeCompare([]byte(digestHex), []byte(m.scoped[i].Hash)) == 1 {
			t := m.scoped[i]
			matched = &t
		}
	}
	if matched == nil || matched.Revoked {
		return Principal{TailscaleUser: tsUser}, ErrUnauthorized
	}
	if matched.ExpiresAt != nil && now.After(*matched.ExpiresAt) {
		return Principal{TailscaleUser: tsUser}, ErrUnauthorized
	}
	if _, err := ValidateScopedTokenScopes(matched.Scopes); err != nil {
		return Principal{TailscaleUser: tsUser}, ErrUnauthorized
	}
	return Principal{
		ID:            matched.ID,
		Label:         matched.Label,
		IsMaster:      false,
		Scopes:        slices.Clone(matched.Scopes),
		TailscaleUser: tsUser,
	}, nil
}
