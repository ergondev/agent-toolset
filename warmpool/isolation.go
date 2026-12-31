package warmpool

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	// DefaultTokenTTL is the default lifetime for a scoped warm-pod session token.
	DefaultTokenTTL = 15 * time.Minute

	// DefaultMaxTokenTTL is the maximum allowed lifetime for a scoped warm-pod session token.
	DefaultMaxTokenTTL = 1 * time.Hour

	minHMACKeyBytes = 32
)

var (
	// ErrInvalidToken is returned when a token is malformed, empty, or fails signature verification.
	ErrInvalidToken = errors.New("invalid token")

	// ErrTokenExpired is returned when a token has expired or is not yet valid.
	ErrTokenExpired = errors.New("token expired")

	// ErrTokenRevoked is returned when a token, its pod UID, or its session has been revoked,
	// or when the revocation store fails closed.
	ErrTokenRevoked = errors.New("token revoked")

	// ErrBindingMismatch is returned when token claims do not match the expected pod/session/digest binding.
	ErrBindingMismatch = errors.New("token binding mismatch")

	digestRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// Binding identifies the security scope to which a warm-pod token is bound.
type Binding struct {
	PodID         string `json:"pod_id"`
	PodUID        string `json:"pod_uid"`
	SessionID     string `json:"session_id"`
	ToolsetDigest string `json:"toolset_digest"`
}

// Claims represents the authenticated payload of a scoped warm-pod session token.
type Claims struct {
	TokenID       string `json:"token_id"`
	StoreID       string `json:"store_id"`
	PodID         string `json:"pod_id"`
	PodUID        string `json:"pod_uid"`
	SessionID     string `json:"session_id"`
	ToolsetDigest string `json:"toolset_digest"`
	IssuedAt      int64  `json:"issued_at"`
	ExpiresAt     int64  `json:"expires_at"`
}

// IssueRequest specifies parameters for issuing a scoped short-lived token.
type IssueRequest struct {
	PodID         string
	PodUID        string
	SessionID     string
	ToolsetDigest string
	TTL           time.Duration
}

// RevocationStore is a pluggable registry tracking revoked tokens, pod UIDs, and sessions.
// Every method returns an error so callers can fail closed on store failures.
type RevocationStore interface {
	StoreID() (string, error)
	RevokeToken(tokenID string, expiresAt, at time.Time) error
	RevokePod(podUID string, at time.Time) error
	RevokeSession(sessionID string, at time.Time) error
	IsRevoked(claims Claims, now time.Time) (bool, string, error)
	Prune(now time.Time) (int, error)
}

type tokenRevocationEntry struct {
	RevokedAt time.Time `json:"revoked_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

func validateIdentifier(field, value string) error {
	if value == "" || strings.TrimSpace(value) != value {
		return fmt.Errorf("%s must be non-empty without leading or trailing whitespace", field)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%s must not contain control characters", field)
		}
	}
	return nil
}

func isNilRevocationStore(store RevocationStore) bool {
	if store == nil {
		return true
	}
	v := reflect.ValueOf(store)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}

// MemoryRevocationStore is a thread-safe in-memory RevocationStore for single-process
// or test use. Multi-replica or restart-durable deployments should use FileRevocationStore
// or a shared external RevocationStore.
type MemoryRevocationStore struct {
	mu       sync.RWMutex
	storeID  string
	tokens   map[string]tokenRevocationEntry
	pods     map[string]time.Time
	sessions map[string]time.Time
}

// NewMemoryRevocationStore creates an empty in-memory revocation registry with a
// unique cryptographically random store_id.
func NewMemoryRevocationStore() *MemoryRevocationStore {
	storeID, err := generateRandomHexID("store id")
	if err != nil {
		panic(err)
	}
	return &MemoryRevocationStore{
		storeID:  storeID,
		tokens:   make(map[string]tokenRevocationEntry),
		pods:     make(map[string]time.Time),
		sessions: make(map[string]time.Time),
	}
}

// StoreID returns the cryptographically random identifier bound to this revocation store instance.
func (s *MemoryRevocationStore) StoreID() (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := validateIdentifier("store_id", s.storeID); err != nil {
		return "", err
	}
	return s.storeID, nil
}

// RevokeToken immediately revokes a single token ID until expiresAt.
func (s *MemoryRevocationStore) RevokeToken(tokenID string, expiresAt, at time.Time) error {
	if err := validateIdentifier("token_id", tokenID); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens[tokenID] = tokenRevocationEntry{
		RevokedAt: at.UTC(),
		ExpiresAt: expiresAt.UTC(),
	}
	return nil
}

// RevokePod immediately revokes all tokens bound to podUID.
func (s *MemoryRevocationStore) RevokePod(podUID string, at time.Time) error {
	if err := validateIdentifier("pod_uid", podUID); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pods[podUID] = at.UTC()
	return nil
}

// RevokeSession immediately revokes all tokens bound to sessionID.
func (s *MemoryRevocationStore) RevokeSession(sessionID string, at time.Time) error {
	if err := validateIdentifier("session_id", sessionID); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[sessionID] = at.UTC()
	return nil
}

// IsRevoked reports whether the given claims match a revoked token, pod UID, or session,
// or belong to a different revocation store_id.
func (s *MemoryRevocationStore) IsRevoked(claims Claims, _ time.Time) (bool, string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if claims.StoreID != "" && claims.StoreID != s.storeID {
		return true, "store_id", nil
	}
	if claims.TokenID != "" {
		if _, ok := s.tokens[claims.TokenID]; ok {
			return true, "token_id", nil
		}
	}
	if claims.PodUID != "" {
		if _, ok := s.pods[claims.PodUID]; ok {
			return true, "pod_uid", nil
		}
	}
	if claims.SessionID != "" {
		if _, ok := s.sessions[claims.SessionID]; ok {
			return true, "session_id", nil
		}
	}
	return false, "", nil
}

// Prune removes expired per-token revocations whose ExpiresAt is at or before now.
func (s *MemoryRevocationStore) Prune(now time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	nowUTC := now.UTC()
	removed := 0
	for id, entry := range s.tokens {
		if !entry.ExpiresAt.IsZero() && !nowUTC.Before(entry.ExpiresAt) {
			delete(s.tokens, id)
			removed++
		}
	}
	return removed, nil
}

type fileRevocationState struct {
	Version  int                             `json:"version"`
	StoreID  string                          `json:"store_id"`
	Tokens   map[string]tokenRevocationEntry `json:"tokens,omitempty"`
	Pods     map[string]time.Time            `json:"pods,omitempty"`
	Sessions map[string]time.Time            `json:"sessions,omitempty"`
}

func newEmptyFileRevocationState() (fileRevocationState, error) {
	storeID, err := generateRandomHexID("store id")
	if err != nil {
		return fileRevocationState{}, err
	}
	return fileRevocationState{
		Version:  1,
		StoreID:  storeID,
		Tokens:   make(map[string]tokenRevocationEntry),
		Pods:     make(map[string]time.Time),
		Sessions: make(map[string]time.Time),
	}, nil
}

// FileRevocationStore is a durable POSIX file-backed RevocationStore using
// cross-process flock locking, atomic temp-file rename, and fsync of both the
// state file and its parent directory.
type FileRevocationStore struct {
	mu       sync.Mutex
	path     string
	lockPath string
}

// NewFileRevocationStore creates a durable POSIX file-backed RevocationStore at path.
// If the state file does not yet exist, it atomically initializes a valid versioned
// state file (version 1) under an exclusive flock. Once initialized, missing, empty,
// corrupt, or unknown-version state files fail closed on every operation.
func NewFileRevocationStore(path string) (*FileRevocationStore, error) {
	cleaned := strings.TrimSpace(path)
	if cleaned == "" {
		return nil, errors.New("revocation store path must not be empty")
	}
	dir := filepath.Dir(cleaned)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create revocation store dir %q: %w", dir, err)
	}
	if fi, err := os.Stat(cleaned); err == nil && fi.IsDir() {
		return nil, fmt.Errorf("revocation store path %q must not be a directory", cleaned)
	}
	store := &FileRevocationStore{
		path:     cleaned,
		lockPath: cleaned + ".lock",
	}
	if err := store.withFileLock(true, func() error {
		if _, err := os.Stat(store.path); errors.Is(err, os.ErrNotExist) {
			st, err := newEmptyFileRevocationState()
			if err != nil {
				return err
			}
			return store.writeStateLocked(st)
		} else if err != nil {
			return fmt.Errorf("stat revocation store %q: %w", store.path, err)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return store, nil
}

func (s *FileRevocationStore) withFileLock(exclusive bool, fn func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	lf, err := os.OpenFile(s.lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open revocation lock file %q: %w", s.lockPath, err)
	}
	defer lf.Close()

	mode := syscall.LOCK_SH
	if exclusive {
		mode = syscall.LOCK_EX
	}
	if err := syscall.Flock(int(lf.Fd()), mode); err != nil {
		return fmt.Errorf("acquire revocation file lock: %w", err)
	}
	defer func() {
		_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
	}()

	return fn()
}

func (s *FileRevocationStore) readStateLocked() (fileRevocationState, error) {
	data, err := os.ReadFile(s.path)
	if err != nil {
		return fileRevocationState{}, fmt.Errorf("read revocation store %q: %w", s.path, err)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return fileRevocationState{}, fmt.Errorf("revocation store %q is empty/corrupt", s.path)
	}
	if trimmed[0] != '{' {
		return fileRevocationState{}, fmt.Errorf("revocation store %q must contain a JSON object", s.path)
	}
	var st fileRevocationState
	if err := json.Unmarshal(trimmed, &st); err != nil {
		return fileRevocationState{}, fmt.Errorf("parse revocation store %q: %w", s.path, err)
	}
	if st.Version != 1 {
		return fileRevocationState{}, fmt.Errorf("revocation store %q has unsupported or missing version %d (expected 1)", s.path, st.Version)
	}
	if err := validateIdentifier("store_id", st.StoreID); err != nil {
		return fileRevocationState{}, fmt.Errorf("revocation store %q missing or invalid store_id: %w", s.path, err)
	}
	if st.Tokens == nil {
		st.Tokens = make(map[string]tokenRevocationEntry)
	}
	if st.Pods == nil {
		st.Pods = make(map[string]time.Time)
	}
	if st.Sessions == nil {
		st.Sessions = make(map[string]time.Time)
	}
	return st, nil
}

func (s *FileRevocationStore) writeStateLocked(st fileRevocationState) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal revocation state: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(s.path)
	tmp, err := os.CreateTemp(dir, ".revocations-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp revocation file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("write temp revocation file: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("chmod temp revocation file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("sync temp revocation file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("close temp revocation file: %w", err)
	}
	if err := os.Rename(tmpPath, s.path); err != nil {
		cleanup()
		return fmt.Errorf("rename temp revocation file: %w", err)
	}
	return fsyncDir(dir)
}

func fsyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open dir %q for fsync: %w", dir, err)
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return fmt.Errorf("fsync dir %q: %w", dir, syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close dir %q: %w", dir, closeErr)
	}
	return nil
}

func pruneTokensInState(st *fileRevocationState, now time.Time) int {
	nowUTC := now.UTC()
	removed := 0
	for id, entry := range st.Tokens {
		if !entry.ExpiresAt.IsZero() && !nowUTC.Before(entry.ExpiresAt) {
			delete(st.Tokens, id)
			removed++
		}
	}
	return removed
}

// StoreID reads the durable state under a shared file lock and returns its store_id.
func (s *FileRevocationStore) StoreID() (string, error) {
	var storeID string
	err := s.withFileLock(false, func() error {
		st, err := s.readStateLocked()
		if err != nil {
			return err
		}
		storeID = st.StoreID
		return nil
	})
	return storeID, err
}

// RevokeToken durably revokes a single token ID until expiresAt.
func (s *FileRevocationStore) RevokeToken(tokenID string, expiresAt, at time.Time) error {
	if err := validateIdentifier("token_id", tokenID); err != nil {
		return err
	}
	return s.withFileLock(true, func() error {
		st, err := s.readStateLocked()
		if err != nil {
			return err
		}
		pruneTokensInState(&st, at)
		st.Tokens[tokenID] = tokenRevocationEntry{
			RevokedAt: at.UTC(),
			ExpiresAt: expiresAt.UTC(),
		}
		return s.writeStateLocked(st)
	})
}

// RevokePod durably revokes all tokens bound to podUID.
func (s *FileRevocationStore) RevokePod(podUID string, at time.Time) error {
	if err := validateIdentifier("pod_uid", podUID); err != nil {
		return err
	}
	return s.withFileLock(true, func() error {
		st, err := s.readStateLocked()
		if err != nil {
			return err
		}
		pruneTokensInState(&st, at)
		st.Pods[podUID] = at.UTC()
		return s.writeStateLocked(st)
	})
}

// RevokeSession durably revokes all tokens bound to sessionID.
func (s *FileRevocationStore) RevokeSession(sessionID string, at time.Time) error {
	if err := validateIdentifier("session_id", sessionID); err != nil {
		return err
	}
	return s.withFileLock(true, func() error {
		st, err := s.readStateLocked()
		if err != nil {
			return err
		}
		pruneTokensInState(&st, at)
		st.Sessions[sessionID] = at.UTC()
		return s.writeStateLocked(st)
	})
}

// IsRevoked reads the durable state under a shared file lock and reports whether
// claims match a revoked token, pod UID, or session.
func (s *FileRevocationStore) IsRevoked(claims Claims, _ time.Time) (bool, string, error) {
	var revoked bool
	var scope string
	err := s.withFileLock(false, func() error {
		st, err := s.readStateLocked()
		if err != nil {
			return err
		}
		if claims.StoreID != "" && claims.StoreID != st.StoreID {
			revoked = true
			scope = "store_id"
			return nil
		}
		if claims.TokenID != "" {
			if _, ok := st.Tokens[claims.TokenID]; ok {
				revoked = true
				scope = "token_id"
				return nil
			}
		}
		if claims.PodUID != "" {
			if _, ok := st.Pods[claims.PodUID]; ok {
				revoked = true
				scope = "pod_uid"
				return nil
			}
		}
		if claims.SessionID != "" {
			if _, ok := st.Sessions[claims.SessionID]; ok {
				revoked = true
				scope = "session_id"
				return nil
			}
		}
		return nil
	})
	return revoked, scope, err
}

// Prune removes expired per-token revocations from the durable store.
func (s *FileRevocationStore) Prune(now time.Time) (int, error) {
	removed := 0
	err := s.withFileLock(true, func() error {
		st, err := s.readStateLocked()
		if err != nil {
			return err
		}
		removed = pruneTokensInState(&st, now)
		if removed == 0 {
			return nil
		}
		return s.writeStateLocked(st)
	})
	return removed, err
}

// TokenManager issues and verifies HMAC-SHA256 scoped warm-pod session tokens
// and enforces immediate fail-closed revocation on reclaim, eviction, or session end.
type TokenManager struct {
	key        []byte
	maxTTL     time.Duration
	defaultTTL time.Duration
	revoked    RevocationStore
}

// TokenOption configures a TokenManager.
type TokenOption func(*TokenManager)

// WithRevocationStore injects the required RevocationStore.
func WithRevocationStore(store RevocationStore) TokenOption {
	return func(tm *TokenManager) {
		tm.revoked = store
	}
}

// WithTTLPolicy overrides the default and maximum allowed token TTLs.
func WithTTLPolicy(defaultTTL, maxTTL time.Duration) TokenOption {
	return func(tm *TokenManager) {
		if defaultTTL > 0 {
			tm.defaultTTL = defaultTTL
		}
		if maxTTL > 0 {
			tm.maxTTL = maxTTL
		}
	}
}

// NewTokenManager constructs a TokenManager with a >=32-byte HMAC-SHA256 signing key
// and an explicit, non-nil RevocationStore (passed via WithRevocationStore).
func NewTokenManager(signingKey []byte, opts ...TokenOption) (*TokenManager, error) {
	if len(signingKey) < minHMACKeyBytes {
		return nil, fmt.Errorf("signing key must be at least %d bytes", minHMACKeyBytes)
	}
	keyCopy := make([]byte, len(signingKey))
	copy(keyCopy, signingKey)

	tm := &TokenManager{
		key:        keyCopy,
		defaultTTL: DefaultTokenTTL,
		maxTTL:     DefaultMaxTokenTTL,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(tm)
		}
	}
	if isNilRevocationStore(tm.revoked) {
		return nil, errors.New("explicit non-nil revocation store is required")
	}
	if tm.defaultTTL > tm.maxTTL {
		return nil, fmt.Errorf("default TTL (%s) must not exceed max TTL (%s)", tm.defaultTTL, tm.maxTTL)
	}
	return tm, nil
}

func validateBindingFields(podID, podUID, sessionID, toolsetDigest string) error {
	if err := validateIdentifier("pod_id", podID); err != nil {
		return err
	}
	if err := validateIdentifier("pod_uid", podUID); err != nil {
		return err
	}
	if err := validateIdentifier("session_id", sessionID); err != nil {
		return err
	}
	if !digestRe.MatchString(toolsetDigest) {
		return fmt.Errorf("toolset_digest %q must match sha256:<64 lowercase hex>", toolsetDigest)
	}
	return nil
}

func generateRandomHexID(label string) (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate %s: %w", label, err)
	}
	return hex.EncodeToString(b[:]), nil
}

func generateTokenID() (string, error) {
	return generateRandomHexID("token id")
}

func (tm *TokenManager) sign(payloadB64 string) []byte {
	mac := hmac.New(sha256.New, tm.key)
	_, _ = mac.Write([]byte(payloadB64))
	return mac.Sum(nil)
}

// Issue mints a signed, short-lived token bound to (pod_id, pod_uid, session_id, toolset_digest, expires_at).
// It fails closed if the pod UID or session is already revoked or if the revocation store errors.
func (tm *TokenManager) Issue(req IssueRequest, now time.Time) (string, Claims, error) {
	if err := validateBindingFields(req.PodID, req.PodUID, req.SessionID, req.ToolsetDigest); err != nil {
		return "", Claims{}, err
	}
	ttl := req.TTL
	if ttl == 0 {
		ttl = tm.defaultTTL
	}
	if ttl <= 0 || ttl > tm.maxTTL {
		return "", Claims{}, fmt.Errorf("ttl (%s) must be within (0, %s]", ttl, tm.maxTTL)
	}
	if isNilRevocationStore(tm.revoked) {
		return "", Claims{}, fmt.Errorf("%w: revocation store unavailable", ErrTokenRevoked)
	}

	storeID, err := tm.revoked.StoreID()
	if err != nil {
		return "", Claims{}, fmt.Errorf("%w: revocation store_id check failed: %v", ErrTokenRevoked, err)
	}
	if err := validateIdentifier("store_id", storeID); err != nil {
		return "", Claims{}, fmt.Errorf("%w: invalid revocation store_id: %v", ErrTokenRevoked, err)
	}

	probeClaims := Claims{
		StoreID:       storeID,
		PodID:         req.PodID,
		PodUID:        req.PodUID,
		SessionID:     req.SessionID,
		ToolsetDigest: req.ToolsetDigest,
	}
	revoked, scope, err := tm.revoked.IsRevoked(probeClaims, now)
	if err != nil {
		return "", Claims{}, fmt.Errorf("%w: revocation check failed: %v", ErrTokenRevoked, err)
	}
	if revoked {
		return "", Claims{}, fmt.Errorf("%w: cannot issue token for revoked %s", ErrTokenRevoked, scope)
	}

	tokenID, err := generateTokenID()
	if err != nil {
		return "", Claims{}, err
	}
	claims := Claims{
		TokenID:       tokenID,
		StoreID:       storeID,
		PodID:         req.PodID,
		PodUID:        req.PodUID,
		SessionID:     req.SessionID,
		ToolsetDigest: req.ToolsetDigest,
		IssuedAt:      now.UTC().Unix(),
		ExpiresAt:     now.UTC().Add(ttl).Unix(),
	}
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		return "", Claims{}, fmt.Errorf("marshal token claims: %w", err)
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadBytes)
	sigB64 := base64.RawURLEncoding.EncodeToString(tm.sign(payloadB64))
	return payloadB64 + "." + sigB64, claims, nil
}

// Verify validates signature (with strict base64url decoding), expiry, fail-closed
// revocation status, and expected binding.
func (tm *TokenManager) Verify(token string, expected Binding, now time.Time) (Claims, error) {
	if token == "" {
		return Claims{}, fmt.Errorf("%w: empty token", ErrInvalidToken)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return Claims{}, fmt.Errorf("%w: malformed token structure", ErrInvalidToken)
	}

	strictB64 := base64.RawURLEncoding.Strict()
	gotSig, err := strictB64.DecodeString(parts[1])
	if err != nil {
		return Claims{}, fmt.Errorf("%w: invalid signature encoding", ErrInvalidToken)
	}
	wantSig := tm.sign(parts[0])
	if !hmac.Equal(gotSig, wantSig) {
		return Claims{}, fmt.Errorf("%w: signature mismatch", ErrInvalidToken)
	}

	payloadBytes, err := strictB64.DecodeString(parts[0])
	if err != nil {
		return Claims{}, fmt.Errorf("%w: invalid payload encoding", ErrInvalidToken)
	}
	var claims Claims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return Claims{}, fmt.Errorf("%w: invalid payload JSON", ErrInvalidToken)
	}
	if err := validateIdentifier("token_id", claims.TokenID); err != nil {
		return Claims{}, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}
	if err := validateIdentifier("store_id", claims.StoreID); err != nil {
		return Claims{}, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}
	if err := validateBindingFields(claims.PodID, claims.PodUID, claims.SessionID, claims.ToolsetDigest); err != nil {
		return Claims{}, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}

	nowUnix := now.UTC().Unix()
	if claims.IssuedAt > nowUnix {
		return Claims{}, fmt.Errorf("%w: token issued in the future", ErrTokenExpired)
	}
	if nowUnix >= claims.ExpiresAt {
		return Claims{}, fmt.Errorf("%w: expired at %d", ErrTokenExpired, claims.ExpiresAt)
	}

	if isNilRevocationStore(tm.revoked) {
		return Claims{}, fmt.Errorf("%w: revocation store unavailable", ErrTokenRevoked)
	}
	liveStoreID, err := tm.revoked.StoreID()
	if err != nil {
		return Claims{}, fmt.Errorf("%w: revocation store_id check failed: %v", ErrTokenRevoked, err)
	}
	if err := validateIdentifier("store_id", liveStoreID); err != nil {
		return Claims{}, fmt.Errorf("%w: invalid live revocation store_id: %v", ErrTokenRevoked, err)
	}
	if claims.StoreID != liveStoreID {
		return Claims{}, fmt.Errorf("%w: revocation store_id mismatch", ErrTokenRevoked)
	}
	revoked, scope, err := tm.revoked.IsRevoked(claims, now)
	if err != nil {
		return Claims{}, fmt.Errorf("%w: revocation check failed: %v", ErrTokenRevoked, err)
	}
	if revoked {
		return Claims{}, fmt.Errorf("%w: revoked by %s", ErrTokenRevoked, scope)
	}

	if err := validateBindingFields(expected.PodID, expected.PodUID, expected.SessionID, expected.ToolsetDigest); err != nil {
		return Claims{}, fmt.Errorf("%w: invalid expected binding: %v", ErrBindingMismatch, err)
	}
	if claims.PodID != expected.PodID {
		return Claims{}, fmt.Errorf("%w: pod_id mismatch", ErrBindingMismatch)
	}
	if claims.PodUID != expected.PodUID {
		return Claims{}, fmt.Errorf("%w: pod_uid mismatch", ErrBindingMismatch)
	}
	if claims.SessionID != expected.SessionID {
		return Claims{}, fmt.Errorf("%w: session_id mismatch", ErrBindingMismatch)
	}
	if claims.ToolsetDigest != expected.ToolsetDigest {
		return Claims{}, fmt.Errorf("%w: toolset_digest mismatch", ErrBindingMismatch)
	}
	return claims, nil
}

// ReclaimPod immediately revokes all tokens bound to a reclaimed warm pod UID.
func (tm *TokenManager) ReclaimPod(podUID string, now time.Time) error {
	if isNilRevocationStore(tm.revoked) {
		return fmt.Errorf("%w: revocation store unavailable", ErrTokenRevoked)
	}
	return tm.revoked.RevokePod(podUID, now.UTC())
}

// EvictPod immediately revokes all tokens bound to an evicted warm pod UID.
func (tm *TokenManager) EvictPod(podUID string, now time.Time) error {
	if isNilRevocationStore(tm.revoked) {
		return fmt.Errorf("%w: revocation store unavailable", ErrTokenRevoked)
	}
	return tm.revoked.RevokePod(podUID, now.UTC())
}

// EndSession immediately revokes all tokens bound to a terminated session.
func (tm *TokenManager) EndSession(sessionID string, now time.Time) error {
	if isNilRevocationStore(tm.revoked) {
		return fmt.Errorf("%w: revocation store unavailable", ErrTokenRevoked)
	}
	return tm.revoked.RevokeSession(sessionID, now.UTC())
}

// RevokeToken immediately revokes a single token ID until expiresAt (defaulting to now + maxTTL).
func (tm *TokenManager) RevokeToken(tokenID string, expiresAt, now time.Time) error {
	if isNilRevocationStore(tm.revoked) {
		return fmt.Errorf("%w: revocation store unavailable", ErrTokenRevoked)
	}
	if expiresAt.IsZero() {
		expiresAt = now.UTC().Add(tm.maxTTL)
	}
	return tm.revoked.RevokeToken(tokenID, expiresAt.UTC(), now.UTC())
}

// PruneRevocations removes expired per-token revocations from the underlying store.
func (tm *TokenManager) PruneRevocations(now time.Time) (int, error) {
	if isNilRevocationStore(tm.revoked) {
		return 0, fmt.Errorf("%w: revocation store unavailable", ErrTokenRevoked)
	}
	return tm.revoked.Prune(now.UTC())
}
