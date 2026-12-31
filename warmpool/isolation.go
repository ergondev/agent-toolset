package warmpool

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultTokenTTL is the default lifetime for a scoped warm-pod session token.
	DefaultTokenTTL = 15 * time.Minute

	// DefaultMaxTokenTTL is the maximum allowed lifetime for a scoped warm-pod session token.
	DefaultMaxTokenTTL = 1 * time.Hour

	minHMACKeyBytes = 16
)

var (
	// ErrInvalidToken is returned when a token is malformed, empty, or fails signature verification.
	ErrInvalidToken = errors.New("invalid token")

	// ErrTokenExpired is returned when a token has expired or is not yet valid.
	ErrTokenExpired = errors.New("token expired")

	// ErrTokenRevoked is returned when a token, its pod, or its session has been revoked.
	ErrTokenRevoked = errors.New("token revoked")

	// ErrBindingMismatch is returned when token claims do not match the expected pod/session/digest binding.
	ErrBindingMismatch = errors.New("token binding mismatch")

	digestRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// Binding identifies the security scope to which a warm-pod token is bound.
type Binding struct {
	PodID         string `json:"pod_id"`
	SessionID     string `json:"session_id"`
	ToolsetDigest string `json:"toolset_digest"`
}

// Claims represents the authenticated payload of a scoped warm-pod session token.
type Claims struct {
	TokenID       string `json:"token_id"`
	PodID         string `json:"pod_id"`
	SessionID     string `json:"session_id"`
	ToolsetDigest string `json:"toolset_digest"`
	IssuedAt      int64  `json:"issued_at"`
	ExpiresAt     int64  `json:"expires_at"`
}

// IssueRequest specifies parameters for issuing a scoped short-lived token.
type IssueRequest struct {
	PodID         string
	SessionID     string
	ToolsetDigest string
	TTL           time.Duration
}

// RevocationStore is a pluggable registry tracking revoked tokens, pods, and sessions.
type RevocationStore interface {
	RevokeToken(tokenID string, at time.Time)
	RevokePod(podID string, at time.Time)
	RevokeSession(sessionID string, at time.Time)
	IsRevoked(claims Claims) (bool, string)
}

// MemoryRevocationStore is a thread-safe in-memory RevocationStore.
type MemoryRevocationStore struct {
	mu       sync.RWMutex
	tokens   map[string]time.Time
	pods     map[string]time.Time
	sessions map[string]time.Time
}

// NewMemoryRevocationStore creates an empty in-memory revocation registry.
func NewMemoryRevocationStore() *MemoryRevocationStore {
	return &MemoryRevocationStore{
		tokens:   make(map[string]time.Time),
		pods:     make(map[string]time.Time),
		sessions: make(map[string]time.Time),
	}
}

// RevokeToken immediately revokes a single token ID.
func (s *MemoryRevocationStore) RevokeToken(tokenID string, at time.Time) {
	if tokenID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens[tokenID] = at
}

// RevokePod immediately revokes all tokens bound to podID.
func (s *MemoryRevocationStore) RevokePod(podID string, at time.Time) {
	if podID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pods[podID] = at
}

// RevokeSession immediately revokes all tokens bound to sessionID.
func (s *MemoryRevocationStore) RevokeSession(sessionID string, at time.Time) {
	if sessionID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[sessionID] = at
}

// IsRevoked reports whether the given claims match a revoked token, pod, or session.
func (s *MemoryRevocationStore) IsRevoked(claims Claims) (bool, string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.tokens[claims.TokenID]; ok {
		return true, "token_id"
	}
	if _, ok := s.pods[claims.PodID]; ok {
		return true, "pod_id"
	}
	if _, ok := s.sessions[claims.SessionID]; ok {
		return true, "session_id"
	}
	return false, ""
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

// WithRevocationStore injects a custom RevocationStore.
func WithRevocationStore(store RevocationStore) TokenOption {
	return func(tm *TokenManager) {
		if store != nil {
			tm.revoked = store
		}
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

// NewTokenManager constructs a TokenManager with the provided HMAC-SHA256 signing key.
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
		revoked:    NewMemoryRevocationStore(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(tm)
		}
	}
	if tm.defaultTTL > tm.maxTTL {
		return nil, fmt.Errorf("default TTL (%s) must not exceed max TTL (%s)", tm.defaultTTL, tm.maxTTL)
	}
	return tm, nil
}

func validateBindingFields(podID, sessionID, toolsetDigest string) error {
	if strings.TrimSpace(podID) == "" {
		return errors.New("pod_id must not be empty")
	}
	if strings.TrimSpace(sessionID) == "" {
		return errors.New("session_id must not be empty")
	}
	if !digestRe.MatchString(toolsetDigest) {
		return fmt.Errorf("toolset_digest %q must match sha256:<64 lowercase hex>", toolsetDigest)
	}
	return nil
}

func generateTokenID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate token id: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

func (tm *TokenManager) sign(payloadB64 string) []byte {
	mac := hmac.New(sha256.New, tm.key)
	_, _ = mac.Write([]byte(payloadB64))
	return mac.Sum(nil)
}

// Issue mints a signed, short-lived token bound to (pod_id, session_id, toolset_digest, expires_at).
func (tm *TokenManager) Issue(req IssueRequest, now time.Time) (string, Claims, error) {
	if err := validateBindingFields(req.PodID, req.SessionID, req.ToolsetDigest); err != nil {
		return "", Claims{}, err
	}
	ttl := req.TTL
	if ttl == 0 {
		ttl = tm.defaultTTL
	}
	if ttl <= 0 || ttl > tm.maxTTL {
		return "", Claims{}, fmt.Errorf("ttl (%s) must be within (0, %s]", ttl, tm.maxTTL)
	}

	tokenID, err := generateTokenID()
	if err != nil {
		return "", Claims{}, err
	}
	claims := Claims{
		TokenID:       tokenID,
		PodID:         req.PodID,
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

// Verify validates signature, expiry, revocation status, and expected binding fail-closed.
func (tm *TokenManager) Verify(token string, expected Binding, now time.Time) (Claims, error) {
	if token == "" {
		return Claims{}, fmt.Errorf("%w: empty token", ErrInvalidToken)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return Claims{}, fmt.Errorf("%w: malformed token structure", ErrInvalidToken)
	}

	gotSig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Claims{}, fmt.Errorf("%w: invalid signature encoding", ErrInvalidToken)
	}
	wantSig := tm.sign(parts[0])
	if !hmac.Equal(gotSig, wantSig) {
		return Claims{}, fmt.Errorf("%w: signature mismatch", ErrInvalidToken)
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Claims{}, fmt.Errorf("%w: invalid payload encoding", ErrInvalidToken)
	}
	var claims Claims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return Claims{}, fmt.Errorf("%w: invalid payload JSON", ErrInvalidToken)
	}
	if claims.TokenID == "" {
		return Claims{}, fmt.Errorf("%w: missing token_id", ErrInvalidToken)
	}
	if err := validateBindingFields(claims.PodID, claims.SessionID, claims.ToolsetDigest); err != nil {
		return Claims{}, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}

	nowUnix := now.UTC().Unix()
	if claims.IssuedAt > nowUnix {
		return Claims{}, fmt.Errorf("%w: token issued in the future", ErrTokenExpired)
	}
	if nowUnix >= claims.ExpiresAt {
		return Claims{}, fmt.Errorf("%w: expired at %d", ErrTokenExpired, claims.ExpiresAt)
	}

	if tm.revoked == nil {
		return Claims{}, fmt.Errorf("%w: revocation store unavailable", ErrTokenRevoked)
	}
	if revoked, scope := tm.revoked.IsRevoked(claims); revoked {
		return Claims{}, fmt.Errorf("%w: revoked by %s", ErrTokenRevoked, scope)
	}

	if err := validateBindingFields(expected.PodID, expected.SessionID, expected.ToolsetDigest); err != nil {
		return Claims{}, fmt.Errorf("%w: invalid expected binding: %v", ErrBindingMismatch, err)
	}
	if claims.PodID != expected.PodID {
		return Claims{}, fmt.Errorf("%w: pod_id mismatch", ErrBindingMismatch)
	}
	if claims.SessionID != expected.SessionID {
		return Claims{}, fmt.Errorf("%w: session_id mismatch", ErrBindingMismatch)
	}
	if claims.ToolsetDigest != expected.ToolsetDigest {
		return Claims{}, fmt.Errorf("%w: toolset_digest mismatch", ErrBindingMismatch)
	}
	return claims, nil
}

// ReclaimPod immediately revokes all tokens bound to a reclaimed warm pod.
func (tm *TokenManager) ReclaimPod(podID string, now time.Time) {
	if tm.revoked != nil {
		tm.revoked.RevokePod(podID, now.UTC())
	}
}

// EvictPod immediately revokes all tokens bound to an evicted warm pod.
func (tm *TokenManager) EvictPod(podID string, now time.Time) {
	if tm.revoked != nil {
		tm.revoked.RevokePod(podID, now.UTC())
	}
}

// EndSession immediately revokes all tokens bound to a terminated session.
func (tm *TokenManager) EndSession(sessionID string, now time.Time) {
	if tm.revoked != nil {
		tm.revoked.RevokeSession(sessionID, now.UTC())
	}
}

// RevokeToken immediately revokes a single token ID.
func (tm *TokenManager) RevokeToken(tokenID string, now time.Time) {
	if tm.revoked != nil {
		tm.revoked.RevokeToken(tokenID, now.UTC())
	}
}
