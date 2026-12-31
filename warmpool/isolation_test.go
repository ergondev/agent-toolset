package warmpool

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const testToolsetDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
const otherToolsetDigest = "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"

func TestTokenLifecycleAndBindingIsolation(t *testing.T) {
	now := time.Date(2026, 12, 31, 15, 0, 0, 0, time.UTC)
	key := []byte("0123456789abcdef-test-signing-key")
	tm, err := NewTokenManager(key)
	if err != nil {
		t.Fatalf("NewTokenManager failed: %v", err)
	}

	binding := Binding{
		PodID:         "warm-pod-1",
		SessionID:     "sess-alpha",
		ToolsetDigest: testToolsetDigest,
	}
	tok, claims, err := tm.Issue(IssueRequest{
		PodID:         binding.PodID,
		SessionID:     binding.SessionID,
		ToolsetDigest: binding.ToolsetDigest,
		TTL:           5 * time.Minute,
	}, now)
	if err != nil {
		t.Fatalf("Issue failed: %v", err)
	}

	// Valid verification succeeds.
	got, err := tm.Verify(tok, binding, now.Add(1*time.Minute))
	if err != nil {
		t.Fatalf("Verify valid token failed: %v", err)
	}
	if got.TokenID != claims.TokenID || got.PodID != binding.PodID || got.SessionID != binding.SessionID {
		t.Fatalf("unexpected verified claims: %+v", got)
	}

	// Cross-session replay rejected fail-closed.
	_, err = tm.Verify(tok, Binding{
		PodID:         binding.PodID,
		SessionID:     "sess-beta",
		ToolsetDigest: binding.ToolsetDigest,
	}, now.Add(1*time.Minute))
	if !errors.Is(err, ErrBindingMismatch) {
		t.Fatalf("expected ErrBindingMismatch for cross-session replay, got %v", err)
	}

	// Cross-pod replay rejected fail-closed.
	_, err = tm.Verify(tok, Binding{
		PodID:         "warm-pod-2",
		SessionID:     binding.SessionID,
		ToolsetDigest: binding.ToolsetDigest,
	}, now.Add(1*time.Minute))
	if !errors.Is(err, ErrBindingMismatch) {
		t.Fatalf("expected ErrBindingMismatch for cross-pod replay, got %v", err)
	}

	// Toolset digest mismatch rejected fail-closed.
	_, err = tm.Verify(tok, Binding{
		PodID:         binding.PodID,
		SessionID:     binding.SessionID,
		ToolsetDigest: otherToolsetDigest,
	}, now.Add(1*time.Minute))
	if !errors.Is(err, ErrBindingMismatch) {
		t.Fatalf("expected ErrBindingMismatch for digest mismatch, got %v", err)
	}

	// Tampered signature rejected.
	parts := strings.Split(tok, ".")
	tampered := parts[0] + ".AAAA" + parts[1][4:]
	_, err = tm.Verify(tampered, binding, now.Add(1*time.Minute))
	if !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for tampered signature, got %v", err)
	}

	// Expired token rejected.
	_, err = tm.Verify(tok, binding, now.Add(5*time.Minute))
	if !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired at expiry boundary, got %v", err)
	}

	// Exceeding MaxTTL rejected on issuance.
	_, _, err = tm.Issue(IssueRequest{
		PodID:         binding.PodID,
		SessionID:     binding.SessionID,
		ToolsetDigest: binding.ToolsetDigest,
		TTL:           24 * time.Hour,
	}, now)
	if err == nil {
		t.Fatal("expected error for TTL exceeding maxTTL")
	}
}

func TestImmediatePostReclaimRevocationChaosE2E10(t *testing.T) {
	now := time.Date(2026, 12, 31, 16, 0, 0, 0, time.UTC)
	key := []byte("chaos-e2e-10-signing-key-32bytes")
	tm, err := NewTokenManager(key)
	if err != nil {
		t.Fatal(err)
	}

	// Pod 1 reclaimed: its token must fail immediately on next use.
	b1 := Binding{PodID: "warm-pod-reclaim", SessionID: "sess-1", ToolsetDigest: testToolsetDigest}
	tok1, _, err := tm.Issue(IssueRequest{PodID: b1.PodID, SessionID: b1.SessionID, ToolsetDigest: b1.ToolsetDigest, TTL: 10 * time.Minute}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tm.Verify(tok1, b1, now); err != nil {
		t.Fatalf("expected tok1 valid before reclaim, got %v", err)
	}
	tm.ReclaimPod(b1.PodID, now)
	if _, err := tm.Verify(tok1, b1, now); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("expected ErrTokenRevoked immediately after reclaim, got %v", err)
	}

	// Pod 2 evicted: its token must fail immediately.
	b2 := Binding{PodID: "warm-pod-evict", SessionID: "sess-2", ToolsetDigest: testToolsetDigest}
	tok2, _, err := tm.Issue(IssueRequest{PodID: b2.PodID, SessionID: b2.SessionID, ToolsetDigest: b2.ToolsetDigest, TTL: 10 * time.Minute}, now)
	if err != nil {
		t.Fatal(err)
	}
	tm.EvictPod(b2.PodID, now)
	if _, err := tm.Verify(tok2, b2, now); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("expected ErrTokenRevoked immediately after eviction, got %v", err)
	}

	// Session ended: its token must fail immediately while unrelated pod/session stays valid.
	b3 := Binding{PodID: "warm-pod-shared", SessionID: "sess-ended", ToolsetDigest: testToolsetDigest}
	b4 := Binding{PodID: "warm-pod-shared", SessionID: "sess-active", ToolsetDigest: testToolsetDigest}
	tok3, _, err := tm.Issue(IssueRequest{PodID: b3.PodID, SessionID: b3.SessionID, ToolsetDigest: b3.ToolsetDigest, TTL: 10 * time.Minute}, now)
	if err != nil {
		t.Fatal(err)
	}
	tok4, _, err := tm.Issue(IssueRequest{PodID: b4.PodID, SessionID: b4.SessionID, ToolsetDigest: b4.ToolsetDigest, TTL: 10 * time.Minute}, now)
	if err != nil {
		t.Fatal(err)
	}
	tm.EndSession(b3.SessionID, now)
	if _, err := tm.Verify(tok3, b3, now); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("expected ErrTokenRevoked immediately after session end, got %v", err)
	}
	if _, err := tm.Verify(tok4, b4, now); err != nil {
		t.Fatalf("expected unrelated active session token to remain valid, got %v", err)
	}

	// Concurrent revocation and verification safety check (for -race).
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				_, _ = tm.Verify(tok4, b4, now)
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		tm.RevokeToken("nonexistent", now)
		tm.EndSession(b4.SessionID, now)
	}()
	wg.Wait()
	if _, err := tm.Verify(tok4, b4, now); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("expected tok4 revoked after concurrent EndSession, got %v", err)
	}
}

func TestNoStorageBackendHardcoding(t *testing.T) {
	forbidden := []string{
		"hoard" + "db",
		"lins" + "tor",
		"dr" + "bd",
	}
	repoRoot := filepath.Join("..")
	err := filepath.WalkDir(repoRoot, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		ext := filepath.Ext(path)
		switch ext {
		case ".go", ".json", ".yaml", ".yml", ".md":
		default:
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		lower := strings.ToLower(string(data))
		for _, word := range forbidden {
			if strings.Contains(lower, word) {
				t.Errorf("forbidden storage backend reference %q found in %s", word, path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo failed: %v", err)
	}
}
