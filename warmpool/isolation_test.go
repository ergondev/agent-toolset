package warmpool

import (
	"bytes"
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

var testSigningKey = []byte("0123456789abcdef0123456789abcdef")

type failingRevocationStore struct {
	err error
}

func (f failingRevocationStore) StoreID() (string, error)                       { return "", f.err }
func (f failingRevocationStore) RevokeToken(string, time.Time, time.Time) error { return f.err }
func (f failingRevocationStore) RevokePod(string, time.Time) error              { return f.err }
func (f failingRevocationStore) RevokeSession(string, time.Time) error          { return f.err }
func (f failingRevocationStore) IsRevoked(Claims, time.Time) (bool, string, error) {
	return false, "", f.err
}
func (f failingRevocationStore) Prune(time.Time) (int, error) { return 0, f.err }

func flipLastB64Char(c byte) byte {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	for i := range alphabet {
		if alphabet[i] == c {
			return alphabet[i^1]
		}
	}
	return c
}

func TestTokenLifecycleAndBindingIsolation(t *testing.T) {
	now := time.Date(2026, 12, 31, 15, 0, 0, 0, time.UTC)
	store := NewMemoryRevocationStore()
	tm, err := NewTokenManager(testSigningKey, WithRevocationStore(store))
	if err != nil {
		t.Fatalf("NewTokenManager failed: %v", err)
	}

	binding := Binding{
		PodID:         "warm-pod-1",
		PodUID:        "uid-warm-pod-1",
		SessionID:     "sess-alpha",
		ToolsetDigest: testToolsetDigest,
	}
	tok, claims, err := tm.Issue(IssueRequest{
		PodID:         binding.PodID,
		PodUID:        binding.PodUID,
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
	if got.TokenID != claims.TokenID || got.PodID != binding.PodID || got.PodUID != binding.PodUID || got.SessionID != binding.SessionID {
		t.Fatalf("unexpected verified claims: %+v", got)
	}

	// Cross-session replay rejected fail-closed.
	_, err = tm.Verify(tok, Binding{
		PodID:         binding.PodID,
		PodUID:        binding.PodUID,
		SessionID:     "sess-beta",
		ToolsetDigest: binding.ToolsetDigest,
	}, now.Add(1*time.Minute))
	if !errors.Is(err, ErrBindingMismatch) {
		t.Fatalf("expected ErrBindingMismatch for cross-session replay, got %v", err)
	}

	// Cross-pod replay rejected fail-closed.
	_, err = tm.Verify(tok, Binding{
		PodID:         "warm-pod-2",
		PodUID:        binding.PodUID,
		SessionID:     binding.SessionID,
		ToolsetDigest: binding.ToolsetDigest,
	}, now.Add(1*time.Minute))
	if !errors.Is(err, ErrBindingMismatch) {
		t.Fatalf("expected ErrBindingMismatch for cross-pod replay, got %v", err)
	}

	// Cross-pod-UID replay rejected fail-closed even with same pod name.
	_, err = tm.Verify(tok, Binding{
		PodID:         binding.PodID,
		PodUID:        "uid-warm-pod-new",
		SessionID:     binding.SessionID,
		ToolsetDigest: binding.ToolsetDigest,
	}, now.Add(1*time.Minute))
	if !errors.Is(err, ErrBindingMismatch) {
		t.Fatalf("expected ErrBindingMismatch for pod_uid mismatch, got %v", err)
	}

	// Toolset digest mismatch rejected fail-closed.
	_, err = tm.Verify(tok, Binding{
		PodID:         binding.PodID,
		PodUID:        binding.PodUID,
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

	// Non-canonical trailing base64url bits MUST be rejected by Strict().
	alteredLast := tok[:len(tok)-1] + string(flipLastB64Char(tok[len(tok)-1]))
	_, err = tm.Verify(alteredLast, binding, now.Add(1*time.Minute))
	if !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for non-canonical base64url signature char, got %v", err)
	}

	// Expired token rejected.
	_, err = tm.Verify(tok, binding, now.Add(5*time.Minute))
	if !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired at expiry boundary, got %v", err)
	}

	// Exceeding MaxTTL rejected on issuance.
	_, _, err = tm.Issue(IssueRequest{
		PodID:         binding.PodID,
		PodUID:        binding.PodUID,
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
	storePath := filepath.Join(t.TempDir(), "revocations.json")

	// Two separate TokenManager instances sharing a durable POSIX FileRevocationStore
	// (simulating multi-replica or controller/gateway split).
	store1, err := NewFileRevocationStore(storePath)
	if err != nil {
		t.Fatal(err)
	}
	store2, err := NewFileRevocationStore(storePath)
	if err != nil {
		t.Fatal(err)
	}
	tm1, err := NewTokenManager(testSigningKey, WithRevocationStore(store1))
	if err != nil {
		t.Fatal(err)
	}
	tm2, err := NewTokenManager(testSigningKey, WithRevocationStore(store2))
	if err != nil {
		t.Fatal(err)
	}

	// Pod 1 reclaimed on tm1: token MUST fail immediately on tm1, tm2, and a freshly restarted tm3.
	b1 := Binding{PodID: "warm-pod-0", PodUID: "uid-reclaim-1", SessionID: "sess-1", ToolsetDigest: testToolsetDigest}
	tok1, _, err := tm1.Issue(IssueRequest{
		PodID: b1.PodID, PodUID: b1.PodUID, SessionID: b1.SessionID, ToolsetDigest: b1.ToolsetDigest, TTL: 10 * time.Minute,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tm2.Verify(tok1, b1, now); err != nil {
		t.Fatalf("expected tok1 valid on tm2 before reclaim, got %v", err)
	}
	if err := tm1.ReclaimPod(b1.PodUID, now); err != nil {
		t.Fatalf("ReclaimPod failed: %v", err)
	}
	if _, err := tm1.Verify(tok1, b1, now); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("expected ErrTokenRevoked on tm1 immediately after reclaim, got %v", err)
	}
	if _, err := tm2.Verify(tok1, b1, now); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("expected ErrTokenRevoked on separate manager tm2 immediately after reclaim, got %v", err)
	}

	// Restarted process (tm3) reading the same durable file rejects tok1.
	store3, err := NewFileRevocationStore(storePath)
	if err != nil {
		t.Fatal(err)
	}
	tm3, err := NewTokenManager(testSigningKey, WithRevocationStore(store3))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tm3.Verify(tok1, b1, now.Add(time.Minute)); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("expected ErrTokenRevoked after restart on tm3, got %v", err)
	}

	// Re-issuing for the revoked pod UID MUST be rejected by Issue.
	if _, _, err := tm2.Issue(IssueRequest{
		PodID: b1.PodID, PodUID: b1.PodUID, SessionID: "sess-new", ToolsetDigest: b1.ToolsetDigest, TTL: 5 * time.Minute,
	}, now.Add(time.Minute)); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("expected Issue to reject revoked pod_uid, got %v", err)
	}

	// Reusing pod name "warm-pod-0" with a fresh pod_uid succeeds cleanly.
	bReused := Binding{PodID: "warm-pod-0", PodUID: "uid-fresh-2", SessionID: "sess-fresh", ToolsetDigest: testToolsetDigest}
	tokReused, _, err := tm2.Issue(IssueRequest{
		PodID: bReused.PodID, PodUID: bReused.PodUID, SessionID: bReused.SessionID, ToolsetDigest: bReused.ToolsetDigest, TTL: 5 * time.Minute,
	}, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("expected pod name reuse with new pod_uid to succeed, got %v", err)
	}
	if _, err := tm3.Verify(tokReused, bReused, now.Add(time.Minute)); err != nil {
		t.Fatalf("expected fresh pod_uid token to verify, got %v", err)
	}

	// Pod evicted: fails immediately across managers.
	b2 := Binding{PodID: "warm-pod-evict", PodUID: "uid-evict-1", SessionID: "sess-2", ToolsetDigest: testToolsetDigest}
	tok2, _, err := tm1.Issue(IssueRequest{
		PodID: b2.PodID, PodUID: b2.PodUID, SessionID: b2.SessionID, ToolsetDigest: b2.ToolsetDigest, TTL: 10 * time.Minute,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := tm1.EvictPod(b2.PodUID, now); err != nil {
		t.Fatal(err)
	}
	if _, err := tm2.Verify(tok2, b2, now); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("expected ErrTokenRevoked immediately after eviction, got %v", err)
	}

	// Session ended: fails immediately while unrelated session on same pod stays valid.
	b3 := Binding{PodID: "warm-pod-shared", PodUID: "uid-shared-1", SessionID: "sess-ended", ToolsetDigest: testToolsetDigest}
	b4 := Binding{PodID: "warm-pod-shared", PodUID: "uid-shared-1", SessionID: "sess-active", ToolsetDigest: testToolsetDigest}
	tok3, _, err := tm1.Issue(IssueRequest{
		PodID: b3.PodID, PodUID: b3.PodUID, SessionID: b3.SessionID, ToolsetDigest: b3.ToolsetDigest, TTL: 10 * time.Minute,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	tok4, claims4, err := tm1.Issue(IssueRequest{
		PodID: b4.PodID, PodUID: b4.PodUID, SessionID: b4.SessionID, ToolsetDigest: b4.ToolsetDigest, TTL: 10 * time.Minute,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := tm1.EndSession(b3.SessionID, now); err != nil {
		t.Fatal(err)
	}
	if _, err := tm2.Verify(tok3, b3, now); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("expected ErrTokenRevoked immediately after session end, got %v", err)
	}
	if _, err := tm2.Verify(tok4, b4, now); err != nil {
		t.Fatalf("expected unrelated active session token to remain valid, got %v", err)
	}

	// Concurrent verification and revocation across managers (for -race).
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 15; j++ {
				_, _ = tm2.Verify(tok4, b4, now)
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = tm1.RevokeToken(claims4.TokenID, time.Unix(claims4.ExpiresAt, 0).UTC(), now)
		_ = tm1.EndSession(b4.SessionID, now)
	}()
	wg.Wait()
	if _, err := tm2.Verify(tok4, b4, now); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("expected tok4 revoked after concurrent revocation, got %v", err)
	}

	// Prune expired token revocations after token expiry.
	pruned, err := tm1.PruneRevocations(time.Unix(claims4.ExpiresAt, 0).UTC().Add(time.Second))
	if err != nil {
		t.Fatalf("PruneRevocations failed: %v", err)
	}
	if pruned < 1 {
		t.Fatalf("expected at least 1 expired token revocation pruned, got %d", pruned)
	}
}

func TestRevocationSecurityInvariants(t *testing.T) {
	now := time.Date(2026, 12, 31, 17, 0, 0, 0, time.UTC)

	// 1. Short signing key (<32 bytes) rejected.
	if _, err := NewTokenManager([]byte("0123456789abcdef"), WithRevocationStore(NewMemoryRevocationStore())); err == nil {
		t.Fatal("expected error for 16-byte signing key (<32 bytes)")
	}

	// 2. Omitted RevocationStore rejected (no silent unshared default).
	if _, err := NewTokenManager(testSigningKey); err == nil {
		t.Fatal("expected error when RevocationStore is not explicitly provided")
	}

	// 3. Typed-nil RevocationStore rejected without panic.
	var nilMem *MemoryRevocationStore
	if _, err := NewTokenManager(testSigningKey, WithRevocationStore(nilMem)); err == nil {
		t.Fatal("expected error for typed-nil *MemoryRevocationStore")
	}
	var nilFile *FileRevocationStore
	if _, err := NewTokenManager(testSigningKey, WithRevocationStore(nilFile)); err == nil {
		t.Fatal("expected error for typed-nil *FileRevocationStore")
	}

	// 4. Empty or whitespace-padded IDs rejected with error.
	tm, err := NewTokenManager(testSigningKey, WithRevocationStore(NewMemoryRevocationStore()))
	if err != nil {
		t.Fatal(err)
	}
	if err := tm.ReclaimPod("", now); err == nil {
		t.Fatal("expected error for empty podUID")
	}
	if err := tm.ReclaimPod("warm-1 ", now); err == nil {
		t.Fatal("expected error for trailing-space podUID")
	}
	if err := tm.EndSession("", now); err == nil {
		t.Fatal("expected error for empty sessionID")
	}
	if err := tm.RevokeToken("", time.Time{}, now); err == nil {
		t.Fatal("expected error for empty tokenID")
	}

	// 5. Store errors fail closed on both Issue and Verify.
	goodTM, err := NewTokenManager(testSigningKey, WithRevocationStore(NewMemoryRevocationStore()))
	if err != nil {
		t.Fatal(err)
	}
	b := Binding{PodID: "p", PodUID: "u", SessionID: "s", ToolsetDigest: testToolsetDigest}
	tok, _, err := goodTM.Issue(IssueRequest{PodID: "p", PodUID: "u", SessionID: "s", ToolsetDigest: testToolsetDigest}, now)
	if err != nil {
		t.Fatal(err)
	}
	brokenTM, err := NewTokenManager(testSigningKey, WithRevocationStore(failingRevocationStore{err: errors.New("disk I/O error")}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := brokenTM.Verify(tok, b, now); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("expected Verify to fail closed with ErrTokenRevoked on store error, got %v", err)
	}
	if _, _, err := brokenTM.Issue(IssueRequest{PodID: "p", PodUID: "u", SessionID: "s", ToolsetDigest: testToolsetDigest}, now); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("expected Issue to fail closed with ErrTokenRevoked on store error, got %v", err)
	}

	// 6. Corrupted FileRevocationStore fails closed on Verify.
	corruptPath := filepath.Join(t.TempDir(), "corrupt.json")
	if err := os.WriteFile(corruptPath, []byte("{not-valid-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	corruptStore, err := NewFileRevocationStore(corruptPath)
	if err != nil {
		t.Fatal(err)
	}
	corruptTM, err := NewTokenManager(testSigningKey, WithRevocationStore(corruptStore))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := corruptTM.Verify(tok, b, now); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("expected Verify to fail closed on corrupt revocation file, got %v", err)
	}
}

func TestFileRevocationStoreFailClosedOnMissingOrCorruptState(t *testing.T) {
	now := time.Date(2026, 12, 31, 18, 0, 0, 0, time.UTC)

	cases := []struct {
		name    string
		corrupt func(t *testing.T, path string)
	}{
		{
			name: "deleted state file",
			corrupt: func(t *testing.T, path string) {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "truncated empty state file",
			corrupt: func(t *testing.T, path string) {
				if err := os.WriteFile(path, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "null JSON state file",
			corrupt: func(t *testing.T, path string) {
				if err := os.WriteFile(path, []byte("null\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "empty object missing version",
			corrupt: func(t *testing.T, path string) {
				if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "unknown future version",
			corrupt: func(t *testing.T, path string) {
				if err := os.WriteFile(path, []byte(`{"version":2}`+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "zero version",
			corrupt: func(t *testing.T, path string) {
				if err := os.WriteFile(path, []byte(`{"version":0}`+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "missing store_id",
			corrupt: func(t *testing.T, path string) {
				if err := os.WriteFile(path, []byte(`{"version":1}`+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			storePath := filepath.Join(t.TempDir(), "revocations.json")
			store, err := NewFileRevocationStore(storePath)
			if err != nil {
				t.Fatalf("NewFileRevocationStore failed: %v", err)
			}
			// Verify constructor initialized a valid versioned file on disk.
			if _, err := os.Stat(storePath); err != nil {
				t.Fatalf("expected initialized state file on disk: %v", err)
			}

			tm, err := NewTokenManager(testSigningKey, WithRevocationStore(store))
			if err != nil {
				t.Fatal(err)
			}
			b := Binding{PodID: "warm-1", PodUID: "uid-1", SessionID: "sess-1", ToolsetDigest: testToolsetDigest}
			tok, _, err := tm.Issue(IssueRequest{
				PodID: b.PodID, PodUID: b.PodUID, SessionID: b.SessionID, ToolsetDigest: b.ToolsetDigest, TTL: 10 * time.Minute,
			}, now)
			if err != nil {
				t.Fatal(err)
			}
			if err := tm.ReclaimPod(b.PodUID, now); err != nil {
				t.Fatal(err)
			}
			if _, err := tm.Verify(tok, b, now); !errors.Is(err, ErrTokenRevoked) {
				t.Fatalf("expected token revoked before corruption, got %v", err)
			}

			// Corrupt or delete the state file; revoked token MUST fail closed!
			tc.corrupt(t, storePath)

			if _, err := tm.Verify(tok, b, now); !errors.Is(err, ErrTokenRevoked) {
				t.Fatalf("expected Verify to fail closed with ErrTokenRevoked after %s, got %v", tc.name, err)
			}
			if _, _, err := tm.Issue(IssueRequest{
				PodID: "warm-2", PodUID: "uid-2", SessionID: "sess-2", ToolsetDigest: testToolsetDigest, TTL: 10 * time.Minute,
			}, now); !errors.Is(err, ErrTokenRevoked) {
				t.Fatalf("expected Issue to fail closed with ErrTokenRevoked after %s, got %v", tc.name, err)
			}
		})
	}
}

func TestFileRevocationStoreReopenAfterStateLossRejectsOldTokens(t *testing.T) {
	now := time.Date(2026, 12, 31, 18, 30, 0, 0, time.UTC)
	storePath := filepath.Join(t.TempDir(), "revocations.json")

	store1, err := NewFileRevocationStore(storePath)
	if err != nil {
		t.Fatalf("NewFileRevocationStore failed: %v", err)
	}
	origStoreID, err := store1.StoreID()
	if err != nil || origStoreID == "" {
		t.Fatalf("expected non-empty initial store_id, got %q (err=%v)", origStoreID, err)
	}
	tm1, err := NewTokenManager(testSigningKey, WithRevocationStore(store1))
	if err != nil {
		t.Fatal(err)
	}

	bActive := Binding{PodID: "warm-active", PodUID: "uid-active", SessionID: "sess-active", ToolsetDigest: testToolsetDigest}
	tokActive, claimsActive, err := tm1.Issue(IssueRequest{
		PodID: bActive.PodID, PodUID: bActive.PodUID, SessionID: bActive.SessionID, ToolsetDigest: bActive.ToolsetDigest, TTL: 10 * time.Minute,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if claimsActive.StoreID != origStoreID {
		t.Fatalf("expected token claims store_id %q, got %q", origStoreID, claimsActive.StoreID)
	}

	bRevoked := Binding{PodID: "warm-revoked", PodUID: "uid-revoked", SessionID: "sess-revoked", ToolsetDigest: testToolsetDigest}
	tokRevoked, _, err := tm1.Issue(IssueRequest{
		PodID: bRevoked.PodID, PodUID: bRevoked.PodUID, SessionID: bRevoked.SessionID, ToolsetDigest: bRevoked.ToolsetDigest, TTL: 10 * time.Minute,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := tm1.ReclaimPod(bRevoked.PodUID, now); err != nil {
		t.Fatal(err)
	}

	// Sanity check before state loss.
	if _, err := tm1.Verify(tokActive, bActive, now); err != nil {
		t.Fatalf("expected active token valid before state loss, got %v", err)
	}
	if _, err := tm1.Verify(tokRevoked, bRevoked, now); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("expected revoked token rejected before state loss, got %v", err)
	}

	// Simulate state file loss followed by process restart reopening NewFileRevocationStore.
	if err := os.Remove(storePath); err != nil {
		t.Fatal(err)
	}
	store2, err := NewFileRevocationStore(storePath)
	if err != nil {
		t.Fatalf("reopen NewFileRevocationStore after state loss failed: %v", err)
	}
	newStoreID, err := store2.StoreID()
	if err != nil || newStoreID == "" {
		t.Fatalf("expected non-empty new store_id, got %q (err=%v)", newStoreID, err)
	}
	if newStoreID == origStoreID {
		t.Fatalf("expected freshly recreated state file to have a new store_id, got same %q", newStoreID)
	}
	tm2, err := NewTokenManager(testSigningKey, WithRevocationStore(store2))
	if err != nil {
		t.Fatal(err)
	}

	// Both previously issued AND previously revoked tokens from the lost store MUST be rejected!
	if _, err := tm2.Verify(tokActive, bActive, now); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("expected previously issued token rejected after state loss + reopen, got %v", err)
	}
	if _, err := tm2.Verify(tokRevoked, bRevoked, now); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("expected previously revoked token rejected after state loss + reopen, got %v", err)
	}
	if _, err := tm1.Verify(tokActive, bActive, now); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("expected original manager to reject old active token after reopen, got %v", err)
	}
	if _, err := tm1.Verify(tokRevoked, bRevoked, now); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("expected original manager to reject old revoked token after reopen, got %v", err)
	}

	// Newly issued tokens bound to the recreated store verify cleanly.
	tokFresh, claimsFresh, err := tm2.Issue(IssueRequest{
		PodID: bActive.PodID, PodUID: bActive.PodUID, SessionID: bActive.SessionID, ToolsetDigest: bActive.ToolsetDigest, TTL: 10 * time.Minute,
	}, now)
	if err != nil {
		t.Fatalf("Issue on reopened store failed: %v", err)
	}
	if claimsFresh.StoreID != newStoreID {
		t.Fatalf("expected fresh token store_id %q, got %q", newStoreID, claimsFresh.StoreID)
	}
	if _, err := tm2.Verify(tokFresh, bActive, now); err != nil {
		t.Fatalf("Verify fresh token on reopened store failed: %v", err)
	}
}

func TestNoStorageBackendHardcoding(t *testing.T) {
	forbidden := []string{
		"hoard" + "db",
		"lins" + "tor",
		"dr" + "bd",
	}
	repoRoot := filepath.Join("..")
	scannedScripts := false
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
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		// Skip binary assets (e.g. PNG) by NUL byte detection.
		if bytes.IndexByte(data, 0) >= 0 {
			return nil
		}
		if strings.Contains(filepath.ToSlash(path), "/scripts/") {
			scannedScripts = true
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
	if !scannedScripts {
		t.Fatal("expected TestNoStorageBackendHardcoding to scan scripts/ files")
	}
}
