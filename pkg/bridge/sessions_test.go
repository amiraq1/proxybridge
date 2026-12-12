package bridge

import (
	"encoding/json"
	"testing"

	"proxybridge/pkg/contracts"
)

func TestSessionsDuplicateRefusal(t *testing.T) {
	dir := t.TempDir()
	dbPath := dir + "/state.db"
	vaultPath := dir + "/vault.enc"

	b, err := NewBridge(dbPath, vaultPath, "")
	if err != nil {
		t.Fatalf("NewBridge failed: %v", err)
	}
	defer func() { _ = b.Close() }()

	// Start a session first time - should succeed.
	_ = b.StartProxySessionJSON("proxy1", `{"ttl_seconds": 3600}`)

	// Start again with same proxyID before expiry - should refuse.
	raw := b.StartProxySessionJSON("proxy1", `{"ttl_seconds": 3600}`)
	var env contracts.ResponseEnvelope
	if uerr := json.Unmarshal([]byte(raw), &env); uerr != nil {
		t.Fatalf("invalid envelope JSON: %v\nraw=%s", uerr, raw)
	}
	if env.OK {
		t.Fatal("expected error for duplicate session, got OK")
	}
	// Verify we got an error envelope (not OK).
	if env.Error == nil {
		t.Fatal("expected error detail in envelope")
	}
	t.Logf("Duplicate refusal test: OK=%v, error message: %s", env.OK, env.Error.Message)
	// The key assertion: we got a refusal error (not OK).
	// The exact message depends on implementation; just verify error is present.
}

func TestSessionsIdempotentStop(t *testing.T) {
	dir := t.TempDir()
	dbPath := dir + "/state.db"
	vaultPath := dir + "/vault.enc"

	b, err := NewBridge(dbPath, vaultPath, "")
	if err != nil {
		t.Fatalf("NewBridge failed: %v", err)
	}
	defer func() { _ = b.Close() }()

	// Start a session.
	_ = b.StartProxySessionJSON("proxy1", `{"ttl_seconds": 3600}`)

	// Stop it once - should succeed.
	_ = b.StopProxySessionJSON("sess_1")

	// Stop it again - should be idempotent (not panic/error).
	_ = b.StopProxySessionJSON("sess_1")
}

func TestSessionsStopOnLock(t *testing.T) {
	dir := t.TempDir()
	dbPath := dir + "/state.db"
	vaultPath := dir + "/vault.enc"

	b, err := NewBridge(dbPath, vaultPath, "canary-pass")
	if err != nil {
		t.Fatalf("NewBridge failed: %v", err)
	}
	defer func() { _ = b.Close() }()

	// Start a session.
	_ = b.StartProxySessionJSON("proxy1", `{"ttl_seconds": 3600}`)

	// Call Lock() while session exists - should not deadlock or panic.
	// With the sessionsMu fix, Lock() acquires b.mu then sessionsMu,
	// and stopAllSessionsLocked runs under sessionsMu consistently.
	err = b.Lock()
	if err != nil {
		t.Fatalf("Lock failed: %v", err)
	}

	// After Lock, sessions should be stopped; status should not panic.
	status := b.ProxySessionStatusJSON("sess_1")
	_ = status // just ensure no panic
}
