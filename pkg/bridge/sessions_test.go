package bridge

import (
	"encoding/json"
	"testing"
	"time"

	"proxybridge/pkg/contracts"
	pberrors "proxybridge/pkg/errors"
)

// helper: create a bridge with mock provider and passphrase for session tests.
func newBridgeWithMock(t *testing.T, passphrase string) *Bridge {
	dir := t.TempDir()
	dbPath := dir + "/state.db"
	vaultPath := dir + "/vault.enc"
	b, err := newBridgeWithOptions(dbPath, vaultPath, passphrase, bridgeOptions{
		includeMock:   true,
		allowLoopback: true,
	})
	if err != nil {
		t.Fatalf("NewBridge with mock failed: %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return b
}

// helper: create a real HTTPS proxy through the provider flow and return its proxy_id.
// This uses AddLocalProviderJSON (with approval) + ImportStandardProxyJSON (with approval)
// + ListProxiesJSON to extract the real proxy_id, then StartProxySessionJSON.
func createRealProxyAndID(t *testing.T, b *Bridge) string {
	t.Helper()
	return createProxyForScheme(t, b, "https")
}

func createProxyForScheme(t *testing.T, b *Bridge, scheme string) string {
	t.Helper()
	proxyURL := scheme + "://mock-user:mock-pass@203.0.113.10:8443"

	// Helper: decode a raw bridge JSON output string directly.
	decodeOutput := func(raw string) map[string]any {
		var env map[string]any
		if err := json.Unmarshal([]byte(raw), &env); err != nil {
			t.Fatalf("invalid JSON output: %v\nraw=%s", err, raw)
		}
		return env
	}

	// Helper: decode an envelope-style JSON output into a rawEnvelope.
	decodeEnvelope := func(raw string) rawEnvelope {
		var env rawEnvelope
		if err := json.Unmarshal([]byte(raw), &env); err != nil {
			t.Fatalf("invalid envelope JSON: %v\nraw=%s", err, raw)
		}
		if env.SchemaVersion != contracts.SchemaVersion {
			t.Fatalf("expected schema_version %q, got %q", contracts.SchemaVersion, env.SchemaVersion)
		}
		return env
	}

	// Step 1: Add a local provider using "standard" kind - requires approval.
	addChalRaw := b.AddLocalProviderJSON("standard", "test-provider", "")
	addChal := decodeEnvelope(addChalRaw)
	if addChal.OK || addChal.Approval == nil || addChal.Error.Code != pberrors.CodeApprovalRequired {
		t.Fatalf("expected APPROVAL_REQUIRED for AddLocalProviderJSON, got %+v", addChal)
	}

	// List pending approvals and approve.
	listPendRaw := b.ListApprovalsJSON("pending")
	listPend := decodeEnvelope(listPendRaw)
	if !listPend.OK {
		t.Fatalf("ListApprovalsJSON failed: %+v", listPend.Error)
	}
	var approvals []contracts.ApprovalSummary
	if err := json.Unmarshal(listPend.Data, &approvals); err != nil || len(approvals) != 1 {
		t.Fatalf("expected 1 pending approval, got %v (err=%v)", approvals, err)
	}
	if approvals[0].ParamsHash == "" {
		t.Fatalf("expected non-empty params_hash")
	}

	approved := b.ApproveRequestJSON(addChal.Approval.ApprovalID, "biometric-confirmed")
	approvedEnv := decodeEnvelope(approved)
	if !approvedEnv.OK {
		t.Fatalf("ApproveRequestJSON failed: %+v", approvedEnv.Error)
	}

	addDoneRaw := b.AddLocalProviderJSON("standard", "test-provider", addChal.Approval.ApprovalID)
	addDone := decodeEnvelope(addDoneRaw)
	if !addDone.OK {
		t.Fatalf("approved AddLocalProviderJSON failed: %+v", addDone.Error)
	}
	var provSum contracts.ProviderSummary
	if err := json.Unmarshal(addDone.Data, &provSum); err != nil || provSum.Kind == "" {
		t.Fatalf("unexpected ProviderSummary from approved AddLocalProviderJSON: %s", string(addDone.Data))
	}

	// Step 2: Import a standard HTTPS proxy URL - requires approval.
	importChalRaw := b.ImportStandardProxyJSON(provSum.ID, "manual-edge", proxyURL, "")
	importChal := decodeEnvelope(importChalRaw)
	if importChal.OK || importChal.Approval == nil || importChal.Error.Code != pberrors.CodeApprovalRequired {
		t.Fatalf("expected APPROVAL_REQUIRED for ImportStandardProxyJSON, got %+v", importChal)
	}

	// List pending approvals and approve.
	listImportPendRaw := b.ListApprovalsJSON("pending")
	listImportPend := decodeEnvelope(listImportPendRaw)
	if !listImportPend.OK {
		t.Fatalf("ListApprovalsJSON failed: %+v", listImportPend.Error)
	}
	var importApprovals []contracts.ApprovalSummary
	if err := json.Unmarshal(listImportPend.Data, &importApprovals); err != nil || len(importApprovals) != 1 {
		t.Fatalf("expected 1 pending approval, got %v (err=%v)", importApprovals, err)
	}

	importApproved := b.ApproveRequestJSON(importChal.Approval.ApprovalID, "biometric-confirmed")
	importApprovedEnv := decodeEnvelope(importApproved)
	if !importApprovedEnv.OK {
		t.Fatalf("ApproveRequestJSON failed for import: %+v", importApprovedEnv.Error)
	}

	importDoneRaw := b.ImportStandardProxyJSON(provSum.ID, "manual-edge", proxyURL, importChal.Approval.ApprovalID)
	importDone := decodeEnvelope(importDoneRaw)
	if !importDone.OK {
		t.Fatalf("approved ImportStandardProxyJSON failed: %+v", importDone.Error)
	}

	// Step 3: ListProxiesJSON to verify the proxy exists and extract proxy_id.
	// ListProxiesJSON returns opaque JSON; parse it directly.
	pxListRaw := b.ListProxiesJSON(provSum.ID)
	pxListMap := decodeOutput(pxListRaw)
	if pxListMap["ok"] == false {
		t.Fatalf("ListProxiesJSON failed: %+v", pxListMap)
	}
	// The list format is [{"proxy_id":"px_...",...}]; extract proxy_id from first element
	proxyListRaw, ok := pxListMap["data"].([]any)
	if !ok || len(proxyListRaw) == 0 {
		t.Fatalf("unexpected ListProxiesJSON data format: %v", pxListMap["data"])
	}
	firstProxy := proxyListRaw[0].(map[string]any)
	realID, ok := firstProxy["proxy_id"].(string)
	if !ok || realID == "" {
		t.Fatalf("no proxy_id found in ListProxiesJSON response: %s", pxListRaw)
	}
	t.Logf("Created real proxy with ID: %s", realID)
	return realID
}

// helper: start a session and return its ID, failing the test if it fails.
func startSession(t *testing.T, b *Bridge, proxyID string) string {
	t.Helper()
	raw := b.StartProxySessionJSON(proxyID, `{"ttl_seconds": 3600}`)
	var rawEnv map[string]any
	if uerr := json.Unmarshal([]byte(raw), &rawEnv); uerr != nil {
		t.Fatalf("invalid envelope JSON: %v\nraw=%s", uerr, raw)
	}
	okRaw := rawEnv["ok"].(bool)
	if !okRaw {
		t.Fatalf("expected ok=true in session response, raw=%s", raw)
	}
	if !okRaw {
		t.Fatalf("expected ok=true for first session, got error: %s", rawEnv["error"])
	}
	// Data is inside the response; extract session_id from the data field.
	dataRaw, dataOk := rawEnv["data"].(map[string]any)
	if !dataOk {
		t.Fatalf("expected data field in session response, raw=%s", raw)
	}
	sessionID, dataOk := dataRaw["session_id"].(string)
	if !dataOk || sessionID == "" {
		t.Fatal("expected session_id in response data")
	}
	t.Logf("Session started: %s", sessionID)
	return sessionID
}

func TestSessionUDPAssociateByScheme(t *testing.T) {
	for scheme, want := range map[string]bool{"http": false, "https": false, "socks5": true, "socks5h": true} {
		t.Run(scheme, func(t *testing.T) {
			b := newBridgeWithMock(t, "canary-pass")
			id := createProxyForScheme(t, b, scheme)
			var env struct {
				OK   bool `json:"ok"`
				Data struct {
					Capabilities map[string]bool `json:"capabilities"`
				} `json:"data"`
			}
			if err := json.Unmarshal([]byte(b.StartProxySessionJSON(id, "{}")), &env); err != nil || !env.OK {
				t.Fatalf("session start failed: ok=%v, decode error=%v", env.OK, err)
			}
			if got, present := env.Data.Capabilities["udp_associate"]; !present || got != want {
				t.Fatalf("udp_associate present=%v, got %v, want %v", present, got, want)
			}
		})
	}
}

func TestSessionsDuplicateRefusal(t *testing.T) {
	b := newBridgeWithMock(t, "canary-pass")
	defer b.Close()

	// Create a real proxy first so StartProxySessionJSON can find it.
	realID := createRealProxyAndID(t, b)

	// Start a session first time - should succeed (nil-map panic fixed).
	startSession(t, b, realID)

	// Start again with same proxyID before expiry - should refuse.
	raw := b.StartProxySessionJSON(realID, `{"ttl_seconds": 3600}`)
	var env contracts.ResponseEnvelope
	if uerr := json.Unmarshal([]byte(raw), &env); uerr != nil {
		t.Fatalf("invalid envelope JSON: %v\nraw=%s", uerr, raw)
	}
	if env.OK {
		t.Fatal("expected error for duplicate session, got OK")
	}
	if env.Error == nil {
		t.Fatal("expected error detail in envelope")
	}
	t.Logf("Duplicate refusal test: OK=%v, error message: %s", env.OK, env.Error.Message)
	// The key assertion: we got a refusal error (not OK).
}

func TestSessionsIdempotentStop(t *testing.T) {
	b := newBridgeWithMock(t, "canary-pass")
	defer b.Close()

	// Create a real proxy first.
	realID := createRealProxyAndID(t, b)

	// Start a session.
	sessionID := startSession(t, b, realID)

	// Stop it once - should succeed.
	_ = b.StopProxySessionJSON(sessionID)

	// Stop it again - should be idempotent (not panic/error).
	_ = b.StopProxySessionJSON(sessionID)
}

func TestSessionsStopOnLock(t *testing.T) {
	b := newBridgeWithMock(t, "canary-pass")
	defer b.Close()

	// Create a real proxy first.
	realID := createRealProxyAndID(t, b)

	// Start a session.
	sessionID := startSession(t, b, realID)

	// Call Lock() while session exists - should not deadlock or panic.
	// With the sessionsMu fix, Lock() acquires b.mu then sessionsMu,
	// and stopAllSessionsLocked runs under sessionsMu consistently.
	done := make(chan struct{})
	go func() {
		err := b.Lock()
		if err != nil {
			t.Logf("Lock returned error (expected if closed): %v", err)
		}
		done <- struct{}{}
	}()

	// Wait for Lock to complete with a timeout guard against deadlock.
	select {
	case <-done:
		// Lock completed successfully.
	case <-time.After(3 * time.Second):
		t.Fatal("Lock() deadlocked - test timeout exceeded")
	}

	// After Lock, sessions should be stopped; status should not panic.
	status := b.ProxySessionStatusJSON(sessionID)
	_ = status // just ensure no panic

	// Stop the session explicitly after Lock.
	_ = b.StopProxySessionJSON(sessionID)
}
