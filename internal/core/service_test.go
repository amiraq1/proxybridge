package core_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"proxybridge/internal/audit"
	"proxybridge/internal/core"
	"proxybridge/internal/policy"
	"proxybridge/internal/providers/mock"
	"proxybridge/internal/secrets"
	"proxybridge/internal/storage"
	"proxybridge/pkg/contracts"
	pberrors "proxybridge/pkg/errors"
	"proxybridge/pkg/provider"
)

func setupCoreFixture(t *testing.T) (*core.Service, *storage.SQLiteStore, *secrets.VaultStore, *policy.Engine, *mock.MockProvider) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()

	store, err := storage.OpenSQLite(ctx, filepath.Join(dir, "db.sqlite"))
	if err != nil {
		t.Fatalf("OpenSQLite failed: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	vault := secrets.NewVaultStore(filepath.Join(dir, "vault.enc"))
	if err := vault.Init(ctx, []byte("vault-pass-m1")); err != nil {
		t.Fatalf("vault Init failed: %v", err)
	}

	pol := policy.NewEngine(store, 10*time.Minute)
	aud := audit.NewLogger(store)
	san := policy.NewProviderSanitizer()
	svc := core.NewService(store, store, pol, aud, vault, san)

	mp := mock.NewMockProvider()
	svc.RegisterProviderAdapter(mp)

	authRef := "provider/prov_mock/operator"
	if err := vault.Set(ctx, authRef, []byte("mock-operator-token")); err != nil {
		t.Fatalf("vault Set failed: %v", err)
	}
	if err := store.SaveProvider(ctx, core.ProviderRecord{
		ID:           "prov_mock",
		Kind:         "mock",
		DisplayName:  "Mock Provider",
		AuthRef:      authRef,
		Capabilities: mp.Capabilities(),
		Status:       "active",
	}); err != nil {
		t.Fatalf("SaveProvider failed: %v", err)
	}

	return svc, store, vault, pol, mp
}

func TestUnsupportedCapabilityReturnsExit5(t *testing.T) {
	svc, store, _, _, _ := setupCoreFixture(t)
	ctx := context.Background()

	_, _, err := svc.CreateHostedProxy(ctx, core.CreateHostedProxyInput{
		Actor:       "cli:local",
		Interactive: true,
		ProviderID:  "prov_mock",
		Protocol:    provider.ProtocolWireGuard,
	})
	if err == nil {
		t.Fatal("expected ErrUnsupported for wireguard")
	}
	if pberrors.ExitCodeOf(err) != contracts.ExitUnsupported {
		t.Fatalf("expected ExitUnsupported (5), got %d (%v)", pberrors.ExitCodeOf(err), err)
	}
	if !errors.Is(err, provider.ErrUnsupported) {
		t.Fatalf("expected errors.Is(provider.ErrUnsupported), got %v", err)
	}

	// Ensure pre-flight gate created zero journal or proxy entries.
	pending, err := store.ListPendingReconciliation(ctx, "prov_mock")
	if err != nil || len(pending) != 0 {
		t.Fatalf("expected 0 journal entries after preflight unsupported reject, got %d", len(pending))
	}
}

func TestReconciliationOnTimeoutNeverAutoRetriesCreate(t *testing.T) {
	svc, store, _, _, mp := setupCoreFixture(t)
	ctx := context.Background()

	mp.CommitBeforeCreateErr = true
	mp.NextCreateErr = context.DeadlineExceeded

	sum, _, err := svc.CreateHostedProxy(ctx, core.CreateHostedProxyInput{
		Actor:        "cli:local",
		Interactive:  true,
		ProviderID:   "prov_mock",
		Protocol:     provider.ProtocolHTTPS,
		LocationCode: "us-east",
		Label:        "reconcile-me",
	})
	if err != nil {
		t.Fatalf("expected reconciliation to recover creation, got err: %v", err)
	}
	if mp.CreateProxyCalls != 1 {
		t.Fatalf("MUST never auto-retry create; expected 1 CreateHostedProxy call, got %d", mp.CreateProxyCalls)
	}
	if sum.Status != "active" || sum.ExternalID == "" {
		t.Fatalf("expected active reconciled proxy, got %+v", sum)
	}

	entry, err := store.FindByCorrelationTag(ctx, "prov_mock", sum.CorrelationTag)
	if err != nil || entry == nil {
		t.Fatalf("expected journal entry for correlation_tag %s, err=%v", sum.CorrelationTag, err)
	}
	if entry.State != core.JournalReconciled || entry.ExternalID != sum.ExternalID {
		t.Fatalf("expected journal state reconciled with external_id %s, got %+v", sum.ExternalID, entry)
	}
}

func TestCreateAndDestructiveDeleteOutOfBandApproval(t *testing.T) {
	svc, _, _, pol, _ := setupCoreFixture(t)
	ctx := context.Background()

	created, _, err := svc.CreateHostedProxy(ctx, core.CreateHostedProxyInput{
		Actor:        "cli:local",
		Interactive:  true,
		ProviderID:   "prov_mock",
		Protocol:     provider.ProtocolSOCKS5,
		LocationCode: "eu-west",
		Label:        "proxy-1",
	})
	if err != nil {
		t.Fatalf("CreateHostedProxy failed: %v", err)
	}

	// Destructive delete without approval must return pending_approval + ExitPolicyOrApproval (3).
	pending, err := svc.DeleteHostedProxy(ctx, core.DeleteHostedProxyInput{
		Actor:       "mcp:agent",
		Interactive: false,
		ProxyID:     created.ProxyID,
	})
	if err == nil || pending == nil || pending.Status != "pending_approval" {
		t.Fatalf("expected pending_approval, got pending=%+v, err=%v", pending, err)
	}
	if pberrors.ExitCodeOf(err) != contracts.ExitPolicyOrApproval {
		t.Fatalf("expected exit code 3, got %d", pberrors.ExitCodeOf(err))
	}

	if err := pol.Approve(ctx, pending.ApprovalID, "human:tty", "approved delete"); err != nil {
		t.Fatalf("Approve failed: %v", err)
	}

	// Re-run with approval succeeds.
	if _, err := svc.DeleteHostedProxy(ctx, core.DeleteHostedProxyInput{
		Actor:       "mcp:agent",
		Interactive: false,
		ApprovalID:  pending.ApprovalID,
		ProxyID:     created.ProxyID,
	}); err != nil {
		t.Fatalf("approved DeleteHostedProxy failed: %v", err)
	}

	// Replay with same approval_id must fail with exit code 3.
	if _, err := svc.DeleteHostedProxy(ctx, core.DeleteHostedProxyInput{
		Actor:       "mcp:agent",
		Interactive: false,
		ApprovalID:  pending.ApprovalID,
		ProxyID:     created.ProxyID,
	}); pberrors.ExitCodeOf(err) != contracts.ExitPolicyOrApproval {
		t.Fatalf("expected exit code 3 on approval replay, got %d (%v)", pberrors.ExitCodeOf(err), err)
	}
}

func TestDenyRequestUpdatesStatusAndAudits(t *testing.T) {
	svc, _, _, _, _ := setupCoreFixture(t)
	ctx := context.Background()

	_, pending, err := svc.CreateHostedProxy(ctx, core.CreateHostedProxyInput{
		Actor:       "android:local",
		Interactive: false,
		ProviderID:  "prov_mock",
		Protocol:    provider.ProtocolHTTPS,
		Label:       "deny-me",
	})
	if err == nil || pending == nil {
		t.Fatalf("expected pending approval, got pending=%+v err=%v", pending, err)
	}

	denied, err := svc.DenyRequest(ctx, pending.ApprovalID, "android:operator", "rejected by operator")
	if err != nil {
		t.Fatalf("DenyRequest failed: %v", err)
	}
	if denied.Status != "denied" || denied.DecisionNote != "rejected by operator" {
		t.Fatalf("unexpected denied summary: %+v", denied)
	}

	if _, _, err := svc.CreateHostedProxy(ctx, core.CreateHostedProxyInput{
		Actor:       "android:local",
		Interactive: false,
		ApprovalID:  pending.ApprovalID,
		ProviderID:  "prov_mock",
		Protocol:    provider.ProtocolHTTPS,
		Label:       "deny-me",
	}); pberrors.ExitCodeOf(err) != contracts.ExitPolicyOrApproval {
		t.Fatalf("expected exit code 3 when using denied approval, got %d (%v)", pberrors.ExitCodeOf(err), err)
	}
}

func TestReconcilePendingCrashRecoveryAndNoDuplicateCreate(t *testing.T) {
	svc, store, _, _, mockProv := setupCoreFixture(t)
	ctx := context.Background()

	// Seed a remote proxy inside mockProv that looks like a crashed POST /auth-client where
	// the remote call succeeded before local SQLite updated from 'sent' -> 'confirmed'.
	remote, err := mockProv.CreateHostedProxy(ctx, provider.AuthMaterial{
		Track:  provider.TrackHostedProxy,
		Secret: []byte("mock-secret-m1"),
	}, provider.HostedProxySpec{
		CorrelationTag: "pb_crashed_sent",
		Protocol:       provider.ProtocolHTTPS,
		LocationCode:   "us-east",
		Label:          "recovered-node",
	})
	if err != nil {
		t.Fatalf("seed mock remote failed: %v", err)
	}
	now := time.Now().UTC()
	if err := store.SaveProxy(ctx, core.ProxyRecord{
		ID:             "px_crashed_sent",
		ProviderID:     "prov_mock",
		Track:          provider.TrackHostedProxy,
		CorrelationTag: "pb_crashed_sent",
		Protocol:       provider.ProtocolHTTPS,
		LocationCode:   "us-east",
		Label:          "recovered-node",
		Status:         "provisioning",
		CredRef:        "proxy/px_crashed_sent/cred",
		MetadataJSON:   "{}",
		CreatedAt:      now,
		UpdatedAt:      now,
	}); err != nil {
		t.Fatalf("SaveProxy sent failed: %v", err)
	}
	if _, err := store.BeginIntent(ctx, core.JournalIntentInput{
		ID:             "jrn_sent_1",
		Operation:      "proxy.create",
		ResourceKind:   "hosted_proxy",
		ProviderID:     "prov_mock",
		CorrelationTag: "pb_crashed_sent",
	}); err != nil {
		t.Fatalf("BeginIntent sent failed: %v", err)
	}
	if err := store.MarkSent(ctx, "jrn_sent_1"); err != nil {
		t.Fatalf("MarkSent failed: %v", err)
	}

	// Also seed a crashed 'intent' entry whose remote call never happened -> must be aborted.
	if err := store.SaveProxy(ctx, core.ProxyRecord{
		ID:             "px_crashed_intent",
		ProviderID:     "prov_mock",
		Track:          provider.TrackHostedProxy,
		CorrelationTag: "pb_crashed_intent",
		Protocol:       provider.ProtocolHTTPS,
		LocationCode:   "us-east",
		Label:          "aborted-node",
		Status:         "provisioning",
		MetadataJSON:   "{}",
		CreatedAt:      now,
		UpdatedAt:      now,
	}); err != nil {
		t.Fatalf("SaveProxy intent failed: %v", err)
	}
	if _, err := store.BeginIntent(ctx, core.JournalIntentInput{
		ID:             "jrn_intent_1",
		Operation:      "proxy.create",
		ResourceKind:   "hosted_proxy",
		ProviderID:     "prov_mock",
		CorrelationTag: "pb_crashed_intent",
	}); err != nil {
		t.Fatalf("BeginIntent intent failed: %v", err)
	}

	recSum, err := svc.ReconcilePending(ctx, "cli:local", "prov_mock")
	if err != nil {
		t.Fatalf("ReconcilePending failed: %v", err)
	}
	if recSum.Checked != 2 || recSum.Reconciled != 1 || recSum.Aborted != 1 || recSum.Unresolved != 0 {
		t.Fatalf("unexpected reconcile summary: %+v", recSum)
	}

	pxRecovered, err := store.GetProxy(ctx, "px_crashed_sent")
	if err != nil || pxRecovered.Status != "active" || pxRecovered.ExternalID != remote.ExternalID {
		t.Fatalf("expected recovered proxy active with external_id=%q, got %+v err=%v", remote.ExternalID, pxRecovered, err)
	}
	pxAborted, err := store.GetProxy(ctx, "px_crashed_intent")
	if err != nil || pxAborted.Status != "error" {
		t.Fatalf("expected aborted intent proxy status=error, got %+v err=%v", pxAborted, err)
	}
}

func TestRotateVaultKeyApprovalGateAndReencryption(t *testing.T) {
	svc, _, vault, pol, _ := setupCoreFixture(t)
	ctx := context.Background()

	oldPass := []byte("vault-pass-m1")
	newPass := []byte("vault-pass-rotated-m2")

	// Non-interactive MCP actor must obtain out-of-band approval before rotating vault master key.
	pending, err := svc.RotateVaultKey(ctx, "mcp:agent", "", true, oldPass, newPass)
	if err == nil || pending == nil || pberrors.ExitCodeOf(err) != contracts.ExitPolicyOrApproval {
		t.Fatalf("expected pending approval for MCP vault.rotate, got pending=%+v err=%v", pending, err)
	}
	if err := pol.Approve(ctx, pending.ApprovalID, "human:tty", "approved rotation"); err != nil {
		t.Fatalf("Approve failed: %v", err)
	}
	if _, err := svc.RotateVaultKey(ctx, "mcp:agent", pending.ApprovalID, false, oldPass, newPass); err != nil {
		t.Fatalf("approved RotateVaultKey failed: %v", err)
	}
	_ = vault.Lock()
	if err := vault.Unlock(ctx, oldPass); !errors.Is(err, secrets.ErrInvalidPassphrase) {
		t.Fatalf("expected old passphrase rejected after rotation, got %v", err)
	}
	if err := vault.Unlock(ctx, newPass); err != nil {
		t.Fatalf("expected new passphrase accepted after rotation, got %v", err)
	}
}
