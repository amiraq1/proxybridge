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
