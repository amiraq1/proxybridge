package storage_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"proxybridge/internal/audit"
	"proxybridge/internal/core"
	"proxybridge/internal/policy"
	"proxybridge/internal/storage"
	"proxybridge/pkg/contracts"
	"proxybridge/pkg/provider"
)

func openTestStore(t *testing.T) (*storage.SQLiteStore, context.Context) {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "state.db")
	store, err := storage.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite failed: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store, ctx
}

func TestSQLitePragmasAndSchema(t *testing.T) {
	store, ctx := openTestStore(t)

	var fk int
	if err := store.DB().QueryRowContext(ctx, `PRAGMA foreign_keys;`).Scan(&fk); err != nil || fk != 1 {
		t.Fatalf("expected foreign_keys=1, got %d, err=%v", fk, err)
	}
	var jm string
	if err := store.DB().QueryRowContext(ctx, `PRAGMA journal_mode;`).Scan(&jm); err != nil || strings.ToLower(jm) != "wal" {
		t.Fatalf("expected WAL mode, got %q, err=%v", jm, err)
	}

	tables := []string{"providers", "proxies", "operation_journal", "approvals", "audit_log", "profiles"}
	for _, tbl := range tables {
		var name string
		err := store.DB().QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name=?`, tbl).Scan(&name)
		if err != nil || name != tbl {
			t.Fatalf("missing table %s: err=%v", tbl, err)
		}
	}
}

func TestOperationJournalTransitions(t *testing.T) {
	store, ctx := openTestStore(t)
	if err := store.SaveProvider(ctx, core.ProviderRecord{
		ID:          "prov_1",
		Kind:        "mock",
		DisplayName: "Mock",
		AuthRef:     "provider/prov_1/auth",
		Status:      "active",
	}); err != nil {
		t.Fatalf("SaveProvider failed: %v", err)
	}

	entry, err := store.BeginIntent(ctx, core.JournalIntentInput{
		ID:             "jr_1",
		CorrelationTag: "pb_tag_1",
		ProviderID:     "prov_1",
		Operation:      "hosted_proxy.create",
		ResourceKind:   "hosted_proxy",
		ParamsHash:     "abc123",
	})
	if err != nil || entry.State != core.JournalIntent {
		t.Fatalf("BeginIntent failed: %+v, err=%v", entry, err)
	}

	pending, err := store.ListPendingReconciliation(ctx, "prov_1")
	if err != nil || len(pending) != 1 {
		t.Fatalf("expected 1 pending entry, got %d, err=%v", len(pending), err)
	}

	if err := store.MarkSent(ctx, "jr_1"); err != nil {
		t.Fatalf("MarkSent failed: %v", err)
	}
	if err := store.MarkConfirmed(ctx, "jr_1", "ext-123", true); err != nil {
		t.Fatalf("MarkConfirmed failed: %v", err)
	}

	got, err := store.FindByCorrelationTag(ctx, "prov_1", "pb_tag_1")
	if err != nil || got == nil {
		t.Fatalf("FindByCorrelationTag failed: %v", err)
	}
	if got.State != core.JournalReconciled || got.ExternalID != "ext-123" || got.AttemptCount != 1 {
		t.Fatalf("unexpected journal state after reconciliation: %+v", got)
	}

	// Terminal state cannot transition back to failed.
	if err := store.MarkFailed(ctx, "jr_1", "ERR", "nope"); err == nil {
		t.Fatal("expected MarkFailed on reconciled entry to fail")
	}

	// Verify FK enforcement rejects unknown provider_id.
	if err := store.SaveProxy(ctx, core.ProxyRecord{
		ID:             "px_orphan",
		ProviderID:     "missing_provider",
		Track:          provider.TrackHostedProxy,
		CorrelationTag: "tag_x",
		Protocol:       provider.ProtocolHTTPS,
		Status:         "provisioning",
	}); err == nil {
		t.Fatal("expected foreign key violation on missing provider")
	}
}

func TestApprovalsSingleUseTTLAndParamsHash(t *testing.T) {
	store, ctx := openTestStore(t)

	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	eng := policy.NewEngine(store, 5*time.Minute)
	eng.WithClock(func() time.Time { return now })

	hashA := core.ComputeParamsHash("proxy.delete", contracts.ScopeDestructive, "px_1", map[string]string{"proxy_id": "px_1"})
	hashB := core.ComputeParamsHash("proxy.delete", contracts.ScopeDestructive, "px_1", map[string]string{"proxy_id": "px_2"})

	dec, err := eng.Evaluate(ctx, core.PolicyRequest{
		Actor:       "mcp:agent",
		Command:     "proxybridge proxy delete",
		Action:      "proxy.delete",
		Scope:       contracts.ScopeDestructive,
		TargetID:    "px_1",
		ParamsHash:  hashA,
		Interactive: true,
	})
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	if dec.Outcome != core.DecisionRequireApproval || dec.ApprovalID == "" {
		t.Fatalf("expected require_approval, got %+v", dec)
	}

	// Self-approval by requesting mcp agent must fail.
	if err := eng.Approve(ctx, dec.ApprovalID, "mcp:agent", "self"); err == nil {
		t.Fatal("expected self-approval by mcp agent to be denied")
	}

	// Out-of-band human approval succeeds.
	if err := eng.Approve(ctx, dec.ApprovalID, "human:tty", "ok"); err != nil {
		t.Fatalf("Approve failed: %v", err)
	}

	// Mismatched params_hash must be denied.
	decMismatch, err := eng.Evaluate(ctx, core.PolicyRequest{
		Actor:      "mcp:agent",
		Command:    "proxybridge proxy delete",
		Action:     "proxy.delete",
		Scope:      contracts.ScopeDestructive,
		TargetID:   "px_1",
		ParamsHash: hashB,
		ApprovalID: dec.ApprovalID,
	})
	if err != nil || decMismatch.Outcome != core.DecisionDeny {
		t.Fatalf("expected deny on params_hash mismatch, got %+v, err=%v", decMismatch, err)
	}

	// Valid consumption succeeds once, replay fails.
	if err := eng.ConsumeApproval(ctx, dec.ApprovalID, hashA); err != nil {
		t.Fatalf("first ConsumeApproval failed: %v", err)
	}
	if err := eng.ConsumeApproval(ctx, dec.ApprovalID, hashA); err == nil {
		t.Fatal("expected second ConsumeApproval (replay) to fail")
	}

	// TTL expiry check.
	dec2, err := eng.Evaluate(ctx, core.PolicyRequest{
		Actor:      "cli:local",
		Command:    "proxybridge proxy delete",
		Action:     "proxy.delete",
		Scope:      contracts.ScopeDestructive,
		TargetID:   "px_2",
		ParamsHash: hashB,
	})
	if err != nil {
		t.Fatalf("second Evaluate failed: %v", err)
	}
	if err := eng.Approve(ctx, dec2.ApprovalID, "human:tty", "ok"); err != nil {
		t.Fatalf("Approve 2 failed: %v", err)
	}
	now = now.Add(6 * time.Minute)
	decExpired, err := eng.Evaluate(ctx, core.PolicyRequest{
		Actor:      "cli:local",
		Command:    "proxybridge proxy delete",
		Action:     "proxy.delete",
		Scope:      contracts.ScopeDestructive,
		TargetID:   "px_2",
		ParamsHash: hashB,
		ApprovalID: dec2.ApprovalID,
	})
	if err != nil || decExpired.Outcome != core.DecisionDeny {
		t.Fatalf("expected expired approval to be denied, got %+v, err=%v", decExpired, err)
	}
}

func TestAuditLogAppendOnlyTriggersAndTamperDetection(t *testing.T) {
	store, ctx := openTestStore(t)
	aud := audit.NewLogger(store)

	baseTime := time.Date(2026, 12, 8, 11, 0, 0, 0, time.UTC)
	r1, err := aud.Append(ctx, core.AuditEvent{
		EventID:     "evt_1",
		Timestamp:   baseTime,
		Actor:       "cli:local",
		Command:     "proxybridge status",
		Scope:       contracts.ScopeRead,
		Action:      "status.read",
		Outcome:     "success",
		DetailsJSON: `{"ok":true}`,
	})
	if err != nil || r1.Seq != 1 || r1.PrevHash != audit.GenesisPrevHash {
		t.Fatalf("Append 1 failed: %+v, err=%v", r1, err)
	}

	r2, err := aud.Append(ctx, core.AuditEvent{
		EventID:     "evt_2",
		Timestamp:   baseTime.Add(time.Second),
		Actor:       "cli:local",
		Command:     "proxybridge proxy create",
		Scope:       contracts.ScopeWrite,
		Action:      "proxy.create",
		TargetID:    "px_1",
		Outcome:     "success",
		DetailsJSON: `{"protocol":"https"}`,
	})
	if err != nil || r2.Seq != 2 || r2.PrevHash != r1.EntryHash {
		t.Fatalf("Append 2 failed: %+v, err=%v", r2, err)
	}

	ver, err := aud.VerifyChain(ctx)
	if err != nil || !ver.Valid || ver.CheckedCount != 2 || ver.LastSeq != 2 {
		t.Fatalf("expected valid 2-entry chain, got %+v, err=%v", ver, err)
	}

	// Verify append-only triggers reject UPDATE and DELETE.
	if _, err := store.DB().ExecContext(ctx, `UPDATE audit_log SET outcome='denied' WHERE seq=1`); err == nil {
		t.Fatal("expected UPDATE trigger on audit_log to fail")
	}
	if _, err := store.DB().ExecContext(ctx, `DELETE FROM audit_log WHERE seq=2`); err == nil {
		t.Fatal("expected DELETE trigger on audit_log to fail")
	}

	// Simulate an attacker with offline SQLite file access dropping the trigger and tampering row 1.
	if _, err := store.DB().ExecContext(ctx, `DROP TRIGGER trg_audit_log_no_update;`); err != nil {
		t.Fatalf("drop trigger failed: %v", err)
	}
	if _, err := store.DB().ExecContext(ctx, `UPDATE audit_log SET outcome='denied' WHERE seq=1`); err != nil {
		t.Fatalf("tamper update failed: %v", err)
	}

	tampered, err := aud.VerifyChain(ctx)
	if err != nil {
		t.Fatalf("VerifyChain returned error: %v", err)
	}
	if tampered.Valid || tampered.BrokenAtSeq == nil || *tampered.BrokenAtSeq != 1 {
		t.Fatalf("expected tamper detection at seq 1, got %+v", tampered)
	}
}
