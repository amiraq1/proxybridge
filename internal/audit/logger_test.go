package audit_test

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"proxybridge/internal/audit"
	"proxybridge/internal/storage"
	"proxybridge/pkg/contracts"
)

func openAuditTestFixture(t *testing.T) (*audit.Logger, *storage.SQLiteStore) {
	t.Helper()
	ctx := context.Background()
	store, err := storage.OpenSQLite(ctx, filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatalf("OpenSQLite failed: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return audit.NewLogger(store), store
}

func TestAuditLoggerEmptyVerifyAndAppendChain(t *testing.T) {
	ctx := context.Background()
	logger, _ := openAuditTestFixture(t)

	emptyRes, err := logger.VerifyChain(ctx)
	if err != nil {
		t.Fatalf("VerifyChain on empty DB failed: %v", err)
	}
	if !emptyRes.Valid || emptyRes.CheckedCount != 0 || emptyRes.LastSeq != 0 {
		t.Fatalf("unexpected empty verify result: %+v", emptyRes)
	}

	ev1, err := logger.Append(ctx, audit.AuditEvent{
		Timestamp:   time.Now().UTC(),
		Actor:       "cli:local",
		Command:     "proxybridge status",
		Scope:       contracts.ScopeRead,
		Action:      "status.read",
		TargetID:    "local",
		Outcome:     "success",
		DetailsJSON: `{"step":1}`,
	})
	if err != nil {
		t.Fatalf("Append 1 failed: %v", err)
	}
	if ev1.Seq != 1 || ev1.PrevHash != audit.GenesisPrevHash {
		t.Fatalf("unexpected genesis audit record: %+v", ev1)
	}

	ev2, err := logger.Append(ctx, audit.AuditEvent{
		Timestamp:   time.Now().UTC(),
		Actor:       "mcp:test-client",
		Command:     "proxybridge mcp serve",
		Scope:       contracts.ScopeWrite,
		Action:      "proxy.create",
		TargetID:    "px_1",
		ApprovalID:  "apr_1",
		Outcome:     "pending_approval",
		DetailsJSON: `{"step":2}`,
	})
	if err != nil {
		t.Fatalf("Append 2 failed: %v", err)
	}
	if ev2.Seq != 2 || ev2.PrevHash != ev1.EntryHash {
		t.Fatalf("unexpected chained audit record: %+v (prev=%s)", ev2, ev1.EntryHash)
	}

	ver, err := logger.VerifyChain(ctx)
	if err != nil {
		t.Fatalf("VerifyChain failed: %v", err)
	}
	if !ver.Valid || ver.CheckedCount != 2 || ver.LastSeq != 2 || ver.LastEntryHash != ev2.EntryHash {
		t.Fatalf("unexpected chain verification result: %+v", ver)
	}

	rows, err := logger.Query(ctx, audit.AuditFilter{SinceSeq: 1, Action: "proxy.create", Limit: 10})
	if err != nil || len(rows) != 1 || rows[0].Seq != 2 {
		t.Fatalf("Query failed: rows=%+v err=%v", rows, err)
	}
}

func TestAuditLoggerValidationAndTamperingDetection(t *testing.T) {
	ctx := context.Background()
	logger, store := openAuditTestFixture(t)

	// Reject malformed inputs before hitting DB.
	badEvents := []audit.AuditEvent{
		{Actor: "", Action: "x", Scope: contracts.ScopeRead, Outcome: "success"},
		{Actor: "cli:local", Action: "x", Scope: contracts.Scope("invalid"), Outcome: "success"},
		{Actor: "cli:local", Action: "x", Scope: contracts.ScopeRead, Outcome: "bad"},
		{Actor: "cli:local", Action: "x", Scope: contracts.ScopeRead, Outcome: "success", DetailsJSON: `{broken`},
	}
	for i, ev := range badEvents {
		if _, err := logger.Append(ctx, ev); err == nil {
			t.Fatalf("case %d: expected validation error", i)
		}
	}

	for i := 0; i < 3; i++ {
		if _, err := logger.Append(ctx, audit.AuditEvent{
			Actor:       "cli:local",
			Command:     "proxybridge test",
			Scope:       contracts.ScopeRead,
			Action:      "proxy.list",
			TargetID:    fmt.Sprintf("px_%d", i),
			Outcome:     "success",
			DetailsJSON: "{}",
		}); err != nil {
			t.Fatalf("Append %d failed: %v", i, err)
		}
	}

	// Simulate an attacker bypassing append-only SQL triggers by dropping the UPDATE trigger
	// and modifying seq=2 without recomputing downstream hashes.
	if _, err := store.DB().ExecContext(ctx, `DROP TRIGGER IF EXISTS trg_audit_log_no_update`); err != nil {
		t.Fatalf("drop trigger failed: %v", err)
	}
	if _, err := store.DB().ExecContext(ctx, `UPDATE audit_log SET details_json = '{"tampered":true}' WHERE seq = 2`); err != nil {
		t.Fatalf("tamper update failed: %v", err)
	}

	ver, err := logger.VerifyChain(ctx)
	if err != nil {
		t.Fatalf("VerifyChain failed: %v", err)
	}
	if ver.Valid || ver.BrokenAtSeq == nil || *ver.BrokenAtSeq != 2 {
		t.Fatalf("expected broken chain at seq 2, got %+v", ver)
	}
}

func TestAuditLoggerCorruptTimestampFailsVerification(t *testing.T) {
	ctx := context.Background()
	logger, store := openAuditTestFixture(t)

	if _, err := logger.Append(ctx, audit.AuditEvent{
		Actor:       "cli:local",
		Command:     "proxybridge status",
		Scope:       contracts.ScopeRead,
		Action:      "status.read",
		Outcome:     "success",
		DetailsJSON: "{}",
	}); err != nil {
		t.Fatalf("Append failed: %v", err)
	}

	if _, err := store.DB().ExecContext(ctx, `DROP TRIGGER IF EXISTS trg_audit_log_no_update`); err != nil {
		t.Fatalf("drop trigger failed: %v", err)
	}
	if _, err := store.DB().ExecContext(ctx, `UPDATE audit_log SET timestamp = 'not-a-timestamp' WHERE seq = 1`); err != nil {
		t.Fatalf("corrupt timestamp failed: %v", err)
	}

	if _, err := logger.VerifyChain(ctx); err == nil {
		t.Fatal("expected VerifyChain to fail on corrupt audit timestamp instead of silently using epoch")
	}
}

func TestAuditLoggerConcurrentAppends(t *testing.T) {
	ctx := context.Background()
	logger, _ := openAuditTestFixture(t)

	const workers = 6
	const perWorker = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers*perWorker)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				_, err := logger.Append(ctx, audit.AuditEvent{
					Actor:       "cli:local",
					Command:     "proxybridge concurrent",
					Scope:       contracts.ScopeRead,
					Action:      "proxy.list",
					TargetID:    fmt.Sprintf("w%d_%d", workerID, i),
					Outcome:     "success",
					DetailsJSON: "{}",
				})
				if err != nil {
					errs <- err
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatalf("concurrent audit append failed: %v", err)
	}

	ver, err := logger.VerifyChain(ctx)
	if err != nil {
		t.Fatalf("VerifyChain failed: %v", err)
	}
	if !ver.Valid || ver.CheckedCount != workers*perWorker || ver.LastSeq != workers*perWorker {
		t.Fatalf("expected valid %d-entry chain after concurrent appends, got %+v", workers*perWorker, ver)
	}
}
