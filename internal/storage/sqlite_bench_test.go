package storage_test

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"proxybridge/internal/audit"
	"proxybridge/internal/core"
	"proxybridge/internal/storage"
	"proxybridge/pkg/contracts"
	"proxybridge/pkg/provider"
)

func BenchmarkSQLiteWriteReadAndAudit(b *testing.B) {
	ctx := context.Background()
	store, err := storage.OpenSQLite(ctx, filepath.Join(b.TempDir(), "bench.db"))
	if err != nil {
		b.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	if err := store.SaveProvider(ctx, core.ProviderRecord{
		ID:          "prov_bench",
		Kind:        "mock",
		DisplayName: "Bench",
		AuthRef:     "provider/prov_bench/auth",
		Status:      "active",
	}); err != nil {
		b.Fatalf("SaveProvider: %v", err)
	}

	var pxSeq int64
	b.Run("SaveProxy", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			pxSeq++
			id := fmt.Sprintf("px_%d", pxSeq)
			if err := store.SaveProxy(ctx, core.ProxyRecord{
				ID:             id,
				ProviderID:     "prov_bench",
				Track:          provider.TrackHostedProxy,
				CorrelationTag: fmt.Sprintf("pb_%d", pxSeq),
				Protocol:       provider.ProtocolHTTPS,
				Label:          "bench-node",
				Status:         "active",
			}); err != nil {
				b.Fatalf("SaveProxy: %v", err)
			}
		}
	})

	b.Run("ListProxies", func(b *testing.B) {
		listStore, err := storage.OpenSQLite(ctx, filepath.Join(b.TempDir(), "list.db"))
		if err != nil {
			b.Fatalf("OpenSQLite: %v", err)
		}
		defer func() { _ = listStore.Close() }()
		_ = listStore.SaveProvider(ctx, core.ProviderRecord{
			ID: "prov_bench", Kind: "mock", DisplayName: "Bench", AuthRef: "provider/prov_bench/auth", Status: "active",
		})
		for i := 0; i < 50; i++ {
			_ = listStore.SaveProxy(ctx, core.ProxyRecord{
				ID: fmt.Sprintf("px_%d", i), ProviderID: "prov_bench", Track: provider.TrackHostedProxy,
				CorrelationTag: fmt.Sprintf("pb_%d", i), Protocol: provider.ProtocolHTTPS, Label: "bench-node", Status: "active",
			})
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, err := listStore.ListProxies(ctx, "prov_bench"); err != nil {
				b.Fatalf("ListProxies: %v", err)
			}
		}
	})

	aud := audit.NewLogger(store)
	var evtSeq int64
	b.Run("AuditAppend", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			evtSeq++
			if _, err := aud.Append(ctx, core.AuditEvent{
				EventID:     fmt.Sprintf("evt_%d", evtSeq),
				Timestamp:   time.Now().UTC(),
				Actor:       "cli:local",
				Command:     "proxybridge status",
				Scope:       contracts.ScopeRead,
				Action:      "status.read",
				Outcome:     "success",
				DetailsJSON: `{"ok":true}`,
			}); err != nil {
				b.Fatalf("AuditAppend: %v", err)
			}
		}
	})

	b.Run("AuditVerifyChain100", func(b *testing.B) {
		verifyStore, err := storage.OpenSQLite(ctx, filepath.Join(b.TempDir(), "verify.db"))
		if err != nil {
			b.Fatalf("OpenSQLite: %v", err)
		}
		defer func() { _ = verifyStore.Close() }()
		vAud := audit.NewLogger(verifyStore)
		ts := time.Now().UTC()
		for i := 0; i < 100; i++ {
			if _, err := vAud.Append(ctx, core.AuditEvent{
				EventID: fmt.Sprintf("evtv_%d", i), Timestamp: ts, Actor: "cli:local",
				Command: "proxybridge status", Scope: contracts.ScopeRead, Action: "status.read", Outcome: "success", DetailsJSON: `{"ok":true}`,
			}); err != nil {
				b.Fatalf("seed Append: %v", err)
			}
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			res, err := vAud.VerifyChain(ctx)
			if err != nil || !res.Valid {
				b.Fatalf("VerifyChain: %+v err=%v", res, err)
			}
		}
	})
}
