package mcp_test

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"proxybridge/internal/audit"
	"proxybridge/internal/core"
	"proxybridge/internal/mcp"
	"proxybridge/internal/policy"
	"proxybridge/internal/providers/mock"
	"proxybridge/internal/proxy"
	"proxybridge/internal/secrets"
	"proxybridge/internal/storage"
)

func BenchmarkMCPServeRoundTrip(b *testing.B) {
	ctx := context.Background()
	dir := b.TempDir()
	store, err := storage.OpenSQLite(ctx, filepath.Join(dir, "mcp_bench.db"))
	if err != nil {
		b.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	vault := secrets.NewVaultStore(filepath.Join(dir, "mcp_bench.enc"))
	if err := vault.Init(ctx, []byte("bench-pass")); err != nil {
		b.Fatalf("vault Init: %v", err)
	}

	pol := policy.NewEngine(store, 10*time.Minute)
	aud := audit.NewLogger(store)
	svc := core.NewService(store, store, pol, aud, vault, policy.NewProviderSanitizer())
	svc.RegisterProviderAdapter(mock.NewMockProvider())

	req := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","clientInfo":{"name":"bench","version":"1.0"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"proxy.list","arguments":{}}}`,
	}, "\n") + "\n"

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sessions := proxy.NewSessionManager(proxy.ForwarderOptions{AllowLoopbackForTest: true})
		srv := mcp.NewServer(svc, sessions, mcp.ServerConfig{
			ClientName:           "bench",
			ClientNameExplicit:   true,
			AllowLoopbackForTest: true,
		})
		var stdout, stderr bytes.Buffer
		if err := srv.Serve(ctx, strings.NewReader(req), &stdout, &stderr); err != nil {
			b.Fatalf("Serve: %v", err)
		}
	}
}
