package mcp_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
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

func TestMCPProtocolHandshakeToolsListAndForbiddenTools(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	store, err := storage.OpenSQLite(ctx, filepath.Join(dir, "mcp.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	vault := secrets.NewVaultStore(filepath.Join(dir, "mcp.enc"))
	_ = vault.Init(ctx, []byte("mcp-unit-pass"))

	pol := policy.NewEngine(store, 10*time.Minute)
	aud := audit.NewLogger(store)
	svc := core.NewService(store, store, pol, aud, vault, policy.NewProviderSanitizer())
	svc.RegisterProviderAdapter(mock.NewMockProvider())

	sessions := proxy.NewSessionManager(proxy.ForwarderOptions{AllowLoopbackForTest: true})
	srv := mcp.NewServer(svc, sessions, mcp.ServerConfig{
		ClientName:           "test-agent",
		ClientNameExplicit:   true,
		AllowLoopbackForTest: true,
	})

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","clientInfo":{"name":"claude-code","version":"1.0"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"approval.approve","arguments":{"approval_id":"apr_123"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"proxy.list","arguments":{}}}`,
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	if err := srv.Serve(ctx, strings.NewReader(input), &stdout, &stderr); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}

	// Verify stdout contains strictly 5 JSON-RPC responses (notification emitted nothing).
	var responses []map[string]any
	sc := bufio.NewScanner(&stdout)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("non-JSON line on stdout: %q (%v)", sc.Text(), err)
		}
		responses = append(responses, m)
	}
	if len(responses) != 5 {
		t.Fatalf("expected 5 JSON-RPC responses, got %d (stdout=%s)", len(responses), stdout.String())
	}

	// Check tools/list forbids approval.approve, vault, profile.export
	toolsText, _ := json.Marshal(responses[2]["result"])
	for _, forbidden := range []string{"approval.approve", "vault.", "profile.export"} {
		if strings.Contains(string(toolsText), forbidden) {
			t.Fatalf("forbidden tool %q exposed in tools/list!", forbidden)
		}
	}

	// Check approval.approve invocation was refused with isError=true
	approveRes, _ := responses[3]["result"].(map[string]any)
	if isErr, _ := approveRes["isError"].(bool); !isErr {
		t.Fatalf("expected isError=true for forbidden approval.approve call: %+v", approveRes)
	}

	// Verify audit_log attributed MCP calls to "mcp:test-agent"
	records, err := aud.Query(ctx, audit.AuditFilter{})
	if err != nil || len(records) < 2 {
		t.Fatalf("expected audit records for MCP calls, got %d, err=%v", len(records), err)
	}
	for _, r := range records {
		if r.Actor != "mcp:test-agent" {
			t.Fatalf("expected actor mcp:test-agent, got %q", r.Actor)
		}
	}
}
