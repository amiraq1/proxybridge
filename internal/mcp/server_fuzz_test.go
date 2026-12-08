package mcp_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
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

func FuzzMCPServerInput(f *testing.F) {
	seeds := []string{
		"",
		"{bad-json",
		"null",
		"123",
		`{"jsonrpc":"1.0","id":1,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":{"nested":true},"method":"ping"}`,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","clientInfo":{"name":"fuzz"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"initialize","params":123}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"proxy.list","arguments":{"unknown":1}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"approval.approve","arguments":{"approval_id":"apr_1"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"proxy.create","arguments":{"provider_id":"prov_missing"},"extra":true}}`,
		`{"jsonrpc":"2.0","id":"str-id","method":"unknown/method"}`,
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}

	ctx := context.Background()
	tmpDir := f.TempDir()
	vault := secrets.NewVaultStore(filepath.Join(tmpDir, "fuzz_vault.enc"))
	if err := vault.Init(ctx, []byte("fuzz-vault-pass")); err != nil {
		f.Fatalf("vault Init: %v", err)
	}

	newServer := func() (*mcp.Server, func()) {
		store, err := storage.OpenSQLite(ctx, ":memory:")
		if err != nil {
			f.Fatalf("OpenSQLite: %v", err)
		}
		pol := policy.NewEngine(store, 10*time.Minute)
		aud := audit.NewLogger(store)
		svc := core.NewService(store, store, pol, aud, vault, policy.NewProviderSanitizer())
		svc.RegisterProviderAdapter(mock.NewMockProvider())
		sessions := proxy.NewSessionManager(proxy.ForwarderOptions{AllowLoopbackForTest: true})
		srv := mcp.NewServer(svc, sessions, mcp.ServerConfig{
			ClientName:           "fuzz-client",
			ClientNameExplicit:   true,
			AllowLoopbackForTest: true,
		})
		return srv, func() {
			sessions.CloseAll()
			_ = store.Close()
		}
	}

	srv, cleanup := newServer()
	defer cleanup()
	var iter int

	f.Fuzz(func(t *testing.T, data []byte) {
		iter++
		if iter%256 == 0 {
			cleanup()
			srv, cleanup = newServer()
		}

		// Bound single-run payload size safely while keeping malformed multi-line and weird framing intact.
		if len(data) > 64*1024 {
			data = data[:64*1024]
		}

		var stdout, stderr bytes.Buffer
		_ = srv.Serve(ctx, bytes.NewReader(data), &stdout, &stderr)

		sc := bufio.NewScanner(&stdout)
		sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
		for sc.Scan() {
			line := sc.Bytes()
			var msg map[string]any
			if err := json.Unmarshal(line, &msg); err != nil {
				t.Fatalf("stdout line is invalid JSON: %v (line=%q)", err, string(line))
			}
			if ver, _ := msg["jsonrpc"].(string); ver != "2.0" {
				t.Fatalf("missing/invalid jsonrpc version on stdout: %v", msg)
			}
			if _, hasID := msg["id"]; !hasID {
				t.Fatalf("response frame missing id: %v", msg)
			}
			_, hasResult := msg["result"]
			rawErr, hasError := msg["error"]
			if hasResult == hasError {
				t.Fatalf("JSON-RPC frame must have XOR result/error: %v", msg)
			}
			if hasError {
				errObj, ok := rawErr.(map[string]any)
				if !ok {
					t.Fatalf("JSON-RPC error must be object: %v", msg)
				}
				if _, ok := errObj["code"].(float64); !ok {
					t.Fatalf("JSON-RPC error missing numeric code: %v", msg)
				}
				if _, ok := errObj["message"].(string); !ok {
					t.Fatalf("JSON-RPC error missing string message: %v", msg)
				}
			}
		}
		if err := sc.Err(); err != nil {
			t.Fatalf("scanner error on stdout (%s): %v", fmt.Sprintf("%q", stdout.String()), err)
		}
		if strings.Contains(stderr.String(), "\x1b") {
			t.Fatalf("unescaped ANSI control sequence written to stderr: %q", stderr.String())
		}
	})
}
