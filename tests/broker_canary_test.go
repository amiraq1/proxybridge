package tests_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"proxybridge/internal/audit"
	"proxybridge/internal/core"
	"proxybridge/internal/policy"
	"proxybridge/internal/providers/urnetwork"
	"proxybridge/internal/proxy"
	"proxybridge/internal/secrets"
	"proxybridge/internal/storage"
	"proxybridge/pkg/contracts"
)

func TestM2EndToEndCredentialBrokerAndCLICanary(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "m2.db")
	vaultPath := filepath.Join(dir, "m2_vault.enc")

	canaryAPIKey := "urn_X8qL3mP9vK2wN7zR4cT6jB"
	canaryProxyPass := "P7vK3mQ9xL2zR8wN4cT6bY1"
	canaryVaultPass := "V4nJ9pX2cM7qW5eR8tY3kZ"

	// Simulated upstream proxy & target exit-IP server.
	ipSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("198.51.100.77"))
	}))
	defer ipSrv.Close()

	upstreamProxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("urproxy:"+canaryProxyPass))
		if r.Header.Get("Proxy-Authorization") != wantAuth {
			http.Error(w, "proxy auth required", http.StatusProxyAuthRequired)
			return
		}
		resp, err := http.Get(r.URL.String())
		if err != nil {
			http.Error(w, "bad gateway", http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		_, _ = w.Write(buf.Bytes())
	}))
	defer upstreamProxySrv.Close()

	// Simulated URnetwork API server.
	var createdCount atomic.Int32
	var deleted atomic.Bool
	var lastTag atomic.Value
	urAPISrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+canaryAPIKey {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/network/proxies":
			if createdCount.Load() == 0 || deleted.Load() {
				_, _ = w.Write([]byte(`{"clients":[],"plan":{"pro":false,"pro_features_enforced":true}}`))
				return
			}
			tag, _ := lastTag.Load().(string)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"clients": []map[string]any{
					{
						"client_id":   "00000000-0000-0000-0000-000000000101",
						"device_name": tag,
						"description": tag,
					},
				},
				"plan": map[string]any{"pro": false, "pro_features_enforced": true},
			})
		case "/network/clients":
			if createdCount.Load() == 0 || deleted.Load() {
				_, _ = w.Write([]byte(`{"clients":[]}`))
				return
			}
			tag, _ := lastTag.Load().(string)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"clients": []map[string]any{
					{
						"client_id":   "00000000-0000-0000-0000-000000000101",
						"device_name": tag,
						"description": tag,
					},
				},
			})
		case "/account/api-keys":
			_, _ = w.Write([]byte(`{"api_keys":[{"id":"00000000-0000-0000-0000-000000000102","name":"main-key"}]}`))
		case "/network/auth-client":
			createdCount.Add(1)
			var req urnetwork.AuthClientRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			lastTag.Store(req.DeviceName)
			proxyWithCred := strings.Replace(upstreamProxySrv.URL, "http://", "http://urproxy:"+canaryProxyPass+"@", 1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"client_id": "00000000-0000-0000-0000-000000000101",
				"proxy_config_result": map[string]any{
					"client_id":       "00000000-0000-0000-0000-000000000101",
					"https_proxy_url": proxyWithCred,
				},
			})
		case "/network/remove-clients":
			deleted.Store(true)
			_, _ = w.Write([]byte(`{}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer urAPISrv.Close()

	// Build CLI binary once into temp path to exercise real CLI subprocess + --passphrase-fd + --token-stdin!
	requireUnixPassFD(t)
	binPath := filepath.Join(dir, testBinaryName("proxybridge-test"))
	buildCmd := exec.Command("go", "build", "-o", binPath, "./cmd/proxybridge")
	buildCmd.Dir = ".."
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build test binary failed: %v\n%s", err, string(out))
	}

	var allSurface strings.Builder
	runCLI := func(stdinText string, args ...string) (int, string, string) {
		rPipe, wPipe, err := os.Pipe()
		if err != nil {
			t.Fatalf("os.Pipe: %v", err)
		}
		_, _ = wPipe.WriteString(canaryVaultPass + "\n")
		_ = wPipe.Close()

		fullArgs := append([]string{"--db", dbPath, "--vault", vaultPath, "--base-url", urAPISrv.URL, "--passphrase-fd", "3"}, args...)
		cmd := exec.Command(binPath, fullArgs...)
		cmd.ExtraFiles = []*os.File{rPipe}
		if stdinText != "" {
			cmd.Stdin = strings.NewReader(stdinText)
		}
		var outBuf, errBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &errBuf
		err = cmd.Run()
		_ = rPipe.Close()

		code := 0
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else {
				t.Fatalf("exec CLI error: %v", err)
			}
		}
		allSurface.WriteString(outBuf.String())
		allSurface.WriteString(errBuf.String())
		return code, outBuf.String(), errBuf.String()
	}

	runCLIStdin := func(stdinText string) func(...string) (int, string, string) {
		return func(args ...string) (int, string, string) { return runCLI(stdinText, args...) }
	}

	// 1. provider add urnetwork --name my-ur --token-stdin --json (approved out-of-band)
	code, out, errStr := runWithApproval(t, "provider add", runCLIStdin(canaryAPIKey+"\n"), "provider", "add", "urnetwork", "--name", "my-ur", "--token-stdin", "--json")
	if code != 0 {
		t.Fatalf("provider add failed (code=%d): out=%s err=%s", code, out, errStr)
	}
	var addEnv struct {
		SchemaVersion string                    `json:"schema_version"`
		OK            bool                      `json:"ok"`
		Data          contracts.ProviderSummary `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &addEnv); err != nil || !addEnv.OK || addEnv.SchemaVersion != contracts.SchemaVersion {
		t.Fatalf("unexpected provider add envelope: err=%v out=%s", err, out)
	}
	provID := addEnv.Data.ID

	// 2. provider status --id <provID> --json
	code, out, errStr = runCLI("", "provider", "status", "--id", provID, "--json")
	if code != 0 {
		t.Fatalf("provider status failed (code=%d): out=%s err=%s", code, out, errStr)
	}

	// 3. proxy create socks5 on Free plan must exit 5 (ErrUnsupported)
	code, out, _ = runWithApproval(t, "proxy create socks5", runCLIStdin(""), "proxy", "create", "--provider", provID, "--type", "socks5", "--name", "blocked-socks", "--json")
	if code != int(contracts.ExitUnsupported) {
		t.Fatalf("expected exit 5 for socks5 on Free plan, got %d (out=%s)", code, out)
	}

	// 4. proxy create https --json
	code, out, errStr = runWithApproval(t, "proxy create https", runCLIStdin(""), "proxy", "create", "--provider", provID, "--type", "https", "--name", "node-https", "--json")
	if code != 0 {
		t.Fatalf("proxy create failed (code=%d): out=%s err=%s", code, out, errStr)
	}
	var createEnv struct {
		OK   bool                   `json:"ok"`
		Data contracts.ProxySummary `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &createEnv); err != nil || !createEnv.OK {
		t.Fatalf("unexpected proxy create envelope: err=%v out=%s", err, out)
	}
	proxyID := createEnv.Data.ProxyID

	// 5. proxy list --json
	code, out, errStr = runCLI("", "proxy", "list", "--json")
	if code != 0 {
		t.Fatalf("proxy list failed (code=%d): out=%s err=%s", code, out, errStr)
	}

	// 6. Test proxy connectivity + exec via core + loopback test broker (ensuring upstream secrets never leak).
	store, err := storage.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	vault := secrets.NewVaultStore(vaultPath)
	if err := vault.Unlock(ctx, []byte(canaryVaultPass)); err != nil {
		t.Fatalf("vault Unlock: %v", err)
	}
	svc := core.NewService(store, store, policy.NewEngine(store, 0), audit.NewLogger(store), vault, policy.NewProviderSanitizer())
	svc.RegisterProviderAdapter(urnetwork.NewClient(urnetwork.WithBaseURL(urAPISrv.URL)))
	testBroker := proxy.NewBroker(proxy.ForwarderOptions{AllowLoopbackForTest: true})

	testRes, err := svc.TestProxy(ctx, proxyID, ipSrv.URL, testBroker)
	if err != nil || !testRes.Reachable || testRes.ExitIP != "198.51.100.77" {
		t.Fatalf("TestProxy failed: res=%+v err=%v", testRes, err)
	}
	resJSON, _ := json.Marshal(testRes)
	allSurface.Write(resJSON)

	var execOut, execErr bytes.Buffer
	childCode, _, err := svc.ExecWithProxy(ctx, core.ExecInput{
		Actor:       "cli:local",
		Interactive: true,
		ProxyID:     proxyID,
		CommandName: "sh",
		Args:        []string{"-c", "env"},
		Stdout:      &execOut,
		Stderr:      &execErr,
	}, testBroker)
	if err != nil || childCode != 0 {
		t.Fatalf("ExecWithProxy failed: code=%d err=%v stderr=%s", childCode, err, execErr.String())
	}
	allSurface.WriteString(execOut.String())
	allSurface.WriteString(execErr.String())
	_ = store.Close()

	// 7. Destructive proxy delete without approval -> exit 3 (pending_approval), then approval list + approve + delete!
	code, out, _ = runCLI("", "proxy", "delete", "--id", proxyID, "--actor", "mcp:agent", "--json")
	if code != int(contracts.ExitPolicyOrApproval) {
		t.Fatalf("expected exit 3 on unapproved proxy delete, got %d (out=%s)", code, out)
	}
	var pendingEnv contracts.ResponseEnvelope
	if err := json.Unmarshal([]byte(out), &pendingEnv); err != nil || pendingEnv.Approval == nil || pendingEnv.Approval.ApprovalID == "" {
		t.Fatalf("expected pending_approval payload, got err=%v out=%s", err, out)
	}
	approvalID := pendingEnv.Approval.ApprovalID

	code, out, errStr = runCLI("", "approval", "list", "--status", "pending", "--json")
	if code != 0 || !strings.Contains(out, approvalID) {
		t.Fatalf("approval list missing %s (code=%d): out=%s err=%s", approvalID, code, out, errStr)
	}

	code, out, errStr = runCLI("", "approval", "approve", "--id", approvalID, "--note", "human verified", "--json")
	if code != 0 {
		t.Fatalf("approval approve failed (code=%d): out=%s err=%s", code, out, errStr)
	}

	code, out, errStr = runCLI("", "proxy", "delete", "--id", proxyID, "--approval-id", approvalID, "--actor", "mcp:agent", "--json")
	if code != 0 {
		t.Fatalf("approved proxy delete failed (code=%d): out=%s err=%s", code, out, errStr)
	}

	// 8. Check audit verify + inspect non-vault SQLite tables.
	code, out, errStr = runCLI("", "audit", "verify", "--json")
	if code != 0 {
		t.Fatalf("audit verify failed (code=%d): out=%s err=%s", code, out, errStr)
	}

	inspectStore, err := storage.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("reopen sqlite: %v", err)
	}
	defer func() { _ = inspectStore.Close() }()
	for _, q := range []string{
		`SELECT id || '|' || display_name || '|' || auth_ref || '|' || capabilities_json FROM providers`,
		`SELECT id || '|' || COALESCE(external_id,'') || '|' || correlation_tag || '|' || label || '|' || COALESCE(cred_ref,'') || '|' || metadata_json FROM proxies`,
		`SELECT id || '|' || correlation_tag || '|' || last_error_msg FROM operation_journal`,
		`SELECT approval_id || '|' || target_ref || '|' || decision_note FROM approvals`,
		`SELECT event_id || '|' || actor || '|' || command || '|' || target_id || '|' || details_json FROM audit_log`,
	} {
		rows, qErr := inspectStore.DB().QueryContext(ctx, q)
		if qErr != nil {
			t.Fatalf("query %q failed: %v", q, qErr)
		}
		for rows.Next() {
			var s string
			_ = rows.Scan(&s)
			allSurface.WriteString(s)
		}
		_ = rows.Close()
	}

	haystack := allSurface.String()
	for _, secret := range []string{canaryAPIKey, canaryProxyPass, canaryVaultPass} {
		variants := []string{
			secret,
			url.QueryEscape(secret),
			base64.StdEncoding.EncodeToString([]byte(secret)),
		}
		for i := 0; i+8 <= len(secret); i++ {
			variants = append(variants, secret[i:i+8])
		}
		for _, v := range variants {
			if strings.Contains(haystack, v) {
				t.Fatalf("CANARY SECRET FRAGMENT %q LEAKED in CLI output, child env, or SQLite!", v)
			}
		}
	}
}
