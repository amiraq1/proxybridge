package tests_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"proxybridge/internal/storage"
	"proxybridge/pkg/contracts"
)

type mcpRPCClient struct {
	t      *testing.T
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	reader *bufio.Reader
	stderr *bytes.Buffer
	rPipe  *os.File
	nextID int
	closed bool
	rawOut strings.Builder
}

func startMCPSubprocess(t *testing.T, binPath, dbPath, vaultPath, vaultPass, baseURL, clientName string) *mcpRPCClient {
	t.Helper()
	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	_, _ = wPipe.WriteString(vaultPass + "\n")
	_ = wPipe.Close()

	cmd := exec.Command(
		binPath,
		"--db", dbPath,
		"--vault", vaultPath,
		"--base-url", baseURL,
		"--passphrase-fd", "3",
		"mcp", "serve",
		"--client-name", clientName,
	)
	cmd.ExtraFiles = []*os.File{rPipe}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf

	if err := cmd.Start(); err != nil {
		t.Fatalf("start mcp serve: %v", err)
	}
	_ = rPipe.Close()

	return &mcpRPCClient{
		t:      t,
		cmd:    cmd,
		stdin:  stdin,
		reader: bufio.NewReader(stdout),
		stderr: &errBuf,
		rPipe:  rPipe,
	}
}

func (c *mcpRPCClient) call(method string, params any) map[string]any {
	c.t.Helper()
	c.nextID++
	req := map[string]any{
		"jsonrpc": "2.0",
		"id":      c.nextID,
		"method":  method,
	}
	if params != nil {
		req["params"] = params
	}
	b, err := json.Marshal(req)
	if err != nil {
		c.t.Fatalf("marshal rpc request: %v", err)
	}
	if _, err := c.stdin.Write(append(b, '\n')); err != nil {
		c.t.Fatalf("write rpc request: %v", err)
	}

	line, err := c.reader.ReadString('\n')
	if err != nil {
		c.t.Fatalf("read rpc response for %s: %v (stderr=%s)", method, err, c.stderr.String())
	}
	c.rawOut.WriteString(line)

	var resp map[string]any
	if err := json.Unmarshal([]byte(line), &resp); err != nil {
		c.t.Fatalf("invalid JSON-RPC response line %q: %v", line, err)
	}
	return resp
}

func (c *mcpRPCClient) notify(method string, params any) {
	c.t.Helper()
	req := map[string]any{
		"jsonrpc": "2.0",
		"method":  method,
	}
	if params != nil {
		req["params"] = params
	}
	b, _ := json.Marshal(req)
	_, _ = c.stdin.Write(append(b, '\n'))
}

func (c *mcpRPCClient) callTool(name string, args map[string]any) (map[string]any, bool) {
	c.t.Helper()
	resp := c.call("tools/call", map[string]any{
		"name":      name,
		"arguments": args,
	})
	if resp["error"] != nil {
		c.t.Fatalf("unexpected JSON-RPC protocol error for tool %s: %+v", name, resp["error"])
	}
	res, ok := resp["result"].(map[string]any)
	if !ok {
		c.t.Fatalf("missing tool result map: %+v", resp)
	}
	isErr, _ := res["isError"].(bool)
	sc, _ := res["structuredContent"].(map[string]any)
	return sc, isErr
}

func (c *mcpRPCClient) close() {
	if c.closed {
		return
	}
	c.closed = true
	_ = c.stdin.Close()
	_ = c.cmd.Wait()
}

func TestM5MCPServerApprovalsBrokerSessionsAndCanary(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "m5.db")
	vaultPath := filepath.Join(dir, "m5_vault.enc")

	canaryVaultPass := "V9qK2mP7xL4zR8wN3cT6jB"
	canaryAPIKey := "urn_M5kR8vP2qX9wL3nT7cY4"
	canaryProxyPass := "P5zM9xK2vQ7wL4nR8cT3bY"
	canaryErrSecret := "E7tH3jN9mK2vP6qW8xZ4cL"

	// Local target IP echo + probe server
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ip" {
			_, _ = io.WriteString(w, "198.51.100.222")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer targetSrv.Close()

	// Local upstream HTTP proxy validating canaryProxyPass
	upstreamProxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("urmcp:"+canaryProxyPass))
		if r.Header.Get("Proxy-Authorization") != wantAuth {
			http.Error(w, "upstream auth failed", http.StatusProxyAuthRequired)
			return
		}
		resp, err := http.Get(r.URL.String())
		if err != nil {
			http.Error(w, "bad gateway", http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	defer upstreamProxySrv.Close()

	// Local URnetwork API mock supporting create + HTTP200 error + delete
	var returnHTTP200Err atomic.Bool
	var deleted atomic.Bool
	var createdTag atomic.Value
	urAPISrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+canaryAPIKey {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/network/proxies":
			tag, _ := createdTag.Load().(string)
			if tag == "" || deleted.Load() {
				_, _ = w.Write([]byte(`{"clients":[],"plan":{"pro":false,"pro_features_enforced":true}}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"clients": []map[string]any{
					{
						"client_id":   "00000000-0000-0000-0000-000000000501",
						"device_name": tag,
						"description": tag,
					},
				},
				"plan": map[string]any{"pro": false, "pro_features_enforced": true},
			})
		case "/network/clients":
			tag, _ := createdTag.Load().(string)
			if tag == "" || deleted.Load() {
				_, _ = w.Write([]byte(`{"clients":[]}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"clients": []map[string]any{
					{
						"client_id":   "00000000-0000-0000-0000-000000000501",
						"device_name": tag,
						"description": tag,
					},
				},
			})
		case "/account/api-keys":
			_, _ = w.Write([]byte(`{"api_keys":[{"id":"00000000-0000-0000-0000-000000000502","name":"mcp-key"}]}`))
		case "/network/auth-client":
			if returnHTTP200Err.Load() {
				_, _ = w.Write([]byte(`{"error":{"message":"upstream auth failed token=` + canaryErrSecret + ` Bearer ` + canaryErrSecret + `"}}`))
				return
			}
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			if dn, ok := req["device_name"].(string); ok {
				createdTag.Store(dn)
			}
			proxyURL := strings.Replace(upstreamProxySrv.URL, "http://", "http://urmcp:"+canaryProxyPass+"@", 1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"client_id": "00000000-0000-0000-0000-000000000501",
				"proxy_config_result": map[string]any{
					"client_id":       "00000000-0000-0000-0000-000000000501",
					"https_proxy_url": proxyURL,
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

	requireUnixPassFD(t)
	binPath := filepath.Join(dir, testBinaryName("proxybridge-m5-test"))
	buildCmd := exec.Command("go", "build", "-o", binPath, "./cmd/proxybridge")
	buildCmd.Dir = ".."
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, string(out))
	}

	var cliSurface strings.Builder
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
		runErr := cmd.Run()
		_ = rPipe.Close()
		code := 0
		if runErr != nil {
			if ee, ok := runErr.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else {
				t.Fatalf("exec CLI error: %v", runErr)
			}
		}
		cliSurface.WriteString(outBuf.String())
		cliSurface.WriteString(errBuf.String())
		return code, outBuf.String(), errBuf.String()
	}

	runCLIStdin := func(stdinText string) func(...string) (int, string, string) {
		return func(args ...string) (int, string, string) { return runCLI(stdinText, args...) }
	}

	// Onboard URnetwork provider via CLI first (approved out-of-band).
	code, out, errStr := runWithApproval(t, "provider add", runCLIStdin(canaryAPIKey+"\n"), "provider", "add", "urnetwork", "--name", "ur-m5", "--token-stdin", "--json")
	if code != 0 {
		t.Fatalf("provider add failed (code=%d): out=%s err=%s", code, out, errStr)
	}
	var provAddEnv struct {
		Data contracts.ProviderSummary `json:"data"`
	}
	_ = json.Unmarshal([]byte(out), &provAddEnv)
	provID := provAddEnv.Data.ID

	// Start real stdio MCP server subprocess!
	client := startMCPSubprocess(t, binPath, dbPath, vaultPath, canaryVaultPass, urAPISrv.URL, "codex-agent")
	defer client.close()

	// 1. Handshake + tools/list
	initResp := client.call("initialize", map[string]any{
		"protocolVersion": "2024-11-05",
		"clientInfo":      map[string]any{"name": "codex-agent", "version": "1.0"},
	})
	if initResp["error"] != nil {
		t.Fatalf("initialize error: %+v", initResp["error"])
	}
	client.notify("notifications/initialized", map[string]any{})

	listResp := client.call("tools/list", nil)
	listBytes, _ := json.Marshal(listResp)
	if strings.Contains(string(listBytes), "approval.approve") || strings.Contains(string(listBytes), "profile.export") {
		t.Fatalf("forbidden tool exposed in tools/list: %s", string(listBytes))
	}
	if sc, isErr := client.callTool("approval.approve", map[string]any{"approval_id": "apr_fake"}); !isErr {
		t.Fatalf("expected approval.approve call to fail, got %+v", sc)
	}

	// 2. Read tools succeed without approval
	if sc, isErr := client.callTool("provider.list", map[string]any{}); isErr || sc["ok"] != true {
		t.Fatalf("provider.list failed: %+v", sc)
	}
	if sc, isErr := client.callTool("provider.status", map[string]any{"provider_id": provID}); isErr || sc["ok"] != true {
		t.Fatalf("provider.status failed: %+v", sc)
	}

	// 3. proxy.create -> pending_approval -> tamper params rejected -> approve -> succeed once -> replay rejected
	sc, isErr := client.callTool("proxy.create", map[string]any{
		"provider_id": provID,
		"protocol":    "https",
		"label":       "mcp-node-1",
	})
	if !isErr || sc["status"] != "pending_approval" {
		t.Fatalf("expected pending_approval for proxy.create, got isErr=%t sc=%+v", isErr, sc)
	}
	aprMap, _ := sc["approval"].(map[string]any)
	createAprID, _ := aprMap["approval_id"].(string)
	if createAprID == "" {
		t.Fatalf("missing approval_id in %+v", sc)
	}

	// Human approves out-of-band via CLI
	if code, _, errStr := runCLI("", "approval", "approve", "--id", createAprID, "--json"); code != 0 {
		t.Fatalf("CLI approval approve failed: %s", errStr)
	}

	// Tampered parameters must be rejected (params_hash mismatch)
	if scTamper, isErr := client.callTool("proxy.create", map[string]any{
		"provider_id": provID,
		"protocol":    "https",
		"label":       "TAMPERED-LABEL",
		"approval_id": createAprID,
	}); !isErr || scTamper["ok"] != false {
		t.Fatalf("expected params_hash tamper rejection, got %+v", scTamper)
	}

	// Exact matching parameters succeed once
	scCreated, isErr := client.callTool("proxy.create", map[string]any{
		"provider_id": provID,
		"protocol":    "https",
		"label":       "mcp-node-1",
		"approval_id": createAprID,
	})
	if isErr || scCreated["ok"] != true {
		t.Fatalf("approved proxy.create failed: %+v", scCreated)
	}
	pxData, _ := scCreated["data"].(map[string]any)
	proxyID, _ := pxData["proxy_id"].(string)
	if proxyID == "" {
		t.Fatalf("missing proxy_id: %+v", scCreated)
	}

	// Replay with same approval_id must fail (single-use)
	if scReplay, isErr := client.callTool("proxy.create", map[string]any{
		"provider_id": provID,
		"protocol":    "https",
		"label":       "mcp-node-1",
		"approval_id": createAprID,
	}); !isErr {
		t.Fatalf("expected single-use replay rejection, got %+v", scReplay)
	}

	// 4. MCP callers can never enable loopback egress: proxy.test and diag.check must reject it.
	if scTest, isErr := client.callTool("proxy.test", map[string]any{
		"proxy_id":  proxyID,
		"check_url": targetSrv.URL + "/ip",
	}); !isErr {
		t.Fatalf("expected MCP proxy.test to reject a loopback target, got %+v", scTest)
	}
	if scDiag, isErr := client.callTool("diag.check", map[string]any{
		"proxy_id":    proxyID,
		"target_url":  targetSrv.URL + "/probe",
		"ip_endpoint": targetSrv.URL + "/ip",
		"dns_host":    "localhost",
		"samples":     2,
	}); !isErr {
		t.Fatalf("expected MCP diag.check to reject a loopback target, got %+v", scDiag)
	}
	if scHist, isErr := client.callTool("diag.history", map[string]any{"proxy_id": proxyID, "limit": 5}); isErr || scHist["ok"] != true {
		t.Fatalf("MCP diag.history failed: %+v", scHist)
	}

	// 5. broker.session_open -> pending_approval -> approve -> route HTTP request -> close -> refuses connections
	scSessPending, isErr := client.callTool("broker.session_open", map[string]any{
		"proxy_id":    proxyID,
		"ttl_seconds": 30,
	})
	if !isErr || scSessPending["status"] != "pending_approval" {
		t.Fatalf("expected pending_approval for broker.session_open, got %+v", scSessPending)
	}
	sessAprID := scSessPending["approval"].(map[string]any)["approval_id"].(string)
	if code, _, errStr := runCLI("", "approval", "approve", "--id", sessAprID, "--json"); code != 0 {
		t.Fatalf("CLI approve session failed: %s", errStr)
	}

	scSess, isErr := client.callTool("broker.session_open", map[string]any{
		"proxy_id":    proxyID,
		"ttl_seconds": 30,
		"approval_id": sessAprID,
	})
	if isErr || scSess["ok"] != true {
		t.Fatalf("approved broker.session_open failed: %+v", scSess)
	}
	sessData := scSess["data"].(map[string]any)
	sessionID := sessData["session_id"].(string)
	localProxyURLStr := sessData["local_proxy_url"].(string)
	if strings.Contains(localProxyURLStr, canaryProxyPass) || strings.Contains(localProxyURLStr, "urmcp") {
		t.Fatalf("upstream creds leaked into local_proxy_url: %s", localProxyURLStr)
	}

	localProxyURL, err := url.Parse(localProxyURLStr)
	if err != nil {
		t.Fatalf("invalid local_proxy_url: %v", err)
	}
	proxiedClient := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(localProxyURL)},
		Timeout:   3 * time.Second,
	}
	// The MCP-opened forwarder must refuse loopback/private egress (SSRF guard).
	resp, err := proxiedClient.Get(targetSrv.URL + "/ip")
	if err != nil {
		t.Fatalf("HTTP request via MCP broker session failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for loopback egress via MCP session, got %d", resp.StatusCode)
	}

	// Close session explicitly as same MCP client owner (no second approval needed).
	if scClose, isErr := client.callTool("broker.session_close", map[string]any{"session_id": sessionID}); isErr || scClose["ok"] != true {
		t.Fatalf("broker.session_close failed: %+v", scClose)
	}
	// Verify closed forwarder stops accepting connections.
	if respAfter, err := proxiedClient.Get(targetSrv.URL + "/ip"); err == nil {
		_ = respAfter.Body.Close()
		t.Fatal("expected connection refused after broker.session_close")
	}

	// Verify short TTL auto-expiry (ttl_seconds = 1).
	scTTLPend, _ := client.callTool("broker.session_open", map[string]any{
		"proxy_id":    proxyID,
		"ttl_seconds": 1,
	})
	ttlAprID := scTTLPend["approval"].(map[string]any)["approval_id"].(string)
	_, _, _ = runCLI("", "approval", "approve", "--id", ttlAprID, "--json")
	scTTLOpen, isErr := client.callTool("broker.session_open", map[string]any{
		"proxy_id":    proxyID,
		"ttl_seconds": 1,
		"approval_id": ttlAprID,
	})
	if isErr {
		t.Fatalf("TTL session open failed: %+v", scTTLOpen)
	}
	ttlURL, _ := url.Parse(scTTLOpen["data"].(map[string]any)["local_proxy_url"].(string))
	ttlClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(ttlURL)}, Timeout: 2 * time.Second}
	preResp, preErr := ttlClient.Get(targetSrv.URL + "/ip")
	if preErr != nil || preResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected live TTL session to answer with 403 for loopback egress, resp=%+v err=%v", preResp, preErr)
	}
	_ = preResp.Body.Close()
	time.Sleep(1300 * time.Millisecond)
	if respExp, err := ttlClient.Get(targetSrv.URL + "/ip"); err == nil {
		_ = respExp.Body.Close()
		t.Fatal("expected expired TTL session to stop accepting connections")
	}

	// 6. Trigger HTTP 200 error payload containing canaryErrSecret -> assert sanitized & no leak
	returnHTTP200Err.Store(true)
	scErrPend, _ := client.callTool("proxy.create", map[string]any{
		"provider_id": provID,
		"protocol":    "https",
		"label":       "canary-err-node",
	})
	errAprID := scErrPend["approval"].(map[string]any)["approval_id"].(string)
	_, _, _ = runCLI("", "approval", "approve", "--id", errAprID, "--json")
	if scErrCall, isErr := client.callTool("proxy.create", map[string]any{
		"provider_id": provID,
		"protocol":    "https",
		"label":       "canary-err-node",
		"approval_id": errAprID,
	}); !isErr {
		t.Fatalf("expected error on HTTP 200 error payload, got %+v", scErrCall)
	}
	returnHTTP200Err.Store(false)

	// 7. Destructive proxy.delete -> pending_approval -> approve -> delete succeeds once
	scDelPend, isErr := client.callTool("proxy.delete", map[string]any{"proxy_id": proxyID})
	if !isErr || scDelPend["status"] != "pending_approval" {
		t.Fatalf("expected pending_approval for proxy.delete, got %+v", scDelPend)
	}
	delAprID := scDelPend["approval"].(map[string]any)["approval_id"].(string)
	_, _, _ = runCLI("", "approval", "approve", "--id", delAprID, "--json")
	if scDelOK, isErr := client.callTool("proxy.delete", map[string]any{
		"proxy_id":    proxyID,
		"approval_id": delAprID,
	}); isErr || scDelOK["ok"] != true {
		t.Fatalf("approved proxy.delete failed: %+v", scDelOK)
	}

	// Close MCP client cleanly before checking audit_log & canary surfaces.
	client.close()

	// Verify audit chain & attribution in SQLite
	if code, _, errStr := runCLI("", "audit", "verify", "--json"); code != 0 {
		t.Fatalf("audit verify failed: %s", errStr)
	}

	inspectStore, err := storage.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("reopen sqlite: %v", err)
	}
	defer func() { _ = inspectStore.Close() }()

	var mcpAuditCount int
	rows, err := inspectStore.DB().QueryContext(ctx, `SELECT actor, action, outcome, details_json FROM audit_log`)
	if err != nil {
		t.Fatalf("query audit_log: %v", err)
	}
	var auditSurface strings.Builder
	for rows.Next() {
		var actor, action, outcome, details string
		_ = rows.Scan(&actor, &action, &outcome, &details)
		if actor == "mcp:codex-agent" {
			mcpAuditCount++
		}
		auditSurface.WriteString(actor + "|" + action + "|" + outcome + "|" + details + "\n")
	}
	_ = rows.Close()
	if mcpAuditCount < 10 {
		t.Fatalf("expected at least 10 audit_log records attributed to mcp:codex-agent, got %d", mcpAuditCount)
	}

	haystack := client.rawOut.String() + "\n" + client.stderr.String() + "\n" + cliSurface.String() + "\n" + auditSurface.String()
	for _, secret := range []string{canaryVaultPass, canaryAPIKey, canaryProxyPass, canaryErrSecret} {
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
				t.Fatalf("CANARY SECRET FRAGMENT %q LEAKED in MCP stdout, stderr, or audit_log!", v)
			}
		}
	}
}
