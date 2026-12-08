package tests_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"proxybridge/internal/audit"
	"proxybridge/internal/core"
	"proxybridge/internal/diagnostics"
	"proxybridge/internal/policy"
	"proxybridge/internal/providers/standard"
	"proxybridge/internal/providers/wireguard"
	"proxybridge/internal/proxy"
	"proxybridge/internal/secrets"
	"proxybridge/internal/storage"
	"proxybridge/pkg/contracts"
)

func startLocalSOCKS5Server(t *testing.T, expectedUser, expectedPass string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks5: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleSOCKS5Conn(c, expectedUser, expectedPass)
		}
	}()
	return ln.Addr().String()
}

func handleSOCKS5Conn(c net.Conn, expectedUser, expectedPass string) {
	defer c.Close()

	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	_, _ = c.Write([]byte{0x05, 0x02})

	authVer := make([]byte, 2)
	if _, err := io.ReadFull(c, authVer); err != nil || authVer[0] != 0x01 {
		return
	}
	uname := make([]byte, int(authVer[1]))
	if _, err := io.ReadFull(c, uname); err != nil {
		return
	}
	plen := make([]byte, 1)
	if _, err := io.ReadFull(c, plen); err != nil {
		return
	}
	passwd := make([]byte, int(plen[0]))
	if _, err := io.ReadFull(c, passwd); err != nil {
		return
	}
	if string(uname) != expectedUser || string(passwd) != expectedPass {
		_, _ = c.Write([]byte{0x01, 0x01})
		return
	}
	_, _ = c.Write([]byte{0x01, 0x00})

	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil || req[0] != 0x05 || req[1] != 0x01 {
		return
	}
	var targetHost string
	switch req[3] {
	case 0x01:
		ip := make([]byte, 4)
		if _, err := io.ReadFull(c, ip); err != nil {
			return
		}
		targetHost = net.IP(ip).String()
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return
		}
		dom := make([]byte, int(l[0]))
		if _, err := io.ReadFull(c, dom); err != nil {
			return
		}
		targetHost = string(dom)
	case 0x04:
		ip := make([]byte, 16)
		if _, err := io.ReadFull(c, ip); err != nil {
			return
		}
		targetHost = net.IP(ip).String()
	default:
		return
	}
	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(c, portBytes); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBytes)

	remote, err := net.Dial("tcp", net.JoinHostPort(targetHost, strconv.Itoa(int(port))))
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer remote.Close()
	_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})

	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(remote, c); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, remote); done <- struct{}{} }()
	<-done
}

func genTestWGKey(t *testing.T) string {
	t.Helper()
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return base64.StdEncoding.EncodeToString(b[:])
}

func TestM4StandardSOCKS5AndWireGuardProfileCanary(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "m4.db")
	vaultPath := filepath.Join(dir, "m4_vault.enc")

	canaryVaultPass := "M4_VAULT_KEY_9qP2vL8xN3zR7wK"
	canarySOCKSPass := "M4_SOCKS_PASS_7mX4kQ9vP2zL8n"
	canaryWGPriv := genTestWGKey(t)
	canaryWGPub := genTestWGKey(t)
	canaryWGPSK := genTestWGKey(t)

	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ip" {
			_, _ = io.WriteString(w, "203.0.113.200")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer targetSrv.Close()

	socksAddr := startLocalSOCKS5Server(t, "socksuser", canarySOCKSPass)

	requireUnixPassFD(t)
	binPath := filepath.Join(dir, testBinaryName("proxybridge-m4-test"))
	buildCmd := exec.Command("go", "build", "-o", binPath, "./cmd/proxybridge")
	buildCmd.Dir = ".."
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, string(out))
	}

	var surface strings.Builder
	runCLI := func(stdinText string, usePassFD bool, args ...string) (int, string, string) {
		fullArgs := []string{"--db", dbPath, "--vault", vaultPath}
		var rPipe *os.File
		if usePassFD {
			var wPipe *os.File
			var err error
			rPipe, wPipe, err = os.Pipe()
			if err != nil {
				t.Fatalf("os.Pipe: %v", err)
			}
			_, _ = wPipe.WriteString(canaryVaultPass + "\n")
			_ = wPipe.Close()
			fullArgs = append(fullArgs, "--passphrase-fd", "3")
		}
		fullArgs = append(fullArgs, args...)

		cmd := exec.Command(binPath, fullArgs...)
		if rPipe != nil {
			cmd.ExtraFiles = []*os.File{rPipe}
		}
		if stdinText != "" {
			cmd.Stdin = strings.NewReader(stdinText)
		}
		var outBuf, errBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &errBuf
		runErr := cmd.Run()
		if rPipe != nil {
			_ = rPipe.Close()
		}

		code := 0
		if runErr != nil {
			if ee, ok := runErr.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else {
				t.Fatalf("exec CLI error: %v", runErr)
			}
		}
		surface.WriteString(outBuf.String())
		surface.WriteString(errBuf.String())
		return code, outBuf.String(), errBuf.String()
	}

	runCLIWrapped := func(stdinText string, usePassFD bool) func(...string) (int, string, string) {
		return func(args ...string) (int, string, string) { return runCLI(stdinText, usePassFD, args...) }
	}

	// 1. Add standard and wireguard providers (no API token required; approved out-of-band).
	code, out, errStr := runWithApproval(t, "provider add standard", runCLIWrapped("", false), "provider", "add", "standard", "--name", "manual-std", "--json")
	if code != 0 {
		t.Fatalf("provider add standard failed (code=%d): out=%s err=%s", code, out, errStr)
	}
	var stdProvEnv struct {
		Data contracts.ProviderSummary `json:"data"`
	}
	_ = json.Unmarshal([]byte(out), &stdProvEnv)
	stdProvID := stdProvEnv.Data.ID

	code, out, errStr = runWithApproval(t, "provider add wireguard", runCLIWrapped("", false), "provider", "add", "wireguard", "--name", "local-wg", "--json")
	if code != 0 {
		t.Fatalf("provider add wireguard failed (code=%d): out=%s err=%s", code, out, errStr)
	}
	var wgProvEnv struct {
		Data contracts.ProviderSummary `json:"data"`
	}
	_ = json.Unmarshal([]byte(out), &wgProvEnv)
	wgProvID := wgProvEnv.Data.ID

	// 2. Import SOCKS5 proxy via --url-stdin
	socksURL := "socks5://socksuser:" + canarySOCKSPass + "@" + socksAddr
	code, out, errStr = runWithApproval(t, "proxy import socks5", runCLIWrapped(socksURL+"\n", true), "proxy", "import", "--provider", stdProvID, "--type", "socks5", "--name", "std-socks5", "--url-stdin", "--json")
	if code != 0 {
		t.Fatalf("proxy import socks5 failed (code=%d): out=%s err=%s", code, out, errStr)
	}
	var socksEnv struct {
		Data contracts.ProxySummary `json:"data"`
	}
	_ = json.Unmarshal([]byte(out), &socksEnv)
	socksProxyID := socksEnv.Data.ProxyID

	// 3. Test SOCKS5 via diag check & proxy test & exec (using loopback-enabled test service + CLI)
	code, out, errStr = runCLI("", true, "diag", "check", "--proxy", socksProxyID, "--allow-loopback", "--target-url", targetSrv.URL+"/probe", "--ip-endpoint", targetSrv.URL+"/ip", "--dns-host", "localhost", "--compare-direct=false", "--samples", "2", "--json")
	if code != 0 {
		t.Fatalf("diag check socks5 failed (code=%d): out=%s err=%s", code, out, errStr)
	}
	var diagEnv struct {
		Data contracts.DiagnosticsReport `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &diagEnv); err != nil || diagEnv.Data.Status != "healthy" || diagEnv.Data.ExitIP != "203.0.113.200" {
		t.Fatalf("unexpected SOCKS5 diag check output: err=%v out=%s", err, out)
	}

	// Verify ExecWithProxy routes child through local 127.0.0.1 forwarder -> local SOCKS5 server -> targetSrv!
	store, err := storage.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	vault := secrets.NewVaultStore(vaultPath)
	if err := vault.Unlock(ctx, []byte(canaryVaultPass)); err != nil {
		t.Fatalf("vault Unlock: %v", err)
	}
	svc := core.NewService(store, store, policy.NewEngine(store, 0), audit.NewLogger(store), vault, policy.NewProviderSanitizer())
	svc.RegisterProviderAdapter(standard.NewProvider())
	svc.RegisterProviderAdapter(wireguard.NewProvider())
	broker := proxy.NewBroker(proxy.ForwarderOptions{AllowLoopbackForTest: true})

	var execOut, execErr bytes.Buffer
	childCode, _, err := svc.ExecWithProxy(ctx, core.ExecInput{
		Actor:       "cli:local",
		Interactive: true,
		ProxyID:     socksProxyID,
		CommandName: "sh",
		Args:        []string{"-c", "env"},
		Stdout:      &execOut,
		Stderr:      &execErr,
	}, broker)
	if err != nil || childCode != 0 {
		t.Fatalf("ExecWithProxy socks5 failed: code=%d err=%v stderr=%s", childCode, err, execErr.String())
	}
	surface.WriteString(execOut.String())
	surface.WriteString(execErr.String())

	// Also verify diagnostics.Engine directly against SOCKS5 cred
	diagTester := diagnostics.NewEngine(proxy.ForwarderOptions{AllowLoopbackForTest: true})
	testRes, err := svc.TestProxy(ctx, socksProxyID, targetSrv.URL+"/ip", diagTester)
	if err != nil || !testRes.Reachable || testRes.ExitIP != "203.0.113.200" {
		t.Fatalf("TestProxy socks5 failed: res=%+v err=%v", testRes, err)
	}
	_ = store.Close()

	// 4. Import WireGuard .conf via --conf-stdin
	wgConf := strings.Join([]string{
		"[Interface]",
		"PrivateKey = " + canaryWGPriv,
		"Address = 10.99.0.2/32",
		"DNS = 1.1.1.1",
		"[Peer]",
		"PublicKey = " + canaryWGPub,
		"PresharedKey = " + canaryWGPSK,
		"Endpoint = 203.0.113.77:51820",
		"AllowedIPs = 0.0.0.0/0",
	}, "\n")
	code, out, errStr = runWithApproval(t, "profile import-wg", runCLIWrapped(wgConf+"\n", true), "profile", "import-wg", "--provider", wgProvID, "--name", "wg-home", "--conf-stdin", "--json")
	if code != 0 {
		t.Fatalf("profile import-wg failed (code=%d): out=%s err=%s", code, out, errStr)
	}
	var wgImportEnv struct {
		Data contracts.ProxySummary `json:"data"`
	}
	_ = json.Unmarshal([]byte(out), &wgImportEnv)
	wgProfileID := wgImportEnv.Data.ProxyID

	// 5. profile list --json & profile export --json -> must show [REDACTED] and NEVER raw PrivateKey/PresharedKey!
	code, out, errStr = runCLI("", false, "profile", "list", "--protocol", "wireguard", "--json")
	if code != 0 || !strings.Contains(out, wgProfileID) {
		t.Fatalf("profile list failed (code=%d): out=%s err=%s", code, out, errStr)
	}

	code, out, errStr = runCLI("", false, "profile", "export", "--id", wgProfileID, "--json")
	if code != 0 {
		t.Fatalf("profile export failed (code=%d): out=%s err=%s", code, out, errStr)
	}
	var expEnv struct {
		OK   bool                          `json:"ok"`
		Data contracts.ProfileExportResult `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &expEnv); err != nil || !expEnv.OK {
		t.Fatalf("invalid profile export JSON: err=%v out=%s", err, out)
	}
	if !strings.Contains(expEnv.Data.RedactedConfig, "PrivateKey = [REDACTED]") || !strings.Contains(expEnv.Data.RedactedConfig, "PresharedKey = [REDACTED]") {
		t.Fatalf("expected [REDACTED] keys in profile export:\n%s", expEnv.Data.RedactedConfig)
	}

	// 6. Calling exec on WireGuard profile MUST return Exit Code 5 (ErrUnsupported)!
	code, out, _ = runWithApproval(t, "wg exec", runCLIWrapped("", true), "exec", "--proxy", wgProfileID, "--json", "--", "echo", "hello")
	if code != int(contracts.ExitUnsupported) {
		t.Fatalf("expected ExitUnsupported (5) on WireGuard exec, got %d (out=%s)", code, out)
	}

	// 7. Inspect non-vault SQLite tables and assert ZERO canary leaks across everything.
	inspectStore, err := storage.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("reopen sqlite: %v", err)
	}
	defer func() { _ = inspectStore.Close() }()

	for _, q := range []string{
		`SELECT id || '|' || display_name || '|' || auth_ref || '|' || capabilities_json FROM providers`,
		`SELECT id || '|' || COALESCE(external_id,'') || '|' || correlation_tag || '|' || label || '|' || COALESCE(cred_ref,'') || '|' || metadata_json FROM proxies`,
		`SELECT id || '|' || correlation_tag || '|' || last_error_msg FROM operation_journal`,
		`SELECT event_id || '|' || actor || '|' || command || '|' || target_id || '|' || details_json FROM audit_log`,
		`SELECT id || '|' || COALESCE(proxy_id,'') || '|' || exit_ip || '|' || error_summary FROM diagnostics_runs`,
	} {
		rows, qErr := inspectStore.DB().QueryContext(ctx, q)
		if qErr != nil {
			t.Fatalf("query %q failed: %v", q, qErr)
		}
		for rows.Next() {
			var s string
			_ = rows.Scan(&s)
			surface.WriteString(s)
		}
		_ = rows.Close()
	}

	haystack := surface.String()
	for _, secret := range []string{canaryVaultPass, canarySOCKSPass, canaryWGPriv, canaryWGPSK} {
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
				t.Fatalf("CANARY SECRET FRAGMENT %q LEAKED in M4 output, child env, or SQLite!", v)
			}
		}
	}
}
