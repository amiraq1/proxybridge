package tests_test

import (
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

	"proxybridge/internal/core"
	"proxybridge/internal/policy"
	"proxybridge/internal/providers/urnetwork"
	"proxybridge/internal/secrets"
	"proxybridge/internal/storage"
	"proxybridge/pkg/contracts"
	"proxybridge/pkg/provider"
)

func TestM3DiagnosticsHistoryAndCanaryProtection(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "m3.db")
	vaultPath := filepath.Join(dir, "m3_vault.enc")

	canaryVaultPass := "V8nM3xQ7kP2zL9wR4cT6jB"
	canaryAPIKey := "urn_D5kR9vM2qX8wL3nP7cT4"
	canaryProxyPass := "P9zX4mK7vQ2wL8nR3cT5bY"
	canaryErrBody := "B6tH9jN2mK5vP8qW3xZ7cL"
	canaryIPBody := "I3wN8rT5yU2pA7sD4fG9hK"

	var failMode atomic.Bool
	var nonIPBody atomic.Bool

	directSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ip":
			if nonIPBody.Load() {
				_, _ = io.WriteString(w, canaryIPBody)
				return
			}
			_, _ = io.WriteString(w, "198.51.100.10")
		case "/dns-leak":
			_, _ = io.WriteString(w, `{"dns_ip":"203.0.113.88"}`)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer directSrv.Close()

	upstreamProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("urdiag:"+canaryProxyPass))
		if r.Header.Get("Proxy-Authorization") != wantAuth {
			w.Header().Set("Proxy-Authenticate", `Basic realm="URProxy"`)
			http.Error(w, "auth error "+canaryErrBody, http.StatusProxyAuthRequired)
			return
		}
		if failMode.Load() {
			http.Error(w, "upstream failure "+canaryErrBody, http.StatusBadGateway)
			return
		}
		if strings.Contains(r.URL.String(), "/ip") {
			if nonIPBody.Load() {
				_, _ = io.WriteString(w, canaryIPBody)
				return
			}
			_, _ = io.WriteString(w, "203.0.113.88")
			return
		}
		if strings.Contains(r.URL.String(), "/dns-leak") {
			_, _ = io.WriteString(w, `{"dns_ip":"203.0.113.88"}`)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstreamProxy.Close()

	// Seed SQLite + Vault with a proxied credential containing canaryProxyPass.
	store, err := storage.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	vault := secrets.NewVaultStore(vaultPath)
	if err := vault.Init(ctx, []byte(canaryVaultPass)); err != nil {
		t.Fatalf("vault Init: %v", err)
	}

	authRef := "provider/prv_diag/auth"
	_ = vault.Set(ctx, authRef, []byte(canaryAPIKey))
	_ = store.SaveProvider(ctx, core.ProviderRecord{
		ID:          "prv_diag",
		Kind:        "urnetwork",
		DisplayName: "UR Diag Provider",
		AuthRef:     authRef,
		Status:      "active",
	})

	credRef := "proxy/px_diag_1/cred"
	credBytes, _ := json.Marshal(provider.ResolvedCredential{
		Track:    provider.TrackHostedProxy,
		Protocol: provider.ProtocolHTTPS,
		Endpoint: strings.Replace(upstreamProxy.URL, "http://", "http://urdiag:"+canaryProxyPass+"@", 1),
	})
	_ = vault.Set(ctx, credRef, credBytes)
	_ = store.SaveProxy(ctx, core.ProxyRecord{
		ID:             "px_diag_1",
		ProviderID:     "prv_diag",
		Track:          provider.TrackHostedProxy,
		ExternalID:     "00000000-0000-0000-0000-000000000201",
		CorrelationTag: "pb_diag_tag_1",
		Protocol:       provider.ProtocolHTTPS,
		Label:          policy.SanitizeProviderText("diag-node-1"),
		CredRef:        credRef,
		Status:         "active",
	})
	_ = store.Close()

	requireUnixPassFD(t)
	binPath := filepath.Join(dir, testBinaryName("proxybridge-diag-test"))
	buildCmd := exec.Command("go", "build", "-o", binPath, "./cmd/proxybridge")
	buildCmd.Dir = ".."
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, string(out))
	}

	var surface strings.Builder
	runCLI := func(args ...string) (int, string, string) {
		rPipe, wPipe, err := os.Pipe()
		if err != nil {
			t.Fatalf("os.Pipe: %v", err)
		}
		_, _ = wPipe.WriteString(canaryVaultPass + "\n")
		_ = wPipe.Close()

		fullArgs := append([]string{"--db", dbPath, "--vault", vaultPath, "--base-url", urnetwork.DefaultBaseURL, "--passphrase-fd", "3"}, args...)
		cmd := exec.Command(binPath, fullArgs...)
		cmd.ExtraFiles = []*os.File{rPipe}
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
		surface.WriteString(outBuf.String())
		surface.WriteString(errBuf.String())
		return code, outBuf.String(), errBuf.String()
	}

	// 1. diag direct --json
	code, out, errStr := runCLI(
		"diag", "direct",
		"--allow-loopback",
		"--target-url", directSrv.URL+"/probe",
		"--ip-endpoint", directSrv.URL+"/ip",
		"--dns-host", "localhost",
		"--samples", "3",
		"--json",
	)
	if code != 0 {
		t.Fatalf("diag direct failed (code=%d): out=%s err=%s", code, out, errStr)
	}
	var directEnv struct {
		SchemaVersion string                      `json:"schema_version"`
		OK            bool                        `json:"ok"`
		Data          contracts.DiagnosticsReport `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &directEnv); err != nil || !directEnv.OK || directEnv.SchemaVersion != contracts.SchemaVersion {
		t.Fatalf("invalid diag direct JSON: err=%v out=%s", err, out)
	}
	if directEnv.Data.Mode != "direct" || directEnv.Data.Status != "healthy" || directEnv.Data.ExitIP != "198.51.100.10" {
		t.Fatalf("unexpected diag direct report: %+v", directEnv.Data)
	}

	// 2. diag check --proxy px_diag_1 --json (with direct compare & DNS leak check)
	code, out, errStr = runCLI(
		"diag", "check",
		"--proxy", "px_diag_1",
		"--allow-loopback",
		"--target-url", directSrv.URL+"/probe",
		"--ip-endpoint", directSrv.URL+"/ip",
		"--dns-host", "localhost",
		"--check-dns-leak",
		"--dns-leak-endpoint", directSrv.URL+"/dns-leak",
		"--samples", "3",
		"--json",
	)
	if code != 0 {
		t.Fatalf("diag check failed (code=%d): out=%s err=%s", code, out, errStr)
	}
	var checkEnv struct {
		OK   bool                        `json:"ok"`
		Data contracts.DiagnosticsReport `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &checkEnv); err != nil || !checkEnv.OK {
		t.Fatalf("invalid diag check JSON: err=%v out=%s", err, out)
	}
	if checkEnv.Data.Mode != "proxy" || checkEnv.Data.Status != "healthy" || checkEnv.Data.ExitIP != "203.0.113.88" {
		t.Fatalf("unexpected diag check report: %+v", checkEnv.Data)
	}
	if checkEnv.Data.DirectVsProxyDiff == nil || !*checkEnv.Data.DirectVsProxyDiff {
		t.Fatalf("expected direct_vs_proxy_diff=true, got %+v", checkEnv.Data.DirectVsProxyDiff)
	}
	if checkEnv.Data.DNS == nil || checkEnv.Data.DNS.LeakRisk != "none" {
		t.Fatalf("expected dns leak_risk=none, got %+v", checkEnv.Data.DNS)
	}

	// 3. proxy test --id px_diag_1 --json (now backed by internal/diagnostics & persisted in diagnostics_runs)
	code, out, errStr = runCLI("proxy", "test", "--id", "px_diag_1", "--allow-loopback", "--check-url", directSrv.URL+"/ip", "--json")
	if code != 0 {
		t.Fatalf("proxy test failed (code=%d): out=%s err=%s", code, out, errStr)
	}

	// 4. Simulated 502 error body containing canary + non-IP body containing canary -> must fail unreachable (exit 4) with ZERO canary leak!
	failMode.Store(true)
	nonIPBody.Store(true)
	code, out, _ = runCLI(
		"diag", "check",
		"--proxy", "px_diag_1",
		"--allow-loopback",
		"--target-url", directSrv.URL+"/probe",
		"--ip-endpoint", directSrv.URL+"/ip",
		"--dns-host", "localhost",
		"--samples", "2",
		"--json",
	)
	if code != int(contracts.ExitProviderNetwork) {
		t.Fatalf("expected exit 4 for unreachable proxy, got %d (out=%s)", code, out)
	}
	var failEnv struct {
		OK   bool                        `json:"ok"`
		Data contracts.DiagnosticsReport `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &failEnv); err != nil || failEnv.OK || failEnv.Data.Status != "unreachable" {
		t.Fatalf("expected unreachable diagnostics report in JSON envelope, got err=%v out=%s", err, out)
	}

	// 5. diag history --json & audit verify --json
	code, out, errStr = runCLI("diag", "history", "--json")
	if code != 0 {
		t.Fatalf("diag history failed (code=%d): out=%s err=%s", code, out, errStr)
	}
	var histEnv struct {
		OK   bool                               `json:"ok"`
		Data []contracts.DiagnosticsHistoryItem `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &histEnv); err != nil || !histEnv.OK || len(histEnv.Data) != 4 {
		t.Fatalf("expected 4 diagnostics_runs history items, got err=%v count=%d out=%s", err, len(histEnv.Data), out)
	}

	code, out, errStr = runCLI("diag", "history", "--proxy", "px_diag_1", "--limit", "10", "--json")
	if code != 0 {
		t.Fatalf("filtered diag history failed: out=%s err=%s", out, errStr)
	}
	if err := json.Unmarshal([]byte(out), &histEnv); err != nil || len(histEnv.Data) != 3 {
		t.Fatalf("expected 3 proxy history items, got err=%v count=%d", err, len(histEnv.Data))
	}

	code, out, errStr = runCLI("audit", "verify", "--json")
	if code != 0 {
		t.Fatalf("audit verify failed (code=%d): out=%s err=%s", code, out, errStr)
	}

	// 6. Inspect SQLite diagnostics_runs & audit_log tables directly and assert ZERO canary leaks.
	inspectStore, err := storage.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("reopen sqlite: %v", err)
	}
	defer func() { _ = inspectStore.Close() }()

	for _, q := range []string{
		`SELECT id || '|' || COALESCE(proxy_id,'') || '|' || mode || '|' || status || '|' || exit_ip || '|' || error_summary FROM diagnostics_runs`,
		`SELECT event_id || '|' || actor || '|' || command || '|' || target_id || '|' || details_json FROM audit_log`,
	} {
		rows, qErr := inspectStore.DB().QueryContext(ctx, q)
		if qErr != nil {
			t.Fatalf("query %q failed: %v", q, qErr)
		}
		for rows.Next() {
			var rowText string
			_ = rows.Scan(&rowText)
			surface.WriteString(rowText)
		}
		_ = rows.Close()
	}

	haystack := surface.String()
	for _, secret := range []string{canaryVaultPass, canaryAPIKey, canaryProxyPass, canaryErrBody, canaryIPBody} {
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
				t.Fatalf("CANARY SECRET FRAGMENT %q LEAKED into diagnostics report, SQLite, or CLI output!", v)
			}
		}
	}
}
