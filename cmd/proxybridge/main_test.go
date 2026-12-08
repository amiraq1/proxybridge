package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"proxybridge/internal/audit"
	"proxybridge/internal/core"
	"proxybridge/internal/policy"
	"proxybridge/internal/providers/mock"
	"proxybridge/internal/secrets"
	"proxybridge/internal/storage"
	"proxybridge/pkg/contracts"
	"proxybridge/pkg/provider"
)

func TestCLIBaselineCommands(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "cli.db")
	vaultPath := filepath.Join(dir, "vault.enc")

	var out, errBuf bytes.Buffer
	code := Execute([]string{"version", "--json"}, &out, &errBuf)
	if code != contracts.ExitSuccess {
		t.Fatalf("version failed with code %d: %s", code, errBuf.String())
	}
	var env contracts.ResponseEnvelope
	if err := json.Unmarshal(out.Bytes(), &env); err != nil {
		t.Fatalf("invalid version json: %v\nraw=%s", err, out.String())
	}
	if env.SchemaVersion != contracts.SchemaVersion || !env.OK {
		t.Fatalf("unexpected version envelope: %+v", env)
	}

	out.Reset()
	errBuf.Reset()
	code = Execute([]string{"status", "--json", "--db", dbPath, "--vault", vaultPath}, &out, &errBuf)
	if code != contracts.ExitSuccess {
		t.Fatalf("status failed with code %d: %s", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = Execute([]string{"audit", "verify", "--json", "--db", dbPath, "--vault", vaultPath}, &out, &errBuf)
	if code != contracts.ExitSuccess {
		t.Fatalf("audit verify failed with code %d: %s", code, errBuf.String())
	}

	// Unknown flag with --json returns ExitUsageValidation (2) in JSON envelope.
	out.Reset()
	errBuf.Reset()
	code = Execute([]string{"version", "--json", "--bogus-flag"}, &out, &errBuf)
	if code != contracts.ExitUsageValidation {
		t.Fatalf("expected ExitUsageValidation (2), got %d", code)
	}
}

func TestCanarySecretLeakageProtection(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "canary.db")
	vaultPath := filepath.Join(dir, "canary_vault.enc")

	canaryVaultPass := "CANARY_VAULT_PASS_3366GGHH"
	canaryAuthToken := "CANARY_AUTH_TOKEN_9911AABB"
	canaryProxyPass := "CANARY_PROXY_PASS_7722CCDD"
	canaryErrSecret := "CANARY_ERR_SECRET_5544EEFF"

	canaries := []string{
		canaryVaultPass,
		canaryAuthToken,
		canaryProxyPass,
		canaryErrSecret,
	}

	store, err := storage.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite failed: %v", err)
	}
	vault := secrets.NewVaultStore(vaultPath)
	if err := vault.Init(ctx, []byte(canaryVaultPass)); err != nil {
		t.Fatalf("vault Init failed: %v", err)
	}

	pol := policy.NewEngine(store, 10*time.Minute)
	aud := audit.NewLogger(store)
	san := policy.NewProviderSanitizer()
	svc := core.NewService(store, store, pol, aud, vault, san)

	mp := mock.NewMockProvider()
	mp.InjectedProxySecretVal = canaryProxyPass
	svc.RegisterProviderAdapter(mp)

	authRef := "provider/prov_canary/operator"
	if err := vault.Set(ctx, authRef, []byte(canaryAuthToken)); err != nil {
		t.Fatalf("vault Set failed: %v", err)
	}
	if err := store.SaveProvider(ctx, core.ProviderRecord{
		ID:           "prov_canary",
		Kind:         "mock",
		DisplayName:  "Canary Mock Provider",
		AuthRef:      authRef,
		Capabilities: mp.Capabilities(),
		Status:       "active",
	}); err != nil {
		t.Fatalf("SaveProvider failed: %v", err)
	}

	// 1. Successful proxy creation storing proxy secret inside vault only.
	created, _, err := svc.CreateHostedProxy(ctx, core.CreateHostedProxyInput{
		Actor:        "cli:local",
		Interactive:  true,
		ProviderID:   "prov_canary",
		Protocol:     provider.ProtocolHTTPS,
		LocationCode: "us-west",
		Label:        "canary-test-proxy",
	})
	if err != nil {
		t.Fatalf("CreateHostedProxy failed: %v", err)
	}

	// 2. Simulated provider error embedding canary credentials in error text.
	mp.NextCreateErr = errors.New("upstream failed token=" + canaryErrSecret + " https://user:" + canaryErrSecret + "@198.51.100.1:8080")
	_, _, err = svc.CreateHostedProxy(ctx, core.CreateHostedProxyInput{
		Actor:        "cli:local",
		Interactive:  true,
		ProviderID:   "prov_canary",
		Protocol:     provider.ProtocolHTTPS,
		LocationCode: "us-west",
		Label:        "canary-fail-proxy",
	})
	if err == nil {
		t.Fatal("expected provider error")
	}

	var leakedDump strings.Builder
	leakedDump.WriteString(err.Error())
	if d := mustSerialize(t, created); d != "" {
		leakedDump.WriteString(d)
	}

	// Close before CLI invokes its own SQLite connection cleanly.
	_ = store.Close()

	// 3. Run all CLI commands in JSON & text modes and capture stdout/stderr.
	cliRuns := [][]string{
		{"status", "--json", "--db", dbPath, "--vault", vaultPath},
		{"provider", "list", "--json", "--db", dbPath, "--vault", vaultPath},
		{"proxy", "list", "--json", "--db", dbPath, "--vault", vaultPath},
		{"audit", "verify", "--json", "--db", dbPath, "--vault", vaultPath},
		{"status", "--db", dbPath, "--vault", vaultPath},
		{"provider", "list", "--db", dbPath, "--vault", vaultPath},
		{"proxy", "list", "--db", dbPath, "--vault", vaultPath},
		{"audit", "verify", "--db", dbPath, "--vault", vaultPath},
	}
	for _, argv := range cliRuns {
		var out, errBuf bytes.Buffer
		_ = Execute(argv, &out, &errBuf)
		leakedDump.WriteString(out.String())
		leakedDump.WriteString(errBuf.String())
	}

	// 4. Inspect non-vault SQLite tables directly.
	verifyStore, err := storage.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("reopen sqlite failed: %v", err)
	}
	defer func() { _ = verifyStore.Close() }()

	tableQueries := []string{
		`SELECT id || '|' || kind || '|' || display_name || '|' || auth_ref || '|' || capabilities_json FROM providers`,
		`SELECT id || '|' || provider_id || '|' || COALESCE(external_id,'') || '|' || correlation_tag || '|' || location_code || '|' || label || '|' || COALESCE(cred_ref,'') || '|' || metadata_json FROM proxies`,
		`SELECT id || '|' || correlation_tag || '|' || COALESCE(external_id,'') || '|' || last_error_code || '|' || last_error_msg FROM operation_journal`,
		`SELECT approval_id || '|' || target_ref || '|' || decision_note FROM approvals`,
		`SELECT event_id || '|' || actor || '|' || command || '|' || target_id || '|' || details_json FROM audit_log`,
	}
	for _, q := range tableQueries {
		rows, err := verifyStore.DB().QueryContext(ctx, q)
		if err != nil {
			t.Fatalf("query %q failed: %v", q, err)
		}
		for rows.Next() {
			var rowText string
			if err := rows.Scan(&rowText); err != nil {
				t.Fatalf("scan failed: %v", err)
			}
			leakedDump.WriteString(rowText)
		}
		_ = rows.Close()
	}

	haystack := leakedDump.String()
	for _, secret := range canaries {
		variants := []string{
			secret,
			url.QueryEscape(secret),
			base64.StdEncoding.EncodeToString([]byte(secret)),
		}
		for _, v := range variants {
			if strings.Contains(haystack, v) {
				t.Fatalf("CANARY SECRET LEAKED (%q) in CLI output, error, or SQLite non-vault table!", v)
			}
		}
	}
}

func mustSerialize(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json marshal failed: %v", err)
	}
	return string(b)
}
