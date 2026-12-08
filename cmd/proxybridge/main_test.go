package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"path/filepath"
	"strconv"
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

// TestPipedWriteRequiresApproval proves automation (non-TTY stdin) never bypasses the
// out-of-band approval gate, even without an explicit --non-interactive flag.
func TestPipedWriteRequiresApproval(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "piped.db")
	vaultPath := filepath.Join(dir, "piped.enc")

	var out, errBuf bytes.Buffer
	code := ExecuteWithIO(
		[]string{"--db", dbPath, "--vault", vaultPath, "--json", "provider", "add", "standard", "--name", "piped"},
		strings.NewReader(""), &out, &errBuf,
	)
	if code != contracts.ExitPolicyOrApproval {
		t.Fatalf("expected exit 3 (APPROVAL_REQUIRED) for piped write, got %d: out=%s err=%s", code, out.String(), errBuf.String())
	}

	var env contracts.ResponseEnvelope
	if err := json.Unmarshal(out.Bytes(), &env); err != nil {
		t.Fatalf("invalid JSON envelope: %v\nraw=%s", err, out.String())
	}
	if env.Approval == nil || env.Approval.ApprovalID == "" || env.Approval.Status != "pending_approval" {
		t.Fatalf("expected pending_approval payload, got %+v", env.Approval)
	}
}

// TestAuditAnchorAndAnchorVerification covers `audit anchor` plus `audit verify --anchor-hash`.
func TestAuditAnchorAndAnchorVerification(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "anchor.db")
	vaultPath := filepath.Join(dir, "anchor.enc")

	run := func(args ...string) (contracts.ExitCode, string, string) {
		full := append([]string{"--db", dbPath, "--vault", vaultPath, "--json"}, args...)
		var out, errBuf bytes.Buffer
		code := ExecuteWithIO(full, strings.NewReader(""), &out, &errBuf)
		return code, out.String(), errBuf.String()
	}

	code, out, errStr := run("provider", "add", "standard", "--name", "anchored")
	if code != contracts.ExitPolicyOrApproval {
		t.Fatalf("expected pending approval, got %d: out=%s err=%s", code, out, errStr)
	}
	var pending contracts.ResponseEnvelope
	if err := json.Unmarshal([]byte(out), &pending); err != nil || pending.Approval == nil {
		t.Fatalf("expected approval payload: err=%v out=%s", err, out)
	}
	approvalID := pending.Approval.ApprovalID

	if code, out, errStr := run("approval", "approve", "--id", approvalID); code != contracts.ExitSuccess {
		t.Fatalf("approval approve failed (code=%d): out=%s err=%s", code, out, errStr)
	}
	if code, out, errStr := run("provider", "add", "standard", "--name", "anchored", "--approval-id", approvalID); code != contracts.ExitSuccess {
		t.Fatalf("approved provider add failed (code=%d): out=%s err=%s", code, out, errStr)
	}

	code, out, errStr = run("audit", "anchor")
	if code != contracts.ExitSuccess {
		t.Fatalf("audit anchor failed (code=%d): out=%s err=%s", code, out, errStr)
	}
	var anchorEnv struct {
		Data contracts.AuditAnchor `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &anchorEnv); err != nil {
		t.Fatalf("invalid anchor JSON: %v\nraw=%s", err, out)
	}
	if anchorEnv.Data.Seq == 0 || anchorEnv.Data.EntryHash == "" {
		t.Fatalf("expected non-empty anchor, got %+v", anchorEnv.Data)
	}

	if code, out, errStr := run("audit", "verify", "--anchor-hash", anchorEnv.Data.EntryHash); code != contracts.ExitSuccess {
		t.Fatalf("verify against matching anchor failed (code=%d): out=%s err=%s", code, out, errStr)
	}
	if code, _, _ := run("audit", "verify", "--anchor-hash", strings.Repeat("0", 64)); code != contracts.ExitGeneralError {
		t.Fatalf("expected audit integrity failure for a mismatched anchor, got %d", code)
	}
}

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

// Shipped binaries must never expose loopback egress to MCP clients: the test-only flag is
// compiled out unless the binary was built with -tags testloopback.
func TestMCPServeRejectsLoopbackOutsideTestBuild(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Execute([]string{"mcp", "serve", "--allow-loopback"}, &out, &errBuf)
	if code != contracts.ExitUsageValidation {
		t.Fatalf("expected ExitUsageValidation, got %d out=%s err=%s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "test builds") {
		t.Fatalf("expected an explicit test-build-only error, got %q", errBuf.String())
	}
}

func TestCLIHardeningFlagsDenyVaultRotateAndReconcile(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "cli.db")
	vaultPath := filepath.Join(dir, "vault.enc")

	// 1. Reject insecure --base-url on non-loopback http:// and reject --passphrase-fd <= 2.
	var out, errBuf bytes.Buffer
	code := Execute([]string{"status", "--json", "--db", dbPath, "--vault", vaultPath, "--base-url", "http://evil.example.com"}, &out, &errBuf)
	if code != contracts.ExitUsageValidation {
		t.Fatalf("expected ExitUsageValidation for non-loopback http --base-url, got %d out=%s err=%s", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if _, err := readPassphrase(0, &errBuf, false); err == nil {
		t.Fatal("expected readPassphrase(0) to reject standard stdin fd")
	}

	// 2. Post-'--' --json must not force JSON envelope on CLI parsing.
	if hasPreDashJSONFlag([]string{"exec", "--proxy", "px_1", "--", "curl", "--json", "{}"}) {
		t.Fatal("hasPreDashJSONFlag must ignore --json after '--'")
	}
	if !hasPreDashJSONFlag([]string{"status", "--json"}) {
		t.Fatal("hasPreDashJSONFlag missed --json before '--'")
	}

	// 3. Seed vault + pending approval, exercise approval deny + vault rotate + reconcile via CLI.
	store, err := storage.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite failed: %v", err)
	}
	vault := secrets.NewVaultStore(vaultPath)
	oldPass := []byte("init-pass-1")
	newPass := []byte("rotated-pass-2")
	if err := vault.Init(ctx, oldPass); err != nil {
		t.Fatalf("vault.Init failed: %v", err)
	}
	_ = vault.Lock()

	pol := policy.NewEngine(store, 2*time.Minute)
	dec, err := pol.Evaluate(ctx, core.PolicyRequest{
		Actor:       "mcp:agent",
		Command:     "proxybridge proxy create",
		Action:      "proxy.create",
		Scope:       contracts.ScopeWrite,
		TargetID:    "prov_mock",
		ParamsHash:  "hash_deny_cli",
		Interactive: false,
	})
	if err != nil || dec.ApprovalID == "" {
		t.Fatalf("Evaluate pending approval failed: %+v err=%v", dec, err)
	}
	_ = store.Close()

	// Exercise approval deny
	out.Reset()
	errBuf.Reset()
	code = Execute([]string{"approval", "deny", "--id", dec.ApprovalID, "--note", "cli-denied", "--json", "--db", dbPath, "--vault", vaultPath}, &out, &errBuf)
	if code != contracts.ExitSuccess || !strings.Contains(out.String(), `"denied"`) {
		t.Fatalf("approval deny failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// Exercise vault rotate: destructive operation requires out-of-band approval first.
	oldFD1 := makePipeFD(t, string(oldPass)+"\n")
	newFD1 := makePipeFD(t, string(newPass)+"\n")
	out.Reset()
	errBuf.Reset()
	code = Execute([]string{
		"vault", "rotate",
		"--passphrase-fd", strconv.Itoa(oldFD1),
		"--new-passphrase-fd", strconv.Itoa(newFD1),
		"--json", "--db", dbPath, "--vault", vaultPath,
	}, &out, &errBuf)
	if code != contracts.ExitPolicyOrApproval {
		t.Fatalf("expected ExitPolicyOrApproval for unapproved vault rotate, got code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	var rotChallenge contracts.ResponseEnvelope
	if err := json.Unmarshal(out.Bytes(), &rotChallenge); err != nil || rotChallenge.Approval == nil {
		t.Fatalf("expected pending approval envelope, got err=%v out=%s", err, out.String())
	}

	out.Reset()
	errBuf.Reset()
	code = Execute([]string{"approval", "approve", "--id", rotChallenge.Approval.ApprovalID, "--json", "--db", dbPath, "--vault", vaultPath}, &out, &errBuf)
	if code != contracts.ExitSuccess {
		t.Fatalf("approval approve for vault rotate failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// Re-run vault rotate with approved ID.
	oldFD2 := makePipeFD(t, string(oldPass)+"\n")
	newFD2 := makePipeFD(t, string(newPass)+"\n")
	out.Reset()
	errBuf.Reset()
	code = Execute([]string{
		"vault", "rotate",
		"--approval-id", rotChallenge.Approval.ApprovalID,
		"--passphrase-fd", strconv.Itoa(oldFD2),
		"--new-passphrase-fd", strconv.Itoa(newFD2),
		"--json", "--db", dbPath, "--vault", vaultPath,
	}, &out, &errBuf)
	if code != contracts.ExitSuccess || !strings.Contains(out.String(), `"rotated"`) {
		t.Fatalf("approved vault rotate failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	vVerify := secrets.NewVaultStore(vaultPath)
	if err := vVerify.Unlock(ctx, oldPass); err == nil {
		t.Fatal("old passphrase still unlocked vault after CLI vault rotate")
	}
	if err := vVerify.Unlock(ctx, newPass); err != nil {
		t.Fatalf("new passphrase failed after CLI vault rotate: %v", err)
	}

	// Exercise reconcile command on clean state
	out.Reset()
	errBuf.Reset()
	code = Execute([]string{"reconcile", "--json", "--db", dbPath, "--vault", vaultPath}, &out, &errBuf)
	if code != contracts.ExitSuccess {
		t.Fatalf("reconcile failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
}
