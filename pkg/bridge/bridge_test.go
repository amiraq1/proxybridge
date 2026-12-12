package bridge

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"proxybridge/pkg/contracts"
	pberrors "proxybridge/pkg/errors"
)

type rawEnvelope struct {
	SchemaVersion string                     `json:"schema_version"`
	OK            bool                       `json:"ok"`
	Command       string                     `json:"command"`
	RequestID     string                     `json:"request_id"`
	Data          json.RawMessage            `json:"data"`
	Approval      *contracts.PendingApproval `json:"approval"`
	Error         *contracts.ErrorDetail     `json:"error"`
}

func decodeEnvelope(t *testing.T, raw string) rawEnvelope {
	t.Helper()
	var env rawEnvelope
	if err := json.Unmarshal([]byte(raw), &env); err != nil {
		t.Fatalf("invalid envelope JSON: %v\nraw=%s", err, raw)
	}
	if env.SchemaVersion != contracts.SchemaVersion {
		t.Fatalf("expected schema_version %q, got %q", contracts.SchemaVersion, env.SchemaVersion)
	}
	return env
}

func assertNoCanaryLeaks(t *testing.T, surface string, canaries ...string) {
	t.Helper()
	for _, canary := range canaries {
		checks := []string{
			canary,
			url.QueryEscape(canary),
			base64.StdEncoding.EncodeToString([]byte(canary)),
		}
		for i := 0; i+8 <= len(canary); i++ {
			checks = append(checks, canary[i:i+8])
		}
		for _, fragment := range checks {
			if strings.Contains(surface, fragment) {
				t.Fatalf("canary fragment %q leaked into external/database surface!", fragment)
			}
		}
	}
}

func isAllowedGomobileReflectType(t reflect.Type, allowBridgePtr bool) bool {
	if allowBridgePtr && t == reflect.TypeOf((*Bridge)(nil)) {
		return true
	}
	if t == reflect.TypeOf((*error)(nil)).Elem() {
		return true
	}
	// gomobile reverse-bound interface (ADR-1 socket protector).
	if t == reflect.TypeOf((*SocketProtector)(nil)).Elem() {
		return true
	}
	if t.Kind() == reflect.Slice && t.Elem().Kind() == reflect.Uint8 {
		return true
	}
	switch t.Kind() {
	case reflect.String, reflect.Int64, reflect.Bool:
		return true
	}
	return false
}

func checkFuncSignatureReflect(t *testing.T, name string, fnType reflect.Type, allowBridgePtrReturn bool) {
	t.Helper()
	for i := 0; i < fnType.NumIn(); i++ {
		if !isAllowedGomobileReflectType(fnType.In(i), false) {
			t.Fatalf("%s param %d has non-gomobile type %s", name, i, fnType.In(i))
		}
	}
	for i := 0; i < fnType.NumOut(); i++ {
		if !isAllowedGomobileReflectType(fnType.Out(i), allowBridgePtrReturn && i == 0) {
			t.Fatalf("%s result %d has non-gomobile type %s", name, i, fnType.Out(i))
		}
	}
}

func TestExportedSignaturesAreGomobileCompatible(t *testing.T) {
	// 1. AST-check exported top-level declarations in bridge.go.
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "bridge.go", nil, 0)
	if err != nil {
		t.Fatalf("ParseFile bridge.go: %v", err)
	}
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch s := spec.(type) {
				case *ast.TypeSpec:
					if s.Name.IsExported() && s.Name.Name != "Bridge" {
						t.Fatalf("unexpected exported type %q", s.Name.Name)
					}
					if s.TypeParams != nil {
						t.Fatalf("generic exported type %q is invalid for gomobile", s.Name.Name)
					}
				case *ast.ValueSpec:
					for _, id := range s.Names {
						if id.IsExported() {
							t.Fatalf("unexpected exported var/const %q", id.Name)
						}
					}
				}
			}
		case *ast.FuncDecl:
			if d.Recv == nil && d.Name.IsExported() && d.Name.Name != "NewBridge" {
				t.Fatalf("unexpected exported package function %q", d.Name.Name)
			}
			if d.Type.TypeParams != nil {
				t.Fatalf("generic exported func %q is invalid for gomobile", d.Name.Name)
			}
		}
	}

	// 2. Reflect-check NewBridge, Bridge struct fields, and every exported method on *Bridge.
	checkFuncSignatureReflect(t, "NewBridge", reflect.TypeOf(NewBridge), true)

	bridgeType := reflect.TypeOf(Bridge{})
	for i := 0; i < bridgeType.NumField(); i++ {
		if bridgeType.Field(i).IsExported() {
			t.Fatalf("Bridge must not export struct field %q", bridgeType.Field(i).Name)
		}
	}

	ptrType := reflect.TypeOf((*Bridge)(nil))
	if ptrType.NumMethod() == 0 {
		t.Fatal("expected exported methods on *Bridge")
	}
	for i := 0; i < ptrType.NumMethod(); i++ {
		m := ptrType.Method(i)
		fnType := m.Type
		// Strip receiver from method type.
		for p := 1; p < fnType.NumIn(); p++ {
			if !isAllowedGomobileReflectType(fnType.In(p), false) {
				t.Fatalf("method %s param %d has non-gomobile type %s", m.Name, p-1, fnType.In(p))
			}
		}
		for r := 0; r < fnType.NumOut(); r++ {
			if !isAllowedGomobileReflectType(fnType.Out(r), false) {
				t.Fatalf("method %s result %d has non-gomobile type %s", m.Name, r, fnType.Out(r))
			}
		}
	}
}

func TestNewBridgeStatusAndVaultLifecycle(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "state.db")
	vaultPath := filepath.Join(dir, "vault.enc")
	canaryPass := "B9xK4mQ7pL2zR8wN3cT6yV"

	// Opening with empty passphrase initializes DB without initializing vault.
	b, err := NewBridge(dbPath, vaultPath, "")
	if err != nil {
		t.Fatalf("NewBridge locked failed: %v", err)
	}
	env := decodeEnvelope(t, b.StatusJSON())
	if !env.OK {
		t.Fatalf("expected OK status, got %+v", env.Error)
	}
	var st contracts.StatusSummary
	if err := json.Unmarshal(env.Data, &st); err != nil {
		t.Fatalf("unmarshal StatusSummary: %v", err)
	}
	if st.VaultInitialized || st.VaultUnlocked {
		t.Fatalf("expected uninitialized locked vault, got %+v", st)
	}
	if err := b.Unlock(canaryPass); err != nil {
		t.Fatalf("Unlock/init failed: %v", err)
	}
	stAfterUnlock := decodeEnvelope(t, b.StatusJSON())
	_ = json.Unmarshal(stAfterUnlock.Data, &st)
	if !st.VaultInitialized || !st.VaultUnlocked {
		t.Fatalf("expected initialized unlocked vault, got %+v", st)
	}
	if err := b.Lock(); err != nil {
		t.Fatalf("Lock failed: %v", err)
	}
	_ = b.Close()

	// Wrong passphrase must fail safely without leaking the wrong passphrase.
	wrongPass := "WrongSecretCanary998877"
	if _, err := NewBridge(dbPath, vaultPath, wrongPass); err == nil {
		t.Fatal("expected NewBridge with wrong passphrase to fail")
	} else if strings.Contains(err.Error(), wrongPass) {
		t.Fatalf("wrong passphrase leaked in error: %v", err)
	}

	// Correct passphrase unlocks cleanly.
	b2, err := NewBridge(dbPath, vaultPath, canaryPass)
	if err != nil {
		t.Fatalf("NewBridge unlock failed: %v", err)
	}
	defer func() { _ = b2.Close() }()
	env2 := decodeEnvelope(t, b2.StatusJSON())
	_ = json.Unmarshal(env2.Data, &st)
	if !st.VaultInitialized || !st.VaultUnlocked {
		t.Fatalf("expected unlocked vault on reopen, got %+v", st)
	}
}

func TestBridgeURnetworkApprovalDiagnosticsAuditAndCanary(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "bridge.db")
	vaultPath := filepath.Join(dir, "bridge_vault.enc")

	canaryVaultPass := "V7nM2xQ9kP4zL6wR1cT8bY"
	canaryURToken := "urn_F3kR8vM5qX2wL9nP4cT7"
	canaryProxyPass := "P5zX9mK2vQ7wL4nR8cT3bY"

	// Upstream HTTP proxy and target endpoint for end-to-end diagnostics testing.
	diagTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ip" {
			_, _ = io.WriteString(w, "203.0.113.55")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer diagTarget.Close()

	upstreamProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("uruser:"+canaryProxyPass))
		if r.Header.Get("Proxy-Authorization") != wantAuth {
			w.Header().Set("Proxy-Authenticate", `Basic realm="URProxy"`)
			http.Error(w, "unauthorized", http.StatusProxyAuthRequired)
			return
		}
		if strings.Contains(r.URL.String(), "/ip") {
			_, _ = io.WriteString(w, "203.0.113.55")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstreamProxy.Close()

	var mu sync.Mutex
	remoteClients := []map[string]any{}

	urServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+canaryURToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		defer mu.Unlock()

		switch r.URL.Path {
		case "/network/proxies":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"clients": remoteClients,
				"plan": map[string]any{
					"pro":                   false,
					"pro_features_enforced": true,
				},
			})
		case "/network/clients":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"clients": remoteClients,
			})
		case "/account/api-keys":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"api_keys": []map[string]any{
					{"id": "key_1", "name": "android-test", "create_time": "2026-12-08T00:00:00Z"},
				},
			})
		case "/network/auth-client":
			var req struct {
				Description string `json:"description"`
				DeviceName  string `json:"device_name"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			extID := "00000000-0000-0000-0000-000000000101"
			proxyCfg := map[string]any{
				"client_id":       extID,
				"https_proxy_url": strings.Replace(upstreamProxy.URL, "http://", "http://uruser:"+canaryProxyPass+"@", 1),
			}
			remoteClients = append(remoteClients, map[string]any{
				"client_id":           extID,
				"device_id":           "dev_101",
				"network_id":          "net_101",
				"description":         req.Description,
				"device_name":         req.DeviceName,
				"create_time":         "2026-12-08T00:00:00Z",
				"proxy_config_result": proxyCfg,
			})
			_ = json.NewEncoder(w).Encode(map[string]any{
				"client_id":           extID,
				"proxy_config_result": proxyCfg,
			})
		case "/network/remove-clients":
			remoteClients = nil
			_, _ = io.WriteString(w, `{}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer urServer.Close()

	b, err := newBridgeWithOptions(dbPath, vaultPath, canaryVaultPass, bridgeOptions{
		urBaseURL:     urServer.URL,
		allowLoopback: true,
	})
	if err != nil {
		t.Fatalf("newBridgeWithOptions failed: %v", err)
	}
	defer func() { _ = b.Close() }()

	var allOutputs []string
	record := func(raw string) rawEnvelope {
		allOutputs = append(allOutputs, raw)
		return decodeEnvelope(t, raw)
	}

	// 1. Add URnetwork provider requires approval first.
	addChal := record(b.AddURnetworkProviderJSON("UR Primary", canaryURToken, ""))
	if addChal.OK || addChal.Error == nil || addChal.Error.Code != pberrors.CodeApprovalRequired || addChal.Approval == nil {
		t.Fatalf("expected APPROVAL_REQUIRED for AddURnetworkProviderJSON, got %+v", addChal)
	}

	// List pending approvals and approve.
	listPend := record(b.ListApprovalsJSON("pending"))
	if !listPend.OK {
		t.Fatalf("ListApprovalsJSON failed: %+v", listPend.Error)
	}
	var approvals []contracts.ApprovalSummary
	if err := json.Unmarshal(listPend.Data, &approvals); err != nil || len(approvals) != 1 {
		t.Fatalf("expected 1 pending approval, got %v (err=%v)", approvals, err)
	}
	if approvals[0].ParamsHash == "" {
		t.Fatalf("expected non-empty params_hash")
	}

	approved := record(b.ApproveRequestJSON(addChal.Approval.ApprovalID, "biometric-confirmed"))
	if !approved.OK {
		t.Fatalf("ApproveRequestJSON failed: %+v", approved.Error)
	}

	addDone := record(b.AddURnetworkProviderJSON("UR Primary", canaryURToken, addChal.Approval.ApprovalID))
	if !addDone.OK {
		t.Fatalf("approved AddURnetworkProviderJSON failed: %+v", addDone.Error)
	}
	var provSum contracts.ProviderSummary
	if err := json.Unmarshal(addDone.Data, &provSum); err != nil || provSum.Kind != "urnetwork" {
		t.Fatalf("unexpected ProviderSummary: %s", string(addDone.Data))
	}

	// List providers and inspect live status.
	provList := record(b.ListProvidersJSON())
	if !provList.OK {
		t.Fatalf("ListProvidersJSON failed: %+v", provList.Error)
	}
	provStatus := record(b.ProviderStatusJSON(provSum.ID))
	if !provStatus.OK {
		t.Fatalf("ProviderStatusJSON failed: %+v", provStatus.Error)
	}

	// 2. Create HTTPS proxy requires approval, then succeeds.
	createChal := record(b.CreateHTTPSProxyJSON(provSum.ID, "mobile-exit", "de-fra", "", false))
	if createChal.OK || createChal.Approval == nil || createChal.Error.Code != pberrors.CodeApprovalRequired {
		t.Fatalf("expected APPROVAL_REQUIRED for CreateHTTPSProxyJSON, got %+v", createChal)
	}
	_ = record(b.ApproveRequestJSON(createChal.Approval.ApprovalID, "biometric-confirmed"))
	createDone := record(b.CreateHTTPSProxyJSON(provSum.ID, "mobile-exit", "de-fra", createChal.Approval.ApprovalID, false))
	if !createDone.OK {
		t.Fatalf("approved CreateHTTPSProxyJSON failed: %+v", createDone.Error)
	}
	var pxSum contracts.ProxySummary
	if err := json.Unmarshal(createDone.Data, &pxSum); err != nil || pxSum.ProxyID == "" {
		t.Fatalf("unexpected ProxySummary: %s", string(createDone.Data))
	}

	pxList := record(b.ListProxiesJSON(provSum.ID))
	if !pxList.OK {
		t.Fatalf("ListProxiesJSON failed: %+v", pxList.Error)
	}

	// 3. Test proxy & run diagnostics through the mock upstream proxy.
	testRes := record(b.TestProxyJSON(pxSum.ProxyID, diagTarget.URL+"/ip"))
	if !testRes.OK {
		t.Fatalf("TestProxyJSON failed: %+v", testRes.Error)
	}

	diagRes := record(b.RunDiagnosticsJSON(pxSum.ProxyID, diagTarget.URL+"/204", diagTarget.URL+"/ip", "none", 2, true))
	if !diagRes.OK {
		t.Fatalf("RunDiagnosticsJSON failed: %+v", diagRes.Error)
	}
	var diagRep contracts.DiagnosticsReport
	if err := json.Unmarshal(diagRes.Data, &diagRep); err != nil {
		t.Fatalf("unmarshal DiagnosticsReport: %v", err)
	}
	if diagRep.Status != "healthy" || diagRep.ExitIP != "203.0.113.55" || diagRep.SamplesSucceeded != 2 {
		t.Fatalf("unexpected diagnostics report: %+v", diagRep)
	}

	histRes := record(b.DiagnosticsHistoryJSON(pxSum.ProxyID, 10))
	if !histRes.OK {
		t.Fatalf("DiagnosticsHistoryJSON failed: %+v", histRes.Error)
	}

	// 4. Delete proxy enforces ScopeDestructive approval, supports denial, and succeeds when approved.
	delChal1 := record(b.DeleteProxyJSON(pxSum.ProxyID, ""))
	if delChal1.OK || delChal1.Approval == nil || delChal1.Approval.Scope != contracts.ScopeDestructive {
		t.Fatalf("expected destructive pending approval, got %+v", delChal1)
	}
	denied := record(b.DenyRequestJSON(delChal1.Approval.ApprovalID, "user cancelled"))
	if !denied.OK {
		t.Fatalf("DenyRequestJSON failed: %+v", denied.Error)
	}
	delWithDenied := record(b.DeleteProxyJSON(pxSum.ProxyID, delChal1.Approval.ApprovalID))
	if delWithDenied.OK {
		t.Fatal("denied approval must not allow proxy deletion")
	}

	delChal2 := record(b.DeleteProxyJSON(pxSum.ProxyID, ""))
	if delChal2.OK || delChal2.Approval == nil {
		t.Fatalf("expected second pending approval, got %+v", delChal2)
	}
	_ = record(b.ApproveRequestJSON(delChal2.Approval.ApprovalID, "biometric delete confirmed"))
	delDone := record(b.DeleteProxyJSON(pxSum.ProxyID, delChal2.Approval.ApprovalID))
	if !delDone.OK {
		t.Fatalf("approved DeleteProxyJSON failed: %+v", delDone.Error)
	}

	// 5. Verify tamper-evident audit chain.
	auditRes := record(b.VerifyAuditJSON())
	if !auditRes.OK {
		t.Fatalf("VerifyAuditJSON failed: %+v", auditRes.Error)
	}
	var ver contracts.AuditVerifyResult
	if err := json.Unmarshal(auditRes.Data, &ver); err != nil || !ver.Valid || ver.CheckedCount == 0 {
		t.Fatalf("unexpected AuditVerifyResult: %+v", ver)
	}

	// 6. Canary secret isolation check across ALL bridge JSON outputs AND SQLite database file.
	dbRaw, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatalf("ReadFile dbPath: %v", err)
	}
	surface := strings.Join(allOutputs, "\n") + "\n" + string(dbRaw)
	assertNoCanaryLeaks(t, surface, canaryVaultPass, canaryURToken, canaryProxyPass)
}

func TestBridgeLocalStandardAndWireGuardIsolation(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "local.db")
	vaultPath := filepath.Join(dir, "local_vault.enc")

	canaryVaultPass := "L8nM4xQ2kP7zR5wV3cT9bY"
	canaryStdUser := "stduser9911"
	canaryStdPass := "S4kR8vM2qX7wL5nP9cT3"
	canaryWGPriv := base64.StdEncoding.EncodeToString([]byte("CANARY_WG_PRIV_KEY_0123456789ABC"))
	canaryWGPsk := base64.StdEncoding.EncodeToString([]byte("CANARY_WG_PRESHARED_KEY_01234567"))
	peerPub := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 32))

	b, err := NewBridge(dbPath, vaultPath, canaryVaultPass)
	if err != nil {
		t.Fatalf("NewBridge failed: %v", err)
	}
	defer func() { _ = b.Close() }()

	var outputs []string
	approveAndRun := func(fn func(approvalID string) string) rawEnvelope {
		chal := decodeEnvelope(t, fn(""))
		outputs = append(outputs, string(chal.Data))
		if chal.OK || chal.Approval == nil {
			t.Fatalf("expected approval challenge, got %+v", chal)
		}
		app := decodeEnvelope(t, b.ApproveRequestJSON(chal.Approval.ApprovalID, "test-approved"))
		if !app.OK {
			t.Fatalf("ApproveRequestJSON failed: %+v", app.Error)
		}
		resRaw := fn(chal.Approval.ApprovalID)
		outputs = append(outputs, resRaw)
		res := decodeEnvelope(t, resRaw)
		if !res.OK {
			t.Fatalf("approved call failed: %+v", res.Error)
		}
		return res
	}

	// Standard provider + proxy URL import
	stdProvEnv := approveAndRun(func(id string) string {
		return b.AddLocalProviderJSON("standard", "My Standard", id)
	})
	var stdProv contracts.ProviderSummary
	_ = json.Unmarshal(stdProvEnv.Data, &stdProv)

	stdURL := "https://" + canaryStdUser + ":" + canaryStdPass + "@203.0.113.10:8443"
	_ = approveAndRun(func(id string) string {
		return b.ImportStandardProxyJSON(stdProv.ID, "manual-edge", stdURL, id)
	})

	// WireGuard provider + .conf import + redacted export
	wgProvEnv := approveAndRun(func(id string) string {
		return b.AddLocalProviderJSON("wireguard", "My WireGuard", id)
	})
	var wgProv contracts.ProviderSummary
	_ = json.Unmarshal(wgProvEnv.Data, &wgProv)

	wgConf := "[Interface]\nPrivateKey = " + canaryWGPriv + "\nAddress = 10.7.0.2/32\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = " + peerPub + "\nPresharedKey = " + canaryWGPsk + "\nEndpoint = 198.51.100.42:51820\nAllowedIPs = 0.0.0.0/0\n"
	wgImportEnv := approveAndRun(func(id string) string {
		return b.ImportWireGuardProfileJSON(wgProv.ID, "wg-home", wgConf, id)
	})
	var wgProxy contracts.ProxySummary
	_ = json.Unmarshal(wgImportEnv.Data, &wgProxy)

	listRaw := b.ListProxiesJSON("")
	outputs = append(outputs, listRaw)
	exportRaw := b.ExportProfileRedactedJSON(wgProxy.ProxyID)
	outputs = append(outputs, exportRaw)
	exportEnv := decodeEnvelope(t, exportRaw)
	if !exportEnv.OK || !strings.Contains(string(exportEnv.Data), "[REDACTED]") {
		t.Fatalf("expected [REDACTED] in wireguard export, got %s", exportRaw)
	}

	dbRaw, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatalf("ReadFile dbPath: %v", err)
	}
	surface := strings.Join(outputs, "\n") + "\n" + string(dbRaw)
	assertNoCanaryLeaks(t, surface, canaryVaultPass, canaryStdUser, canaryStdPass, canaryWGPriv, canaryWGPsk)
}
