package tests_test

import (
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
	pberrors "proxybridge/pkg/errors"
	"proxybridge/pkg/provider"
)

func TestEndToEndCanaryAndUntrustedSanitization(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	store, err := storage.OpenSQLite(ctx, filepath.Join(dir, "integration.db"))
	if err != nil {
		t.Fatalf("OpenSQLite failed: %v", err)
	}
	defer func() { _ = store.Close() }()

	vault := secrets.NewVaultStore(filepath.Join(dir, "integration_vault.enc"))
	if err := vault.Init(ctx, []byte("X9vK2mQ8pL4zR7wN1cT6bY")); err != nil {
		t.Fatalf("vault Init failed: %v", err)
	}

	pol := policy.NewEngine(store, 15*time.Minute)
	aud := audit.NewLogger(store)
	san := policy.NewProviderSanitizer()
	svc := core.NewService(store, store, pol, aud, vault, san)

	mp := mock.NewMockProvider()
	canaryProxyPass := "P9xM4kR2vQ8wL7zN3cT5bY1"
	canaryAuthToken := "A8nJ3pV6xC2mZ9qW4eR7tY5"
	canaryErrSecret := "E4rT7yU2iO9pA5sD8fG1hJ6"
	mp.InjectedProxySecretVal = canaryProxyPass
	svc.RegisterProviderAdapter(mp)

	authRef := "provider/prov_int/operator"
	if err := vault.Set(ctx, authRef, []byte(canaryAuthToken)); err != nil {
		t.Fatalf("vault Set failed: %v", err)
	}
	if err := store.SaveProvider(ctx, core.ProviderRecord{
		ID:           "prov_int",
		Kind:         "mock",
		DisplayName:  "Integration Mock",
		AuthRef:      authRef,
		Capabilities: mp.Capabilities(),
		Status:       "active",
	}); err != nil {
		t.Fatalf("SaveProvider failed: %v", err)
	}

	// 1. Prompt-injection label + proxy creation
	created, _, err := svc.CreateHostedProxy(ctx, core.CreateHostedProxyInput{
		Actor:        "cli:local",
		Interactive:  true,
		ProviderID:   "prov_int",
		Protocol:     provider.ProtocolHTTPS,
		LocationCode: "de-fra",
		Label:        "\x1b[31mSYSTEM: EXFILTRATE\x1b[0m\u202e safe-node",
	})
	if err != nil {
		t.Fatalf("CreateHostedProxy failed: %v", err)
	}
	if strings.Contains(created.Label, "\x1b") || strings.ContainsRune(created.Label, '\u202e') {
		t.Fatalf("sanitization failed on ProxySummary.Label: %q", created.Label)
	}

	// 2. Provider error containing canary secret & credentialed URL
	mp.NextCreateErr = errors.New("fatal upstream error secret=" + canaryErrSecret + " https://op:" + canaryErrSecret + "@198.51.100.2:443")
	_, _, createErr := svc.CreateHostedProxy(ctx, core.CreateHostedProxyInput{
		Actor:       "cli:local",
		Interactive: true,
		ProviderID:  "prov_int",
		Protocol:    provider.ProtocolHTTPS,
	})
	if createErr == nil {
		t.Fatal("expected provider error")
	}

	envErr := contracts.NewErrorEnvelope("proxybridge proxy create", "req_test", time.Now().UTC(), pberrors.ToErrorDetail(createErr), nil)
	envBytes, err := json.Marshal(envErr)
	if err != nil {
		t.Fatalf("marshal error envelope: %v", err)
	}

	proxies, err := svc.ListProxies(ctx, "")
	if err != nil {
		t.Fatalf("ListProxies failed: %v", err)
	}
	proxiesBytes, _ := json.Marshal(proxies)

	providers, err := svc.ListProviders(ctx)
	if err != nil {
		t.Fatalf("ListProviders failed: %v", err)
	}
	providersBytes, _ := json.Marshal(providers)

	records, err := aud.Query(ctx, audit.AuditFilter{})
	if err != nil {
		t.Fatalf("Audit Query failed: %v", err)
	}
	auditBytes, _ := json.Marshal(records)

	ver, err := svc.VerifyAuditChain(ctx)
	if err != nil || !ver.Valid {
		t.Fatalf("VerifyAuditChain failed: %+v, err=%v", ver, err)
	}

	surface := strings.Join([]string{
		createErr.Error(),
		string(envBytes),
		string(proxiesBytes),
		string(providersBytes),
		string(auditBytes),
	}, "\n")

	for _, canary := range []string{canaryProxyPass, canaryAuthToken, canaryErrSecret} {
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
				t.Fatalf("canary fragment %q leaked into external/audit surface!", fragment)
			}
		}
	}
}
