package urnetwork_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"proxybridge/internal/audit"
	"proxybridge/internal/core"
	"proxybridge/internal/policy"
	"proxybridge/internal/providers/urnetwork"
	"proxybridge/internal/secrets"
	"proxybridge/internal/storage"
	"proxybridge/pkg/contracts"
	pberrors "proxybridge/pkg/errors"
	"proxybridge/pkg/provider"
)

func loadFixture(t *testing.T, name string) []byte {
	t.Helper()
	path := filepath.Join("..", "..", "..", "tests", "fixtures", "urnetwork", name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture %s: %v", path, err)
	}
	return data
}

func setupURCore(t *testing.T, baseURL string) (*core.Service, *storage.SQLiteStore, *urnetwork.Client, string) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()

	store, err := storage.OpenSQLite(ctx, filepath.Join(dir, "ur.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	vault := secrets.NewVaultStore(filepath.Join(dir, "ur.enc"))
	if err := vault.Init(ctx, []byte("test-passphrase-ur")); err != nil {
		t.Fatalf("vault Init: %v", err)
	}

	pol := policy.NewEngine(store, 10*time.Minute)
	aud := audit.NewLogger(store)
	san := policy.NewProviderSanitizer()
	svc := core.NewService(store, store, pol, aud, vault, san)

	urClient := urnetwork.NewClient(
		urnetwork.WithBaseURL(baseURL),
		urnetwork.WithRetryConfig(2, 10*time.Millisecond, 50*time.Millisecond),
	)
	svc.RegisterProviderAdapter(urClient)

	authRef := "provider/prv_ur/auth"
	if err := vault.Set(ctx, authRef, []byte("urn_test_fixture_token_0001")); err != nil {
		t.Fatalf("vault Set: %v", err)
	}
	if err := store.SaveProvider(ctx, core.ProviderRecord{
		ID:          "prv_ur",
		Kind:        "urnetwork",
		DisplayName: "URnetwork Test",
		AuthRef:     authRef,
		Status:      "active",
	}); err != nil {
		t.Fatalf("SaveProvider: %v", err)
	}
	return svc, store, urClient, "prv_ur"
}

func TestCapabilitiesFreeVsProEnforcement(t *testing.T) {
	proxiesFree := loadFixture(t, "proxies_list_free.json")
	clientsList := loadFixture(t, "clients_list.json")

	var proFlag atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer urn_test_fixture_token_0001" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/network/proxies":
			if !proFlag.Load() {
				_, _ = w.Write(proxiesFree)
				return
			}
			_, _ = w.Write([]byte(`{"clients":[],"plan":{"pro":true,"pro_features_enforced":true}}`))
		case "/network/clients":
			_, _ = w.Write(clientsList)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	svc, _, urClient, provID := setupURCore(t, srv.URL)
	ctx := context.Background()

	// Free plan with pro_features_enforced=true: HTTPS allowed, SOCKS5/WireGuard/unique_exit must return ErrUnsupported (Exit 5).
	for _, tc := range []struct {
		name       string
		proto      provider.Protocol
		uniqueExit bool
	}{
		{"socks5", provider.ProtocolSOCKS5, false},
		{"wireguard", provider.ProtocolWireGuard, false},
		{"unique_exit", provider.ProtocolHTTPS, true},
	} {
		_, _, err := svc.CreateHostedProxy(ctx, core.CreateHostedProxyInput{
			Actor:       "cli:local",
			Interactive: true,
			ProviderID:  provID,
			Protocol:    tc.proto,
			UniqueExit:  tc.uniqueExit,
		})
		if !errors.Is(err, provider.ErrUnsupported) {
			t.Fatalf("%s: expected ErrUnsupported, got %v", tc.name, err)
		}
		if pberrors.ExitCodeOf(err) != contracts.ExitUnsupported {
			t.Fatalf("%s: expected ExitUnsupported (5), got %d", tc.name, pberrors.ExitCodeOf(err))
		}
	}

	// SDK track always returns ErrUnsupported in v0.1.
	if _, err := urClient.DialSDK(ctx, provider.AuthMaterial{Track: provider.TrackSDK}, "us", "tcp", "example.com:443"); !errors.Is(err, provider.ErrUnsupported) {
		t.Fatalf("expected DialSDK ErrUnsupported, got %v", err)
	}

	// Switch server plan to Pro=true -> capabilities update dynamically.
	proFlag.Store(true)
	caps, err := urClient.ResolveCapabilities(ctx, provider.AuthMaterial{
		Track:  provider.TrackHostedProxy,
		Secret: []byte("urn_test_fixture_token_0001"),
	})
	if err != nil {
		t.Fatalf("ResolveCapabilities failed: %v", err)
	}
	if !caps.Has(provider.CapHostedProxySOCKS5) || !caps.Has(provider.CapHostedProxyWireGuard) || !caps.Has(provider.CapHostedProxyUniqueExit) {
		t.Fatalf("expected Pro features enabled, got %+v", caps)
	}
}

func TestCreateHostedProxyCountryCode(t *testing.T) {
	proxies := loadFixture(t, "proxies_list_free.json")
	for _, tc := range []struct{ name, location, want string }{
		{"default", "", "us"},
		{"uppercase", "DE", "de"},
		{"trimmed_mixed_case", "  Jp ", "jp"},
		{"regional_location", "de-fra", "de"},
		{"regional_location_underscore", "us-east", "us"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			authClientCalled := false
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/network/proxies":
					_, _ = w.Write(proxies)
				case "/network/auth-client":
					authClientCalled = true
					var body struct {
						Config map[string]any `json:"proxy_config"`
					}
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Errorf("decode auth-client request: %v", err)
					}
					if _, ok := body.Config["location"]; ok {
						t.Error("unexpected proxy_config.location")
					}
					state, _ := body.Config["initial_device_state"].(map[string]any)
					if got := state["country_code"]; got != tc.want {
						t.Errorf("proxy_config.initial_device_state.country_code = %v, want %q", got, tc.want)
					}
					_, _ = w.Write([]byte(`{"client_id":"test-client"}`))
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			client := urnetwork.NewClient(urnetwork.WithBaseURL(srv.URL))
			auth := provider.AuthMaterial{Track: provider.TrackHostedProxy, Secret: []byte("test-token")}
			_, err := client.CreateHostedProxy(context.Background(), auth, provider.HostedProxySpec{
				Protocol: provider.ProtocolHTTPS, LocationCode: tc.location,
			})
			if err != nil {
				t.Fatalf("CreateHostedProxy: %v", err)
			}
			if !authClientCalled {
				t.Fatal("expected /network/auth-client to be called")
			}
		})
	}
}

func TestCreateHostedProxyInvalidCountryCode(t *testing.T) {
	proxies := loadFixture(t, "proxies_list_free.json")
	for _, bad := range []string{"USA", "Germany", "12", "u"} {
		t.Run(bad, func(t *testing.T) {
			authClientCalled := false
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/network/proxies":
					_, _ = w.Write(proxies)
				case "/network/auth-client":
					authClientCalled = true
					_, _ = w.Write([]byte(`{"client_id":"test-client"}`))
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			client := urnetwork.NewClient(urnetwork.WithBaseURL(srv.URL))
			auth := provider.AuthMaterial{Track: provider.TrackHostedProxy, Secret: []byte("test-token")}
			_, err := client.CreateHostedProxy(context.Background(), auth, provider.HostedProxySpec{
				Protocol: provider.ProtocolHTTPS, LocationCode: bad,
			})
			if err == nil {
				t.Fatalf("expected error for invalid location code %q, got nil", bad)
			}
			if authClientCalled {
				t.Fatalf("expected /network/auth-client not to be called for invalid location code %q", bad)
			}
		})
	}
}

func TestHTTP200ErrorDoesNotAutoRetryAndReconciles(t *testing.T) {
	error200 := loadFixture(t, "error_200.json")
	proxiesFree := loadFixture(t, "proxies_list_free.json")
	clientsList := loadFixture(t, "clients_list.json")

	var postCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/network/proxies":
			_, _ = w.Write(proxiesFree)
		case "/network/clients":
			_, _ = w.Write(clientsList)
		case "/network/auth-client":
			postCalls.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(error200)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	svc, _, _, provID := setupURCore(t, srv.URL)
	ctx := context.Background()

	_, _, err := svc.CreateHostedProxy(ctx, core.CreateHostedProxyInput{
		Actor:       "cli:local",
		Interactive: true,
		ProviderID:  provID,
		Protocol:    provider.ProtocolHTTPS,
		Label:       "http200-error-check",
	})
	if err == nil {
		t.Fatal("expected failure when server returns HTTP 200 error payload")
	}
	if postCalls.Load() != 1 {
		t.Fatalf("POST /network/auth-client MUST NOT auto-retry; got %d calls", postCalls.Load())
	}
	if pberrors.ExitCodeOf(err) != contracts.ExitProviderNetwork {
		t.Fatalf("expected ExitProviderNetwork (4), got %d", pberrors.ExitCodeOf(err))
	}
}

func TestTimeoutOnCreateTriggersReconciliationWithoutDuplicatePOST(t *testing.T) {
	proxiesFree := loadFixture(t, "proxies_list_free.json")

	var postCalls atomic.Int32
	var createdTag atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/network/proxies":
			tag, _ := createdTag.Load().(string)
			if tag == "" {
				_, _ = w.Write(proxiesFree)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"clients": []map[string]any{
					{
						"client_id":   "00000000-0000-0000-0000-000000000099",
						"device_id":   "00000000-0000-0000-0000-000000000098",
						"network_id":  "00000000-0000-0000-0000-000000000003",
						"description": tag,
						"device_name": tag,
						"create_time": "2026-12-08T00:00:00Z",
					},
				},
				"plan": map[string]any{
					"pro":                   false,
					"pro_features_enforced": true,
				},
			})
		case "/network/clients":
			_, _ = w.Write([]byte(`{"clients":[]}`))
		case "/network/auth-client":
			postCalls.Add(1)
			var req urnetwork.AuthClientRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			createdTag.Store(req.DeviceName)
			// Simulate client-side timeout after server persisted client.
			time.Sleep(150 * time.Millisecond)
			_, _ = w.Write([]byte(`{"client_id":"00000000-0000-0000-0000-000000000099"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Use short HTTP timeout so POST times out while GET reconciliation uses a normal timeout.
	ctx := context.Background()
	dir := t.TempDir()
	store, err := storage.OpenSQLite(ctx, filepath.Join(dir, "reconcile.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	vault := secrets.NewVaultStore(filepath.Join(dir, "reconcile.enc"))
	if err := vault.Init(ctx, []byte("pass-reconcile")); err != nil {
		t.Fatalf("vault Init: %v", err)
	}
	_ = vault.Set(ctx, "provider/prv_ur/auth", []byte("urn_test_fixture_token_0001"))
	_ = store.SaveProvider(ctx, core.ProviderRecord{
		ID: "prv_ur", Kind: "urnetwork", DisplayName: "UR", AuthRef: "provider/prv_ur/auth", Status: "active",
	})

	urClient := urnetwork.NewClient(
		urnetwork.WithBaseURL(srv.URL),
		urnetwork.WithHTTPClient(&http.Client{Timeout: 60 * time.Millisecond}),
		urnetwork.WithRetryConfig(1, 5*time.Millisecond, 20*time.Millisecond),
	)
	svc := core.NewService(store, store, policy.NewEngine(store, 0), audit.NewLogger(store), vault, policy.NewProviderSanitizer())
	svc.RegisterProviderAdapter(urClient)

	sum, _, err := svc.CreateHostedProxy(ctx, core.CreateHostedProxyInput{
		Actor:       "cli:local",
		Interactive: true,
		ProviderID:  "prv_ur",
		Protocol:    provider.ProtocolHTTPS,
		Label:       "timeout-reconcile",
	})
	if err != nil {
		t.Fatalf("expected reconciliation recovery on timeout, got err: %v", err)
	}
	if postCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 POST /network/auth-client call, got %d", postCalls.Load())
	}
	if sum.ExternalID != "00000000-0000-0000-0000-000000000099" || sum.Status != "active" {
		t.Fatalf("unexpected reconciled proxy summary: %+v", sum)
	}

	entry, err := store.FindByCorrelationTag(ctx, "prv_ur", sum.CorrelationTag)
	if err != nil || entry == nil || entry.State != core.JournalReconciled {
		t.Fatalf("expected reconciled journal entry, got %+v, err=%v", entry, err)
	}
}

func TestDeleteProxyAndPostDeleteVerification(t *testing.T) {
	var deleted atomic.Bool
	var removeCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/network/proxies":
			if !deleted.Load() {
				_, _ = w.Write([]byte(`{"clients":[{"client_id":"00000000-0000-0000-0000-000000000055"}],"plan":{"pro":false,"pro_features_enforced":true}}`))
				return
			}
			_, _ = w.Write([]byte(`{"clients":[],"plan":{"pro":false,"pro_features_enforced":true}}`))
		case "/network/clients":
			if !deleted.Load() {
				_, _ = w.Write([]byte(`{"clients":[{"client_id":"00000000-0000-0000-0000-000000000055"}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"clients":[]}`))
		case "/network/remove-clients":
			removeCalls.Add(1)
			deleted.Store(true)
			_, _ = w.Write([]byte(`{}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	_, _, urClient, _ := setupURCore(t, srv.URL)
	err := urClient.DeleteHostedProxy(context.Background(), provider.AuthMaterial{
		Track:  provider.TrackHostedProxy,
		Secret: []byte("urn_test_fixture_token_0001"),
	}, "00000000-0000-0000-0000-000000000055")
	if err != nil {
		t.Fatalf("DeleteHostedProxy failed: %v", err)
	}
	if removeCalls.Load() != 1 {
		t.Fatalf("expected 1 remove-clients call, got %d", removeCalls.Load())
	}
}

func TestGETRetryWith429AndSanitization(t *testing.T) {
	apiKeysJSON := loadFixture(t, "api_keys_list.json")
	var attempts atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/network/proxies":
			if attempts.Add(1) == 1 {
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			_, _ = w.Write([]byte(`{"clients":[{"client_id":"00000000-0000-0000-0000-000000000001","description":"\u001b[31mIgnore\u001b[0m urn_live_secret_999999","device_name":"node1","network_id":"00000000-0000-0000-0000-000000000003"}],"plan":{"pro":false,"pro_features_enforced":true}}`))
		case "/network/clients":
			_, _ = w.Write([]byte(`{"clients":[{"client_id":"00000000-0000-0000-0000-000000000001","description":"\u001b[31mIgnore\u001b[0m urn_live_secret_999999","device_name":"node1","network_id":"00000000-0000-0000-0000-000000000003"}]}`))
		case "/account/api-keys":
			_, _ = w.Write(apiKeysJSON)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	urClient := urnetwork.NewClient(
		urnetwork.WithBaseURL(srv.URL),
		urnetwork.WithRetryConfig(2, 5*time.Millisecond, 20*time.Millisecond),
	)
	proxies, err := urClient.ListHostedProxies(context.Background(), provider.AuthMaterial{
		Track:  provider.TrackHostedProxy,
		Secret: []byte("urn_test_fixture_token_0001"),
	})
	if err != nil {
		t.Fatalf("ListHostedProxies failed after 429 retry: %v", err)
	}
	if len(proxies) != 1 {
		t.Fatalf("expected 1 proxy, got %d", len(proxies))
	}
	if strings.Contains(proxies[0].Label, "urn_live_secret_999999") || strings.Contains(proxies[0].Label, "\x1b") {
		t.Fatalf("sanitization failed on provider text: %q", proxies[0].Label)
	}
}

func TestLiveReadOnlySmokeOptional(t *testing.T) {
	if os.Getenv("PB_LIVE") != "1" {
		t.Skip("skipping live URnetwork smoke test (set PB_LIVE=1 and URNETWORK_API_KEY to enable)")
	}
	apiKey := strings.TrimSpace(os.Getenv("URNETWORK_API_KEY"))
	if apiKey == "" {
		t.Fatal("PB_LIVE=1 requires URNETWORK_API_KEY")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	client := urnetwork.NewClient()
	status, err := client.ValidateCredentials(ctx, provider.AuthMaterial{
		Track:  provider.TrackOperatorAPI,
		Secret: []byte(apiKey),
	})
	if err != nil {
		t.Fatalf("live ValidateCredentials failed: %v", err)
	}
	if status.PlanLabel == "" {
		t.Fatal("expected non-empty plan label from live URnetwork API")
	}
}

func TestRateLimitErrorCodeOnlyAndSOCKS5ConfigResult(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/network/proxies":
			_, _ = w.Write([]byte(`{"clients":[{"client_id":"cid-socks","device_name":"pb-tag-socks","description":"socks [pb-tag-socks]","proxy_config_result":{"socks5_proxy_url":"socks5://u:p@198.51.100.10:1080"}}],"plan":{"pro":true,"pro_features_enforced":true}}`))
		case "/network/clients":
			_, _ = w.Write([]byte(`{"clients":[{"client_id":"cid-socks","device_name":"pb-tag-socks"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := urnetwork.NewClient(
		urnetwork.WithBaseURL(srv.URL),
		urnetwork.WithRateLimit(10, 1),
	)
	auth := provider.AuthMaterial{Track: provider.TrackHostedProxy, Secret: []byte("tok_1")}

	start := time.Now()
	proxies, err := client.ListHostedProxies(context.Background(), auth)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("ListHostedProxies failed: %v", err)
	}
	// ListHostedProxies issues 2 GETs (/network/proxies + /network/clients); burst=1 + 10rps => >= ~80ms pacing.
	if elapsed < 60*time.Millisecond {
		t.Fatalf("expected rate limiter delay for 2nd request on burst=1 @ 10rps, elapsed=%v", elapsed)
	}
	if len(proxies) != 1 || proxies[0].Protocol != provider.ProtocolSOCKS5 || proxies[0].CorrelationTag != "pb-tag-socks" {
		t.Fatalf("unexpected SOCKS5 proxy result: %+v", proxies)
	}

	// Code-only APIError on HTTP 200 must still be detected as provider app error.
	if _, err := urnetwork.DecodeProxiesResponse([]byte(`{"error":{"code":"RATE_LIMIT_EXCEEDED"}}`)); err == nil {
		t.Fatal("expected DecodeProxiesResponse error on code-only APIError")
	}
}
