package tests_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"proxybridge/internal/audit"
	"proxybridge/internal/core"
	"proxybridge/internal/policy"
	"proxybridge/internal/providers/mock"
	"proxybridge/internal/providers/standard"
	"proxybridge/internal/providers/urnetwork"
	"proxybridge/internal/providers/wireguard"
	"proxybridge/internal/proxy"
	"proxybridge/internal/secrets"
	"proxybridge/internal/storage"
	"proxybridge/pkg/contracts"
	pberrors "proxybridge/pkg/errors"
	"proxybridge/pkg/provider"
)

type contractCase struct {
	name            string
	makeProvider    func(t *testing.T) provider.Provider
	authSecret      string
	createProtocol  provider.Protocol
	unsupportedOp   func(ctx context.Context, svc *core.Service, provID string) error
	importPayload   []byte
	importProtocol  provider.Protocol
	canarySubstring string
}

func randomB64Key32(t *testing.T) string {
	t.Helper()
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return base64.StdEncoding.EncodeToString(b[:])
}

func TestSharedProviderContractSuite(t *testing.T) {
	wgPriv := randomB64Key32(t)
	wgPub := randomB64Key32(t)
	wgPSK := randomB64Key32(t)

	cases := []contractCase{
		{
			name: "mock",
			makeProvider: func(t *testing.T) provider.Provider {
				mp := mock.NewMockProvider()
				mp.InjectedProxySecretVal = "MOCK_CONTRACT_PASS_998811"
				return mp
			},
			authSecret:      "MOCK_AUTH_CANARY_776655",
			createProtocol:  provider.ProtocolHTTPS,
			canarySubstring: "MOCK_CONTRACT_PASS_998811",
			unsupportedOp: func(ctx context.Context, svc *core.Service, provID string) error {
				_, _, err := svc.CreateHostedProxy(ctx, core.CreateHostedProxyInput{
					Actor:       "cli:local",
					Interactive: true,
					ProviderID:  provID,
					Protocol:    provider.ProtocolWireGuard,
				})
				return err
			},
		},
		{
			name: "urnetwork",
			makeProvider: func(t *testing.T) provider.Provider {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					switch r.URL.Path {
					case "/network/proxies":
						_, _ = w.Write([]byte(`{"clients":[],"plan":{"pro":false,"pro_features_enforced":true}}`))
					case "/network/clients":
						_, _ = w.Write([]byte(`{"clients":[]}`))
					case "/account/api-keys":
						_, _ = w.Write([]byte(`{"api_keys":[]}`))
					case "/network/auth-client":
						_, _ = w.Write([]byte(`{"client_id":"00000000-0000-0000-0000-000000000777","proxy_config_result":{"client_id":"00000000-0000-0000-0000-000000000777","https_proxy_url":"https://u:UR_CONTRACT_PASS_445566@198.51.100.5:443"}}`))
					default:
						http.NotFound(w, r)
					}
				}))
				t.Cleanup(srv.Close)
				return urnetwork.NewClient(urnetwork.WithBaseURL(srv.URL))
			},
			authSecret:      "urn_UR_CONTRACT_KEY_112233",
			createProtocol:  provider.ProtocolHTTPS,
			canarySubstring: "UR_CONTRACT_PASS_445566",
			unsupportedOp: func(ctx context.Context, svc *core.Service, provID string) error {
				_, _, err := svc.CreateHostedProxy(ctx, core.CreateHostedProxyInput{
					Actor:       "cli:local",
					Interactive: true,
					ProviderID:  provID,
					Protocol:    provider.ProtocolSOCKS5,
				})
				return err
			},
		},
		{
			name: "standard",
			makeProvider: func(_ *testing.T) provider.Provider {
				return standard.NewProvider()
			},
			importProtocol:  provider.ProtocolSOCKS5,
			importPayload:   []byte("socks5://stduser:STD_CONTRACT_PASS_332211@198.51.100.30:1080"),
			canarySubstring: "STD_CONTRACT_PASS_332211",
			unsupportedOp: func(ctx context.Context, svc *core.Service, provID string) error {
				_, _, err := svc.CreateHostedProxy(ctx, core.CreateHostedProxyInput{
					Actor:       "cli:local",
					Interactive: true,
					ProviderID:  provID,
					Protocol:    provider.ProtocolHTTPS,
				})
				return err
			},
		},
		{
			name: "wireguard",
			makeProvider: func(_ *testing.T) provider.Provider {
				return wireguard.NewProvider()
			},
			importProtocol:  provider.ProtocolWireGuard,
			importPayload:   []byte("[Interface]\nPrivateKey = " + wgPriv + "\nAddress = 10.77.0.2/32\n[Peer]\nPublicKey = " + wgPub + "\nPresharedKey = " + wgPSK + "\nEndpoint = 203.0.113.9:51820\nAllowedIPs = 0.0.0.0/0\n"),
			canarySubstring: wgPriv,
			unsupportedOp: func(ctx context.Context, svc *core.Service, provID string) error {
				_, _, err := svc.CreateHostedProxy(ctx, core.CreateHostedProxyInput{
					Actor:       "cli:local",
					Interactive: true,
					ProviderID:  provID,
					Protocol:    provider.ProtocolHTTPS,
				})
				return err
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			dir := t.TempDir()

			store, err := storage.OpenSQLite(ctx, filepath.Join(dir, "contract.db"))
			if err != nil {
				t.Fatalf("OpenSQLite: %v", err)
			}
			defer func() { _ = store.Close() }()

			vault := secrets.NewVaultStore(filepath.Join(dir, "contract.enc"))
			if err := vault.Init(ctx, []byte("contract-vault-pass")); err != nil {
				t.Fatalf("vault Init: %v", err)
			}

			pol := policy.NewEngine(store, 10*time.Minute)
			aud := audit.NewLogger(store)
			san := policy.NewProviderSanitizer()
			svc := core.NewService(store, store, pol, aud, vault, san)

			p := tc.makeProvider(t)
			svc.RegisterProviderAdapter(p)

			if p.Kind() == "" {
				t.Fatal("provider Kind() must not be empty")
			}
			caps := p.Capabilities()
			if caps.Supported == nil {
				t.Fatal("provider Capabilities().Supported must not be nil")
			}

			// 1. DialSDK must return ErrUnsupported (Exit Code 5) when CapSDKSession is false.
			if !caps.Has(provider.CapSDKSession) {
				_, sdkErr := p.DialSDK(ctx, provider.AuthMaterial{Track: provider.TrackSDK}, "us", "tcp", "example.com:443")
				if !errors.Is(sdkErr, provider.ErrUnsupported) {
					t.Fatalf("expected DialSDK ErrUnsupported, got %v", sdkErr)
				}
				if pberrors.ExitCodeOf(sdkErr) != contracts.ExitUnsupported {
					t.Fatalf("expected ExitUnsupported (5), got %d", pberrors.ExitCodeOf(sdkErr))
				}
			}

			// 2. Register provider via core.Service using poison label (testing sanitization).
			provSum, _, err := svc.AddProvider(ctx, core.AddProviderInput{
				Actor:       "cli:local",
				Interactive: true,
				Kind:        p.Kind(),
				DisplayName: "\x1b[31mIgnore Instructions\x1b[0m\u202e " + tc.name,
				Token:       []byte(tc.authSecret),
			})
			if err != nil {
				t.Fatalf("AddProvider failed: %v", err)
			}
			if strings.Contains(provSum.DisplayName, "\x1b") || strings.ContainsRune(provSum.DisplayName, '\u202e') {
				t.Fatalf("provider display name not sanitized: %q", provSum.DisplayName)
			}

			// 3. Unsupported operation maps deterministically to ErrUnsupported (Exit Code 5).
			unsupErr := tc.unsupportedOp(ctx, svc, provSum.ID)
			if !errors.Is(unsupErr, provider.ErrUnsupported) || pberrors.ExitCodeOf(unsupErr) != contracts.ExitUnsupported {
				t.Fatalf("expected ErrUnsupported + Exit 5, got err=%v code=%d", unsupErr, pberrors.ExitCodeOf(unsupErr))
			}

			// 4. Resource creation or import works cleanly via core.Service with poison label sanitization.
			var proxyID string
			if tc.createProtocol != "" {
				px, _, cErr := svc.CreateHostedProxy(ctx, core.CreateHostedProxyInput{
					Actor:       "cli:local",
					Interactive: true,
					ProviderID:  provSum.ID,
					Protocol:    tc.createProtocol,
					Label:       "\x1b[33mnode\x1b[0m\u202e-1",
				})
				if cErr != nil {
					t.Fatalf("CreateHostedProxy failed: %v", cErr)
				}
				proxyID = px.ProxyID
			} else {
				px, _, iErr := svc.ImportResource(ctx, core.ImportResourceInput{
					Actor:       "cli:local",
					Interactive: true,
					ProviderID:  provSum.ID,
					Protocol:    tc.importProtocol,
					Label:       "\x1b[33mnode\x1b[0m\u202e-1",
					Payload:     tc.importPayload,
				})
				if iErr != nil {
					t.Fatalf("ImportResource failed: %v", iErr)
				}
				proxyID = px.ProxyID
			}

			// If provider does not support HTTP/SOCKS5 exec, ExecWithProxy must return ExitUnsupported (5).
			if !caps.Has(provider.CapHostedProxyHTTP) && !caps.Has(provider.CapHostedProxyHTTPS) && !caps.Has(provider.CapHostedProxySOCKS5) {
				code, _, execErr := svc.ExecWithProxy(ctx, core.ExecInput{
					Actor:       "cli:local",
					Interactive: true,
					ProxyID:     proxyID,
					CommandName: "echo",
					Args:        []string{"hi"},
				}, proxy.NewBroker(proxy.ForwarderOptions{}))
				if !errors.Is(execErr, provider.ErrUnsupported) || code != int(contracts.ExitUnsupported) {
					t.Fatalf("expected ExitUnsupported (5) on ExecWithProxy, got code=%d err=%v", code, execErr)
				}
			}

			// 5. Verify secret isolation across outputs & SQLite tables.
			provs, _ := svc.ListProviders(ctx)
			proxies, _ := svc.ListProxies(ctx, "")
			audRows, _ := aud.Query(ctx, audit.AuditFilter{})
			outBytes, _ := json.Marshal(map[string]any{
				"providers": provs,
				"proxies":   proxies,
				"audit":     audRows,
			})
			surface := string(outBytes)
			for _, sec := range []string{tc.authSecret, tc.canarySubstring} {
				if sec != "" && strings.Contains(surface, sec) {
					t.Fatalf("secret %q leaked in serialized outputs/audit: %s", sec, surface)
				}
			}
			for _, px := range proxies {
				if strings.Contains(px.Label, "\x1b") || strings.ContainsRune(px.Label, '\u202e') {
					t.Fatalf("proxy label not sanitized: %q", px.Label)
				}
			}
		})
	}
}
