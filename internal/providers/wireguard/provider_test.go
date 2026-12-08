package wireguard_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"proxybridge/internal/providers/wireguard"
	"proxybridge/pkg/provider"
)

func genWGKey(t *testing.T) string {
	t.Helper()
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return base64.StdEncoding.EncodeToString(b[:])
}

func TestWireGuardParseValidateAndRedactedExport(t *testing.T) {
	ctx := context.Background()
	p := wireguard.NewProvider()

	if p.Kind() != "wireguard" {
		t.Fatalf("unexpected kind: %s", p.Kind())
	}
	caps := p.Capabilities()
	if !caps.Has(provider.CapWireGuardProfile) || !caps.Has(provider.CapProfileImport) || !caps.Has(provider.CapProfileRedactedExport) {
		t.Fatalf("missing wireguard profile capabilities: %+v", caps)
	}
	if caps.Has(provider.CapHostedProxyHTTP) || caps.Has(provider.CapHostedProxyHTTPS) || caps.Has(provider.CapHostedProxySOCKS5) || caps.Has(provider.CapSDKSession) {
		t.Fatalf("wireguard must not advertise HTTP/SOCKS5/SDK capabilities: %+v", caps)
	}

	if _, err := p.DialSDK(ctx, provider.AuthMaterial{Track: provider.TrackSDK}, "us", "tcp", "example.com:443"); !errors.Is(err, provider.ErrUnsupported) {
		t.Fatalf("expected DialSDK ErrUnsupported, got %v", err)
	}
	if _, err := p.CreateHostedProxy(ctx, provider.AuthMaterial{Track: provider.TrackHostedProxy}, provider.HostedProxySpec{}); !errors.Is(err, provider.ErrUnsupported) {
		t.Fatalf("expected CreateHostedProxy ErrUnsupported, got %v", err)
	}

	privKey := genWGKey(t)
	pubKey := genWGKey(t)
	psk := genWGKey(t)

	conf := strings.Join([]string{
		"[Interface]",
		"PrivateKey = " + privKey,
		"Address = 10.66.66.2/32, fd42:42:42::2/128",
		"DNS = 1.1.1.1",
		"MTU = 1420",
		"",
		"[Peer]",
		"PublicKey = " + pubKey,
		"PresharedKey = " + psk,
		"Endpoint = 203.0.113.50:51820",
		"AllowedIPs = 0.0.0.0/0, ::/0",
		"PersistentKeepalive = 25",
	}, "\n")

	res, err := p.ImportResource(ctx, provider.ImportSpec{
		CorrelationTag: "pb_wg_1",
		Protocol:       provider.ProtocolWireGuard,
		Label:          "wg-test-node",
		Payload:        []byte(conf),
	})
	if err != nil {
		t.Fatalf("ImportResource failed: %v", err)
	}
	if res.Protocol != provider.ProtocolWireGuard || res.Credential.PrivateKey != privKey {
		t.Fatalf("unexpected imported WG credential: %+v", res)
	}

	metaBytes, err := json.Marshal(res.SafeMetadata)
	if err != nil {
		t.Fatalf("marshal SafeMetadata: %v", err)
	}
	metaStr := string(metaBytes)
	if strings.Contains(metaStr, privKey) || strings.Contains(metaStr, psk) {
		t.Fatalf("SECRET KEY LEAKED INTO SafeMetadata: %s", metaStr)
	}

	// Simulate JSON round-trip through SQLite metadata_json before exporting.
	var decodedMeta map[string]any
	if err := json.Unmarshal(metaBytes, &decodedMeta); err != nil {
		t.Fatalf("unmarshal SafeMetadata: %v", err)
	}

	exported, err := p.FormatRedactedExport(res.Label, decodedMeta)
	if err != nil {
		t.Fatalf("FormatRedactedExport failed: %v", err)
	}
	if strings.Contains(exported, privKey) || strings.Contains(exported, psk) {
		t.Fatalf("SECRET KEY LEAKED INTO RedactedExport:\n%s", exported)
	}
	if !strings.Contains(exported, "PrivateKey = [REDACTED]") || !strings.Contains(exported, "PresharedKey = [REDACTED]") {
		t.Fatalf("expected [REDACTED] placeholders in export:\n%s", exported)
	}
	if !strings.Contains(exported, "PublicKey = "+pubKey) || !strings.Contains(exported, "Endpoint = 203.0.113.50:51820") {
		t.Fatalf("expected non-secret peer fields preserved in export:\n%s", exported)
	}

	// Validation negative checks
	badCases := []struct {
		name string
		cfg  string
	}{
		{"bad_privkey_len", "[Interface]\nPrivateKey = YWJj\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = " + pubKey + "\nEndpoint = 203.0.113.1:51820\nAllowedIPs = 0.0.0.0/0"},
		{"all_zero_privkey", "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = " + pubKey + "\nEndpoint = 203.0.113.1:51820\nAllowedIPs = 0.0.0.0/0"},
		{"duplicate_privkey", "[Interface]\nPrivateKey = " + privKey + "\nPrivateKey = " + privKey + "\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = " + pubKey + "\nEndpoint = 203.0.113.1:51820\nAllowedIPs = 0.0.0.0/0"},
		{"unsupported_postup", "[Interface]\nPrivateKey = " + privKey + "\nPostUp = id\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = " + pubKey + "\nEndpoint = 203.0.113.1:51820\nAllowedIPs = 0.0.0.0/0"},
		{"bad_cidr", "[Interface]\nPrivateKey = " + privKey + "\nAddress = not-a-cidr\n[Peer]\nPublicKey = " + pubKey + "\nEndpoint = 203.0.113.1:51820\nAllowedIPs = 0.0.0.0/0"},
		{"bad_endpoint", "[Interface]\nPrivateKey = " + privKey + "\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = " + pubKey + "\nEndpoint = badendpoint\nAllowedIPs = 0.0.0.0/0"},
	}
	for _, tc := range badCases {
		if _, err := p.ImportResource(ctx, provider.ImportSpec{
			Protocol: provider.ProtocolWireGuard,
			Payload:  []byte(tc.cfg),
		}); err == nil {
			t.Fatalf("%s: expected validation error", tc.name)
		}
	}

	expNum, err := p.FormatRedactedExport("wg", map[string]any{
		"interface_addresses": []any{"10.0.0.2/32"},
		"mtu":                 json.Number("1380"),
		"peers": []any{
			map[string]any{
				"public_key":           pubKey,
				"endpoint":             "203.0.113.1:51820",
				"allowed_ips":          []any{"0.0.0.0/0"},
				"persistent_keepalive": json.Number("20"),
			},
		},
	})
	if err != nil || !strings.Contains(expNum, "MTU = 1380") || !strings.Contains(expNum, "PersistentKeepalive = 20") {
		t.Fatalf("unexpected FormatRedactedExport with json.Number: %q err=%v", expNum, err)
	}
}
