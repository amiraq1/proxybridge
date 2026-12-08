package standard_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"proxybridge/internal/providers/standard"
	"proxybridge/pkg/provider"
)

func TestStandardProviderImportAndRedactedExport(t *testing.T) {
	ctx := context.Background()
	p := standard.NewProvider()

	if p.Kind() != "standard" {
		t.Fatalf("unexpected kind: %s", p.Kind())
	}
	caps := p.Capabilities()
	if !caps.Has(provider.CapHostedProxyHTTP) || !caps.Has(provider.CapHostedProxyHTTPS) || !caps.Has(provider.CapHostedProxySOCKS5) || !caps.Has(provider.CapProfileImport) {
		t.Fatalf("missing standard proxy capabilities: %+v", caps)
	}
	if caps.Has(provider.CapSDKSession) || caps.Has(provider.CapHostedProxyWireGuard) {
		t.Fatalf("standard provider must not advertise SDK or WireGuard: %+v", caps)
	}

	// Unsupported ops must return ErrUnsupported
	if _, err := p.DialSDK(ctx, provider.AuthMaterial{Track: provider.TrackSDK}, "us", "tcp", "example.com:443"); !errors.Is(err, provider.ErrUnsupported) {
		t.Fatalf("expected DialSDK ErrUnsupported, got %v", err)
	}
	if _, err := p.CreateHostedProxy(ctx, provider.AuthMaterial{Track: provider.TrackHostedProxy}, provider.HostedProxySpec{}); !errors.Is(err, provider.ErrUnsupported) {
		t.Fatalf("expected CreateHostedProxy ErrUnsupported, got %v", err)
	}

	// Valid SOCKS5 import isolates secret password out of SafeMetadata
	canaryPass := "STD_CANARY_PASS_998877"
	res, err := p.ImportResource(ctx, provider.ImportSpec{
		CorrelationTag: "pb_std_1",
		Protocol:       provider.ProtocolSOCKS5,
		Label:          "\x1b[31msocks-node\x1b[0m",
		Payload:        []byte("socks5://alice:" + canaryPass + "@198.51.100.25:1080"),
	})
	if err != nil {
		t.Fatalf("ImportResource failed: %v", err)
	}
	if res.Protocol != provider.ProtocolSOCKS5 || res.Credential.Password != canaryPass || res.Credential.Port != 1080 {
		t.Fatalf("unexpected imported credential/protocol: %+v", res)
	}
	if strings.Contains(res.Label, "\x1b") {
		t.Fatalf("label was not sanitized: %q", res.Label)
	}
	for k, v := range res.SafeMetadata {
		if strings.Contains(strings.ToLower(k), "pass") || strings.Contains(strings.ToLower(k), "user") {
			t.Fatalf("sensitive key %q in SafeMetadata", k)
		}
		if s, ok := v.(string); ok && (strings.Contains(s, canaryPass) || strings.Contains(s, "alice")) {
			t.Fatalf("secret leaked in SafeMetadata: %+v", res.SafeMetadata)
		}
	}

	redacted, err := p.FormatRedactedExport(res.Label, res.SafeMetadata)
	if err != nil {
		t.Fatalf("FormatRedactedExport failed: %v", err)
	}
	if redacted != "socks5://[REDACTED]:[REDACTED]@198.51.100.25:1080" {
		t.Fatalf("unexpected redacted export: %q", redacted)
	}

	// Reject scheme mismatch and missing port
	if _, err := p.ImportResource(ctx, provider.ImportSpec{
		Protocol: provider.ProtocolHTTPS,
		Payload:  []byte("http://198.51.100.25:8080"),
	}); err == nil {
		t.Fatal("expected scheme vs type mismatch error")
	}
	if _, err := p.ImportResource(ctx, provider.ImportSpec{
		Payload: []byte("http://198.51.100.25"),
	}); err == nil {
		t.Fatal("expected missing port validation error")
	}

	// Reject query/fragment/path smuggling and control characters in host.
	for _, bad := range []string{
		"http://198.51.100.25:8080/admin",
		"http://198.51.100.25:8080?x=1",
		"http://198.51.100.25:8080#frag",
	} {
		if _, err := p.ImportResource(ctx, provider.ImportSpec{Payload: []byte(bad)}); err == nil {
			t.Fatalf("expected URL validation failure for %q", bad)
		}
	}

	// FormatRedactedExport handles json.Number port properly.
	exp, err := p.FormatRedactedExport("lbl", map[string]any{
		"scheme": "https",
		"host":   "198.51.100.25",
		"port":   json.Number("8443"),
	})
	if err != nil || exp != "https://198.51.100.25:8443" {
		t.Fatalf("unexpected FormatRedactedExport with json.Number: %q err=%v", exp, err)
	}
}
