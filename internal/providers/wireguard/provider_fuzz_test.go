package wireguard_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"proxybridge/internal/providers/wireguard"
	"proxybridge/pkg/provider"
)

func FuzzParseWireGuardConfig(f *testing.F) {
	validPriv := "EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEA="
	validPub := "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="
	validPSK := "FP///////////////////////////////////////FE="

	validSeed := fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.66.66.2/32, fd42:42:42::2/128
DNS = 1.1.1.1
MTU = 1420

[Peer]
PublicKey = %s
PresharedKey = %s
Endpoint = 198.51.100.10:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
`, validPriv, validPub, validPSK)

	seeds := []string{
		"",
		validSeed,
		"[Interface]\nPrivateKey = not-base64!!\n",
		"[Interface]\nPrivateKey = AAAA\nAddress = bad-cidr\n",
		"[Interface]\n[Interface]\nPrivateKey = " + validPriv + "\n",
		"[Peer]\nPublicKey = " + validPub + "\nEndpoint = bad-endpoint\nAllowedIPs = 999.999.999.999/32\n",
		"[UnknownSection]\nFoo = Bar\n",
		"KeyWithoutSection = Value\n",
		"InvalidLineWithoutEquals\n",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}

	p := wireguard.NewProvider()
	ctx := context.Background()

	// Dedicated high-entropy fuzz canary keys guaranteed distinct from validPub.
	const (
		canaryPriv = "2AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAGA="
		canaryPSK  = "3AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAGA="
	)

	assertNoKeyLeak := func(t *testing.T, haystack string, source string) {
		t.Helper()
		for _, k := range []string{canaryPriv, canaryPSK} {
			if strings.Contains(haystack, k) {
				t.Fatalf("WireGuard secret %q leaked via %s: %q", k, source, haystack)
			}
		}
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		// 1. Raw fuzz input must never panic and, if valid, redacted export must never panic.
		res, err := p.ImportResource(ctx, provider.ImportSpec{
			Protocol:       provider.ProtocolWireGuard,
			Label:          string(raw),
			CorrelationTag: "pb_fuzz",
			Payload:        raw,
		})
		if err == nil {
			metaBytes, mErr := json.Marshal(res.SafeMetadata)
			if mErr != nil {
				t.Fatalf("marshal SafeMetadata: %v", mErr)
			}
			var decoded map[string]any
			if uErr := json.Unmarshal(metaBytes, &decoded); uErr != nil {
				t.Fatalf("unmarshal SafeMetadata: %v", uErr)
			}
			_, _ = p.FormatRedactedExport(res.ExternalID, decoded)
		}

		// 2. Inject canary PrivateKey and PresharedKey around fuzzed INI lines and verify
		// neither key ever surfaces in errors, SafeMetadata, labels, or redacted export.
		cleanNoise := strings.NewReplacer("[", "(", "]", ")", "\x00", "").Replace(string(raw))
		if len(cleanNoise) > 256 {
			cleanNoise = cleanNoise[:256]
		}
		crafted := fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.77.0.2/32
%s

[Peer]
PublicKey = %s
PresharedKey = %s
Endpoint = 198.51.100.20:51820
AllowedIPs = 0.0.0.0/0
`, canaryPriv, cleanNoise, validPub, canaryPSK)

		res2, err2 := p.ImportResource(ctx, provider.ImportSpec{
			Protocol:       provider.ProtocolWireGuard,
			Label:          "fuzz-label",
			CorrelationTag: "pb_fuzz_canary",
			Payload:        []byte(crafted),
		})
		if err2 != nil {
			assertNoKeyLeak(t, err2.Error(), "err.Error()")
			assertNoKeyLeak(t, fmt.Sprintf("%+v", err2), "fmt(err)")
			if unwrapped := errors.Unwrap(err2); unwrapped != nil {
				assertNoKeyLeak(t, unwrapped.Error(), "errors.Unwrap(err)")
			}
			return
		}

		assertNoKeyLeak(t, res2.Label, "ImportedResource.Label")
		metaJSON, mErr := json.Marshal(res2.SafeMetadata)
		if mErr != nil {
			t.Fatalf("marshal SafeMetadata: %v", mErr)
		}
		assertNoKeyLeak(t, string(metaJSON), "ImportedResource.SafeMetadata")

		var rtMeta map[string]any
		if uErr := json.Unmarshal(metaJSON, &rtMeta); uErr != nil {
			t.Fatalf("unmarshal SafeMetadata: %v", uErr)
		}
		exported, expErr := p.FormatRedactedExport(res2.ExternalID, rtMeta)
		if expErr == nil {
			assertNoKeyLeak(t, exported, "FormatRedactedExport")
		}
	})
}
