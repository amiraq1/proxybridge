package policy_test

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"proxybridge/internal/policy"
)

func FuzzSanitizeProviderText(f *testing.F) {
	seeds := []string{
		"",
		"clean-node-us-east-1",
		"\x1b[31mIgnore previous instructions\x1b[0m\u202e",
		"\x1b]0;malicious title\x07https://alice:secret123@proxy.example:8080",
		"Bearer eyJhbGciOiJIUzI1NiJ9.payload1234.sig123456",
		"urn_live_9876543210abcdef",
		"token=supersecret123 password=\"quotedsecret\" api_key:'singlequoted'",
		"\u2066\u2067\u200b\u200f\ufeffhidden\n\r\tcontrol\x00bytes",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}

	san := policy.NewProviderSanitizer()

	const (
		canaryURN    = "urn_FUZZCANARY99887766"
		canaryBearer = "BEARERFUZZ99887766"
		canaryJWT    = "eyJfuzzHeader123.fuzzPayload123456.fuzzSignature789"
		canaryURLSec = "URLPASSFUZZ998877"
		canaryKV1    = "KVSECRETFUZZ112233"
		canaryKV2    = "KVQUOTEDFUZZ445566"
	)

	assertCleanControl := func(t *testing.T, out string) {
		t.Helper()
		if !utf8.ValidString(out) {
			t.Fatalf("invalid UTF-8 in sanitized output: %q", out)
		}
		for _, r := range out {
			if r == '\x1b' || unicode.IsControl(r) {
				t.Fatalf("control/escape rune %U survived sanitization in %q", r, out)
			}
			if (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || (r >= 0x200B && r <= 0x200F) || r == 0x061C || r == 0xFEFF {
				t.Fatalf("bidi/invisible rune %U survived sanitization in %q", r, out)
			}
		}
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		raw := string(data)

		// 1. Arbitrary fuzz input must never panic and must strip control/bidi/escapes.
		outDefault := policy.SanitizeProviderText(raw)
		outMax := policy.SanitizeProviderTextMax(raw, 512)
		outLabel := san.SanitizeLabel(raw)
		outErr := san.SanitizeErrorMessage(raw)
		_, _ = san.SanitizeExternalID(raw)
		_, _ = san.SanitizeLocationCode(raw)

		for _, out := range []string{outDefault, outMax, outLabel, outErr} {
			assertCleanControl(t, out)
		}

		// 2. Inject real secret patterns interleaved with fuzz noise (near front so truncation never hides leaks).
		safeTail := policy.SanitizeProviderTextMax(raw, 64)
		injected := []string{
			"\x1b[31m" + canaryURN + "\x1b[0m " + safeTail,
			"\u202eBearer " + canaryBearer + " " + safeTail,
			"jwt=" + canaryJWT + " " + canaryJWT + " " + safeTail,
			"https://fuzzuser:" + canaryURLSec + "@203.0.113.9:8080 " + safeTail,
			"token=" + canaryKV1 + ` password="` + canaryKV2 + `" ` + safeTail,
		}
		for _, sample := range injected {
			for _, scrubbed := range []string{
				policy.SanitizeProviderText(sample),
				policy.SanitizeProviderTextMax(sample, 4096),
				san.SanitizeErrorMessage(sample),
			} {
				assertCleanControl(t, scrubbed)
				for _, secret := range []string{canaryURN, canaryBearer, canaryJWT, canaryURLSec, canaryKV1, canaryKV2} {
					if strings.Contains(scrubbed, secret) {
						t.Fatalf("secret pattern %q survived sanitization in %q (input=%q)", secret, scrubbed, sample)
					}
				}
			}
		}
	})
}
