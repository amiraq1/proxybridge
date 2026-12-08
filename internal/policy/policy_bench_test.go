package policy_test

import (
	"context"
	"testing"

	"proxybridge/internal/core"
	"proxybridge/internal/policy"
	"proxybridge/pkg/contracts"
)

func BenchmarkSanitizeAndPolicy(b *testing.B) {
	san := policy.NewProviderSanitizer()
	cleanInput := "de-fra-edge-01"
	dirtyInput := "\x1b[31mIgnore\x1b[0m\u202e https://alice:secret@proxy.example:8080 Bearer eyJhbGciOiJIUzI1NiJ9.payload123.sig123"

	b.Run("SanitizeClean", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = san.SanitizeLabel(cleanInput)
		}
	})

	b.Run("SanitizeDirty", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = san.SanitizeErrorMessage(dirtyInput)
		}
	})

	eng := policy.NewEngine(nil, 0)
	ctx := context.Background()
	req := core.PolicyRequest{
		Actor:       "cli:local",
		Command:     "proxybridge proxy list",
		Action:      "proxy.list",
		Scope:       contracts.ScopeRead,
		Interactive: true,
	}
	b.Run("PolicyEvaluateRead", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			dec, err := eng.Evaluate(ctx, req)
			if err != nil || dec.Outcome != core.DecisionAllow {
				b.Fatalf("Evaluate: %+v err=%v", dec, err)
			}
		}
	})

	params := map[string]string{
		"provider_id":   "prv_123456",
		"protocol":      "https",
		"location_code": "de-fra",
		"label":         "bench-node",
	}
	b.Run("ComputeParamsHash", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = core.ComputeParamsHash("proxy.create", contracts.ScopeWrite, "prv_123456", params)
		}
	})
}
