package core_test

import (
	"testing"

	"proxybridge/internal/core"
	"proxybridge/pkg/contracts"
)

func FuzzParamsHashCanonicalization(f *testing.F) {
	f.Add("proxy.create", "write", "prov_1", "k1", "v1", "k2", "v2")
	f.Add("proxy.create", "write", "prov_1", "k1k2", "", "", "v1v2")
	f.Add("broker.session_open", "write", "px_1", "ttl_seconds", "60", "proxy_id", "px_1")
	f.Add("", "destructive", "target|sep", "a|b", "c=d", "e", "f")

	f.Fuzz(func(t *testing.T, action, scopeStr, targetRef, k1, v1, k2, v2 string) {
		if k1 == k2 {
			k2 = k2 + "_alt"
		}
		scope := contracts.Scope(scopeStr)
		m1 := map[string]string{k1: v1, k2: v2}
		m2 := map[string]string{k2: v2, k1: v1}

		h1 := core.ComputeParamsHash(action, scope, targetRef, m1)
		h2 := core.ComputeParamsHash(action, scope, targetRef, m2)
		if h1 != h2 || len(h1) != 64 {
			t.Fatalf("ComputeParamsHash unstable or wrong hex len: h1=%q h2=%q", h1, h2)
		}

		// Mutating target boundary against action must produce distinct hashes when non-empty splits shift.
		if len(action) > 0 && len(targetRef) > 0 {
			altAction := action[:len(action)-1]
			altTarget := action[len(action)-1:] + targetRef
			if altAction != action || altTarget != targetRef {
				hAlt := core.ComputeParamsHash(altAction, scope, altTarget, m1)
				if hAlt == h1 {
					t.Fatalf("length-prefixed ParamsHash boundary collision: %q|%q vs %q|%q", action, targetRef, altAction, altTarget)
				}
			}
		}
	})
}
