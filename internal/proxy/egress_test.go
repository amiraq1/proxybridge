package proxy_test

import (
	"testing"

	"proxybridge/internal/proxy"
)

// TestIsTargetBlockedTrailingDot ensures fully-qualified forms of blocked targets are
// normalized before the loopback/private/link-local checks run.
func TestIsTargetBlockedTrailingDot(t *testing.T) {
	blocked := []string{
		"127.0.0.1.",
		"localhost.",
		"LOCALHOST.",
		"169.254.169.254.",
		"127.0.0.1",
		"localhost",
		"169.254.169.254",
	}
	for _, host := range blocked {
		if !proxy.IsTargetBlocked(host, proxy.ForwarderOptions{}) {
			t.Fatalf("expected %q to be blocked", host)
		}
	}
	if proxy.IsTargetBlocked("example.com", proxy.ForwarderOptions{}) {
		t.Fatal("public host must not be blocked")
	}
}
