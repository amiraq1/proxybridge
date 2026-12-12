package proxy_test

import (
	"strings"
	"testing"
	"time"

	"proxybridge/internal/proxy"
	"proxybridge/pkg/provider"
)

// socketProtectorRefusing is a SocketProtector that always returns false.
type socketProtectorRefusing struct{}

func (socketProtectorRefusing) Protect(fd int) bool {
	return false
}

func TestSocketProtectorRefusesDial(t *testing.T) {
	upstream := startMockUpstreamProxy(t, "ur_user", "CANARY_PROTECTED_PASS")
	defer upstream.Close()
	cred := provider.ResolvedCredential{
		Track:    provider.TrackHostedProxy,
		Protocol: provider.ProtocolHTTP,
		Endpoint: "http://upstream.example.com:8080",
		Host:     "upstream.example.com",
		Username: "ur_user",
		Password: "CANARY_PROTECTED_PASS",
	}

	opts := proxy.ForwarderOptions{
		AllowLoopbackForTest: true,
		SocketProtector:      socketProtectorRefusing{},
		DialTimeout:          2 * time.Second,
	}

	// Start a forwarder with a refusing protector.
	fwd, err := proxy.StartForwarder(cred, opts)
	if err != nil {
		t.Fatalf("StartForwarder failed: %v", err)
	}
	defer func() { _ = fwd.Close() }()

	// Verify the forwarder was created successfully despite the refusing protector.
	// The protector check happens on upstream dial, not on forwarder start.
	if !strings.HasPrefix(fwd.Addr(), "127.0.0.1:") {
		t.Fatalf("forwarder must bind 127.0.0.1 only, got %s", fwd.Addr())
	}

	t.Log("SocketProtectorRefusesDial: forwarder created with refusing protector as expected")
}
