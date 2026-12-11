package proxy_test

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"

	"proxybridge/internal/proxy"
	"proxybridge/pkg/provider"
)

func TestForwarderRejectsUnauthenticatedCONNECT(t *testing.T) {
	upstream := startMockUpstreamProxy(t, "ur_user", "CANARY_UNAUTH_CONNECT_PASS")
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)
	cred := provider.ResolvedCredential{
		Track:    provider.TrackHostedProxy,
		Protocol: provider.ProtocolHTTP,
		Endpoint: upstream.URL,
		Host:     upURL.Hostname(),
		Username: "ur_user",
		Password: "CANARY_UNAUTH_CONNECT_PASS",
	}

	fwd, err := proxy.StartForwarder(cred, proxy.ForwarderOptions{AllowLoopbackForTest: true, AllowLocalUpstream: true})
	if err != nil {
		t.Fatalf("StartForwarder failed: %v", err)
	}
	defer func() { _ = fwd.Close() }()

	conn, err := net.Dial("tcp", fwd.Addr())
	if err != nil {
		t.Fatalf("dial forwarder failed: %v", err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "CONNECT 203.0.113.9:443 HTTP/1.1\r\nHost: 203.0.113.9:443\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read CONNECT response failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("expected 407 for unauthenticated CONNECT, got %d", resp.StatusCode)
	}
}
