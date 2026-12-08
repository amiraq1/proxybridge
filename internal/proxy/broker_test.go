package proxy_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"proxybridge/internal/proxy"
	"proxybridge/pkg/provider"
)

func startMockUpstreamProxy(t *testing.T, expectedUser, expectedPass string) *httptest.Server {
	t.Helper()
	expectedAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(expectedUser+":"+expectedPass))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != expectedAuth {
			w.Header().Set("Proxy-Authenticate", `Basic realm="Upstream"`)
			http.Error(w, "upstream auth failed", http.StatusProxyAuthRequired)
			return
		}
		if r.Method == http.MethodConnect {
			upConn, err := net.Dial("tcp", r.Host)
			if err != nil {
				http.Error(w, "dial failed", http.StatusBadGateway)
				return
			}
			hj, ok := w.(http.Hijacker)
			if !ok {
				_ = upConn.Close()
				return
			}
			cConn, _, err := hj.Hijack()
			if err != nil {
				_ = upConn.Close()
				return
			}
			_, _ = io.WriteString(cConn, "HTTP/1.1 200 Connection Established\r\n\r\n")
			go func() {
				_, _ = io.Copy(upConn, cConn)
				_ = upConn.Close()
			}()
			go func() {
				_, _ = io.Copy(cConn, upConn)
				_ = cConn.Close()
			}()
			return
		}
		resp, err := http.Get(r.URL.String())
		if err != nil {
			http.Error(w, "upstream get failed", http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, vs := range resp.Header {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestForwarderAuthAndConnectivityAndExec(t *testing.T) {
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "203.0.113.42")
	}))
	defer targetSrv.Close()

	upstreamSecret := "CANARY_UPSTREAM_PROXY_PASS_9988"
	upProxy := startMockUpstreamProxy(t, "ur_user", upstreamSecret)
	upURL, _ := url.Parse(upProxy.URL)
	upHost, upPortStr, _ := net.SplitHostPort(upURL.Host)
	_ = upPortStr

	cred := provider.ResolvedCredential{
		Track:    provider.TrackHostedProxy,
		Protocol: provider.ProtocolHTTPS,
		Endpoint: strings.Replace(upProxy.URL, "http://", "http://ur_user:"+upstreamSecret+"@", 1),
		Host:     upHost,
		Username: "ur_user",
		Password: upstreamSecret,
	}

	broker := proxy.NewBroker(proxy.ForwarderOptions{AllowLoopbackForTest: true})

	// 1. Connectivity test returns sanitized exit IP without exposing credentials.
	report, err := broker.TestConnectivity(context.Background(), cred, targetSrv.URL)
	if err != nil {
		t.Fatalf("TestConnectivity failed: %v", err)
	}
	if !report.Reachable || report.ExitIP != "203.0.113.42" {
		t.Fatalf("unexpected connectivity report: %+v", report)
	}

	// 2. Ephemeral local forwarder rejects unauthenticated requests (407) and works with session auth.
	fwd, err := proxy.StartForwarder(cred, proxy.ForwarderOptions{AllowLoopbackForTest: true})
	if err != nil {
		t.Fatalf("StartForwarder failed: %v", err)
	}
	defer func() { _ = fwd.Close() }()

	if !strings.HasPrefix(fwd.Addr(), "127.0.0.1:") {
		t.Fatalf("forwarder must bind 127.0.0.1 only, got %s", fwd.Addr())
	}

	noAuthClient := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: fwd.Addr()}),
		},
	}
	respNoAuth, err := noAuthClient.Get(targetSrv.URL)
	if err != nil {
		t.Fatalf("unauthenticated request error: %v", err)
	}
	_ = respNoAuth.Body.Close()
	if respNoAuth.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("expected 407 ProxyAuthRequired on unauthenticated local port, got %d", respNoAuth.StatusCode)
	}

	localProxyURL, _ := url.Parse(fwd.LocalProxyURL())
	authClient := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(localProxyURL),
		},
	}
	respAuth, err := authClient.Get(targetSrv.URL)
	if err != nil {
		t.Fatalf("authenticated forwarder request failed: %v", err)
	}
	body, _ := io.ReadAll(respAuth.Body)
	_ = respAuth.Body.Close()
	if string(body) != "203.0.113.42" {
		t.Fatalf("unexpected proxied body: %q", string(body))
	}

	// Verify CONNECT tunnel works too.
	conn, err := net.Dial("tcp", fwd.Addr())
	if err != nil {
		t.Fatalf("dial forwarder failed: %v", err)
	}
	sUser, sPass := fwd.SessionCredentials()
	tok := base64.StdEncoding.EncodeToString([]byte(sUser + ":" + sPass))
	tURL, _ := url.Parse(targetSrv.URL)
	_, _ = io.WriteString(conn, "CONNECT "+tURL.Host+" HTTP/1.1\r\nHost: "+tURL.Host+"\r\nProxy-Authorization: Basic "+tok+"\r\n\r\n")
	br := bufio.NewReader(conn)
	cResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || cResp.StatusCode != http.StatusOK {
		_ = conn.Close()
		t.Fatalf("CONNECT through forwarder failed: resp=%+v, err=%v", cResp, err)
	}
	_ = conn.Close()

	// 3. ExecWithProxy runs child process with local forwarder env and NEVER exposes upstreamSecret.
	var childOut, childErr bytes.Buffer
	code, err := broker.ExecWithProxy(context.Background(), cred, "sh", []string{"-c", "env"}, &childOut, &childErr)
	if err != nil || code != 0 {
		t.Fatalf("ExecWithProxy failed: code=%d err=%v stderr=%s", code, err, childErr.String())
	}
	envDump := childOut.String()
	if !strings.Contains(envDump, "HTTP_PROXY=http://pb_") || !strings.Contains(envDump, "@127.0.0.1:") {
		t.Fatalf("expected ephemeral 127.0.0.1 proxy in child env, got:\n%s", envDump)
	}
	if strings.Contains(envDump, upstreamSecret) || strings.Contains(envDump, "ur_user") {
		t.Fatalf("UPSTREAM CREDENTIAL LEAKED INTO CHILD ENV:\n%s", envDump)
	}
}
