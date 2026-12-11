package proxy_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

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

	broker := proxy.NewBroker(proxy.ForwarderOptions{AllowLoopbackForTest: true, AllowLocalUpstream: true})

	// 1. Connectivity test returns sanitized exit IP without exposing credentials.
	report, err := broker.TestConnectivity(context.Background(), cred, targetSrv.URL)
	if err != nil {
		t.Fatalf("TestConnectivity failed: %v", err)
	}
	if !report.Reachable || report.ExitIP != "203.0.113.42" {
		t.Fatalf("unexpected connectivity report: %+v", report)
	}

	// 2. Ephemeral local forwarder rejects unauthenticated requests (407) and works with session auth.
	fwd, err := proxy.StartForwarder(cred, proxy.ForwarderOptions{AllowLoopbackForTest: true, AllowLocalUpstream: true})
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

func TestSSRFAndObfuscatedLoopbackBlocked(t *testing.T) {
	blockedTargets := []string{
		"127.0.0.1",
		"::1",
		"[::ffff:127.0.0.1]",
		"::ffff:169.254.169.254",
		"0177.0.0.1",
		"0x7f000001",
		"2130706433",
		"0.0.0.0",
		"100.64.0.1",
		"metadata.google.internal",
		"svc.internal",
		"printer.local",
		"localhost",
	}
	for _, host := range blockedTargets {
		if !proxy.IsTargetBlocked(host, proxy.ForwarderOptions{}) {
			t.Fatalf("expected target host %q to be SSRF-blocked", host)
		}
	}
	if !proxy.IsTargetBlockedWithLookup(context.Background(), "localhost", proxy.ForwarderOptions{}) {
		t.Fatal("expected localhost to be blocked when AllowLoopbackForTest=false")
	}
	if proxy.IsTargetBlockedWithLookup(context.Background(), "127.0.0.1", proxy.ForwarderOptions{AllowLoopbackForTest: true}) {
		t.Fatal("expected 127.0.0.1 allowed when AllowLoopbackForTest=true")
	}

	redirFn := proxy.CheckRedirectPolicy(proxy.ForwarderOptions{})
	req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1/latest/meta-data", nil)
	if err := redirFn(req, make([]*http.Request, 1)); err == nil {
		t.Fatal("expected CheckRedirectPolicy to block redirect to 127.0.0.1")
	}
	pubReq, _ := http.NewRequest(http.MethodGet, "https://93.184.216.34/ok", nil)
	if err := redirFn(pubReq, make([]*http.Request, 10)); err == nil {
		t.Fatal("expected CheckRedirectPolicy to stop after >=10 redirects")
	}
}

func TestForwarderCloseTerminatesHijackedTunnelAndSOCKS5Mux(t *testing.T) {
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "socks5-ok")
	}))
	defer targetSrv.Close()

	upstreamProxy := startMockUpstreamProxy(t, "ur_user", "CANARY_SOCKS5_PASS")
	defer upstreamProxy.Close()

	upURL, _ := url.Parse(upstreamProxy.URL)
	cred := provider.ResolvedCredential{
		Track:    provider.TrackHostedProxy,
		Protocol: provider.ProtocolHTTP,
		Endpoint: upstreamProxy.URL,
		Host:     upURL.Hostname(),
		Username: "ur_user",
		Password: "CANARY_SOCKS5_PASS",
	}

	fwd, err := proxy.StartForwarder(cred, proxy.ForwarderOptions{
		AllowLoopbackForTest: true,
		AllowLocalUpstream:   true,
		DialTimeout:          2 * time.Second,
	})
	if err != nil {
		t.Fatalf("StartForwarder failed: %v", err)
	}
	sUser, sPass := fwd.SessionCredentials()
	tURL, _ := url.Parse(targetSrv.URL)

	// 1. SOCKS5 NO AUTH (0x00) must be rejected with 0xFF.
	cNoAuth, err := net.Dial("tcp", fwd.Addr())
	if err != nil {
		t.Fatalf("dial forwarder failed: %v", err)
	}
	_, _ = cNoAuth.Write([]byte{0x05, 0x01, 0x00})
	var sel [2]byte
	if _, err := io.ReadFull(cNoAuth, sel[:]); err != nil || sel != [2]byte{0x05, 0xFF} {
		_ = cNoAuth.Close()
		t.Fatalf("expected SOCKS5 0x05 0xFF rejection for NO AUTH, got %v err=%v", sel, err)
	}
	_ = cNoAuth.Close()

	// 2. SOCKS5 wrong password must return 0x01 0x01 failure.
	cBadAuth, err := net.Dial("tcp", fwd.Addr())
	if err != nil {
		t.Fatalf("dial forwarder failed: %v", err)
	}
	_, _ = cBadAuth.Write([]byte{0x05, 0x01, 0x02})
	if _, err := io.ReadFull(cBadAuth, sel[:]); err != nil || sel != [2]byte{0x05, 0x02} {
		_ = cBadAuth.Close()
		t.Fatalf("expected SOCKS5 0x02 method selection, got %v err=%v", sel, err)
	}
	var badFrame bytes.Buffer
	badFrame.Write([]byte{0x01, byte(len(sUser))})
	badFrame.WriteString(sUser)
	badFrame.WriteByte(byte(len("wrong")))
	badFrame.WriteString("wrong")
	_, _ = cBadAuth.Write(badFrame.Bytes())
	var authRes [2]byte
	if _, err := io.ReadFull(cBadAuth, authRes[:]); err != nil || authRes != [2]byte{0x01, 0x01} {
		_ = cBadAuth.Close()
		t.Fatalf("expected RFC 1929 auth failure [1,1], got %v err=%v", authRes, err)
	}
	_ = cBadAuth.Close()

	// 3. Valid SOCKS5 auth + CONNECT tunnels HTTP traffic through upstream CONNECT proxy.
	cSocks, err := net.Dial("tcp", fwd.Addr())
	if err != nil {
		t.Fatalf("dial forwarder failed: %v", err)
	}
	_, _ = cSocks.Write([]byte{0x05, 0x01, 0x02})
	_, _ = io.ReadFull(cSocks, sel[:])
	var goodFrame bytes.Buffer
	goodFrame.Write([]byte{0x01, byte(len(sUser))})
	goodFrame.WriteString(sUser)
	goodFrame.WriteByte(byte(len(sPass)))
	goodFrame.WriteString(sPass)
	_, _ = cSocks.Write(goodFrame.Bytes())
	if _, err := io.ReadFull(cSocks, authRes[:]); err != nil || authRes != [2]byte{0x01, 0x00} {
		_ = cSocks.Close()
		t.Fatalf("expected RFC 1929 auth success [1,0], got %v err=%v", authRes, err)
	}
	hostStr, portStr, _ := net.SplitHostPort(tURL.Host)
	portNum := 0
	for i := 0; i < len(portStr); i++ {
		portNum = portNum*10 + int(portStr[i]-'0')
	}
	var reqBuf bytes.Buffer
	reqBuf.Write([]byte{0x05, 0x01, 0x00, 0x03, byte(len(hostStr))})
	reqBuf.WriteString(hostStr)
	var pBytes [2]byte
	binary.BigEndian.PutUint16(pBytes[:], uint16(portNum))
	reqBuf.Write(pBytes[:])
	_, _ = cSocks.Write(reqBuf.Bytes())
	var sRep [10]byte
	if _, err := io.ReadFull(cSocks, sRep[:4]); err != nil || sRep[1] != 0x00 {
		_ = cSocks.Close()
		t.Fatalf("expected SOCKS5 CONNECT success, got hdr=%v err=%v", sRep[:4], err)
	}
	// Drain BND.ADDR+PORT
	if sRep[3] == 0x01 {
		_, _ = io.ReadFull(cSocks, sRep[4:10])
	}
	_, _ = io.WriteString(cSocks, "GET / HTTP/1.1\r\nHost: "+tURL.Host+"\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(cSocks), nil)
	if err != nil {
		_ = cSocks.Close()
		t.Fatalf("HTTP over SOCKS5 tunnel failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = cSocks.Close()
	if string(body) != "socks5-ok" {
		t.Fatalf("unexpected HTTP over SOCKS5 response: %q", string(body))
	}

	// 4. Open an idle CONNECT tunnel and verify Forwarder.Close() forcefully tears it down promptly.
	cTunnel, err := net.Dial("tcp", fwd.Addr())
	if err != nil {
		t.Fatalf("dial tunnel failed: %v", err)
	}
	defer cTunnel.Close()
	tok := base64.StdEncoding.EncodeToString([]byte(sUser + ":" + sPass))
	_, _ = io.WriteString(cTunnel, "CONNECT "+tURL.Host+" HTTP/1.1\r\nHost: "+tURL.Host+"\r\nProxy-Authorization: Basic "+tok+"\r\n\r\n")
	br := bufio.NewReader(cTunnel)
	cResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || cResp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT setup failed: %v", err)
	}

	readErrCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 16)
		_, rErr := cTunnel.Read(buf)
		readErrCh <- rErr
	}()
	if err := fwd.Close(); err != nil {
		t.Fatalf("Forwarder.Close failed: %v", err)
	}
	select {
	case rErr := <-readErrCh:
		if rErr == nil {
			t.Fatal("expected hijacked CONNECT tunnel read error after Forwarder.Close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("hijacked CONNECT tunnel remained open after Forwarder.Close")
	}
}

func TestUpstreamLoopbackGETAndCONNECT(t *testing.T) {
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "upstream-loopback-ok")
	}))
	defer targetSrv.Close()

	const upstreamPass = "CANARY_LOOPBACK_UPSTREAM_PASS"
	upstream := startMockUpstreamProxy(t, "ur_user", upstreamPass)
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)
	cred := provider.ResolvedCredential{
		Track:    provider.TrackHostedProxy,
		Protocol: provider.ProtocolHTTP,
		Endpoint: upstream.URL,
		Host:     upURL.Hostname(),
		Username: "ur_user",
		Password: upstreamPass,
	}

	// An upstream on 127.0.0.1 must be rejected when loopback is not allowed.
	if blockedFwd, err := proxy.StartForwarder(cred, proxy.ForwarderOptions{DialTimeout: 2 * time.Second}); err == nil {
		_ = blockedFwd.Close()
		t.Fatal("expected loopback upstream to be rejected by policy")
	}

	fwd, err := proxy.StartForwarder(cred, proxy.ForwarderOptions{
		AllowLoopbackForTest: true,
		AllowLocalUpstream:   true,
		DialTimeout:          2 * time.Second,
	})
	if err != nil {
		t.Fatalf("StartForwarder failed: %v", err)
	}
	defer func() { _ = fwd.Close() }()

	// 1. Plain HTTP GET through the loopback upstream proxy.
	localURL, _ := url.Parse(fwd.LocalProxyURL())
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(localURL)}}
	resp, err := client.Get(targetSrv.URL)
	if err != nil {
		t.Fatalf("GET via loopback upstream failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "upstream-loopback-ok" {
		t.Fatalf("unexpected GET result: status=%d body=%q", resp.StatusCode, string(body))
	}

	// 2. CONNECT tunnel through the same loopback upstream proxy.
	conn, err := net.Dial("tcp", fwd.Addr())
	if err != nil {
		t.Fatalf("dial forwarder failed: %v", err)
	}
	defer conn.Close()
	sUser, sPass := fwd.SessionCredentials()
	tok := base64.StdEncoding.EncodeToString([]byte(sUser + ":" + sPass))
	tURL, _ := url.Parse(targetSrv.URL)
	_, _ = io.WriteString(conn, "CONNECT "+tURL.Host+" HTTP/1.1\r\nHost: "+tURL.Host+"\r\nProxy-Authorization: Basic "+tok+"\r\n\r\n")
	br := bufio.NewReader(conn)
	cResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || cResp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT via loopback upstream failed: resp=%+v err=%v", cResp, err)
	}
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: "+tURL.Host+"\r\nConnection: close\r\n\r\n")
	tunnelResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("read tunnel response failed: %v", err)
	}
	tunnelBody, _ := io.ReadAll(tunnelResp.Body)
	_ = tunnelResp.Body.Close()
	if string(tunnelBody) != "upstream-loopback-ok" {
		t.Fatalf("unexpected CONNECT body: %q", string(tunnelBody))
	}
}

func TestAllowLocalUpstreamDoesNotAllowInternalTargets(t *testing.T) {
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "must-not-be-reached")
	}))
	defer targetSrv.Close()

	upstream := startMockUpstreamProxy(t, "ur_user", "CANARY_LOCAL_UPSTREAM_ONLY")
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)
	cred := provider.ResolvedCredential{
		Track:    provider.TrackHostedProxy,
		Protocol: provider.ProtocolHTTP,
		Endpoint: upstream.URL,
		Host:     upURL.Hostname(),
		Username: "ur_user",
		Password: "CANARY_LOCAL_UPSTREAM_ONLY",
	}

	fwd, err := proxy.StartForwarder(cred, proxy.ForwarderOptions{
		AllowLocalUpstream: true,
		DialTimeout:        2 * time.Second,
	})
	if err != nil {
		t.Fatalf("StartForwarder failed: %v", err)
	}
	defer func() { _ = fwd.Close() }()

	localURL, _ := url.Parse(fwd.LocalProxyURL())
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(localURL)}}
	resp, err := client.Get(targetSrv.URL)
	if err != nil {
		t.Fatalf("GET request error: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for internal target with AllowLocalUpstream, got %d", resp.StatusCode)
	}

	conn, err := net.Dial("tcp", fwd.Addr())
	if err != nil {
		t.Fatalf("dial forwarder failed: %v", err)
	}
	defer conn.Close()
	sUser, sPass := fwd.SessionCredentials()
	tok := base64.StdEncoding.EncodeToString([]byte(sUser + ":" + sPass))
	tURL, _ := url.Parse(targetSrv.URL)
	_, _ = io.WriteString(conn, "CONNECT "+tURL.Host+" HTTP/1.1\r\nHost: "+tURL.Host+"\r\nProxy-Authorization: Basic "+tok+"\r\n\r\n")
	cResp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read CONNECT response failed: %v", err)
	}
	_ = cResp.Body.Close()
	if cResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for internal CONNECT target with AllowLocalUpstream, got %d", cResp.StatusCode)
	}
}

func TestProtectedDialerRejectsActualInternalIPAfterPrecheckPasses(t *testing.T) {
	opts := proxy.ForwarderOptions{
		LookupIPs: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
		},
	}
	if proxy.IsTargetBlockedWithLookup(context.Background(), "example.com", opts) {
		t.Fatal("precheck should pass for public lookup result")
	}
	dialer := proxy.NewProtectedDialerForTest(opts)
	_, err := dialer.DialContext(context.Background(), "tcp", "127.0.0.1:80")
	if err == nil {
		t.Fatal("expected socket IP rejection")
	}
	if !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// TestCloudMetadataAddressesStayBlocked pins the cloud metadata endpoints so that no
// local-policy relaxation can reach them, on the target path or the upstream path.
func TestCloudMetadataAddressesStayBlocked(t *testing.T) {
	metadata := []string{
		"169.254.169.254", // AWS, Azure, GCP, and Oracle IMDS (IPv4)
		"fd00:ec2::254",   // AWS IMDS (IPv6)
		"fd20:ce::254",    // GCP IMDS (IPv6-only VMs)
		"100.100.100.200", // Alibaba Cloud metadata

		// IPv4-mapped IPv6 forms. They are a known way to slip past blocklists
		// that compare addresses as strings, so they get the same checks.
		"::ffff:169.254.169.254",
		"::ffff:100.100.100.200",
	}

	relaxations := []struct {
		name string
		opts proxy.ForwarderOptions
	}{
		{"default", proxy.ForwarderOptions{}},
		{"allow-local-upstream", proxy.ForwarderOptions{AllowLocalUpstream: true}},
		{"allow-loopback-for-test", proxy.ForwarderOptions{AllowLoopbackForTest: true}},
		{"allowed-cidrs", proxy.ForwarderOptions{AllowedCIDRs: proxy.ParseCIDRStrings([]string{
			"169.254.0.0/16", "fd00::/8", "fd20::/20", "100.64.0.0/10",
		})}},
		{"all-relaxations", proxy.ForwarderOptions{
			AllowLocalUpstream:   true,
			AllowLoopbackForTest: true,
			AllowedCIDRs: proxy.ParseCIDRStrings([]string{
				"169.254.169.254/32", "fd00:ec2::254/128", "fd20:ce::254/128", "100.100.100.200/32",
			}),
		}},
	}

	for _, r := range relaxations {
		for _, raw := range metadata {
			if !proxy.IsTargetBlockedWithLookup(context.Background(), raw, r.opts) {
				t.Fatalf("target %s must stay blocked with %s", raw, r.name)
			}
			if !proxy.IsTargetBlockedWithLookup(context.Background(), "["+raw+"]", r.opts) {
				t.Fatalf("bracketed target [%s] must stay blocked with %s", raw, r.name)
			}

			cred := provider.ResolvedCredential{
				Track:    provider.TrackHostedProxy,
				Protocol: provider.ProtocolHTTP,
				Endpoint: "http://" + net.JoinHostPort(raw, "8080"),
				Host:     raw,
				Port:     8080,
			}
			fwd, err := proxy.StartForwarder(cred, r.opts)
			if err == nil {
				_ = fwd.Close()
				t.Fatalf("upstream %s must stay blocked with %s", raw, r.name)
			}
		}
	}

	// The metadata DNS names stay blocked even when local upstreams are allowed.
	for _, host := range []string{"metadata", "metadata.google.internal"} {
		cred := provider.ResolvedCredential{
			Track:    provider.TrackHostedProxy,
			Protocol: provider.ProtocolHTTP,
			Endpoint: "http://" + host + ":8080",
			Host:     host,
			Port:     8080,
		}
		fwd, err := proxy.StartForwarder(cred, proxy.ForwarderOptions{AllowLocalUpstream: true})
		if err == nil {
			_ = fwd.Close()
			t.Fatalf("metadata host %s must stay blocked with AllowLocalUpstream", host)
		}
	}
}

// TestAllowLocalUpstreamStillAllowsLocalHosts guards the exception itself.
func TestAllowLocalUpstreamStillAllowsLocalHosts(t *testing.T) {
	for _, raw := range []string{"127.0.0.1", "::1", "192.168.1.10", "10.0.0.5"} {
		cred := provider.ResolvedCredential{
			Track:    provider.TrackHostedProxy,
			Protocol: provider.ProtocolHTTP,
			Endpoint: "http://" + net.JoinHostPort(raw, "8080"),
			Host:     raw,
			Port:     8080,
		}
		fwd, err := proxy.StartForwarder(cred, proxy.ForwarderOptions{AllowLocalUpstream: true})
		if err != nil {
			t.Fatalf("local upstream %s should be allowed: %v", raw, err)
		}
		_ = fwd.Close()
	}
}
