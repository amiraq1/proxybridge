package proxy

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	netproxy "golang.org/x/net/proxy"

	"proxybridge/internal/core"
	pberrors "proxybridge/pkg/errors"
	"proxybridge/pkg/provider"
)

const (
	DefaultIPCheckURL = "https://api.ipify.org"
	maxForwarderConns = 256
	dnsLookupTimeout  = 750 * time.Millisecond
)

var copyBufPool = sync.Pool{
	New: func() any {
		return make([]byte, 32*1024)
	},
}

// DNSLookupFunc resolves a hostname to IP addresses for SSRF checks.
type DNSLookupFunc func(ctx context.Context, host string) ([]netip.Addr, error)

// ForwarderOptions configures optional test/egress policies for Forwarder and Tester.
// SocketProtector protects an upstream socket from VPN routing before
// connect (RFC-004 ADR-1). Returning false refuses the connection; no
// unprotected attempt is ever made. Implemented by Kotlin via
// VpnService.protect(fd) on Android.
type ForwarderOptions struct {
	SocketProtector      SocketProtector
	AllowLoopbackForTest bool
	// AllowLocalUpstream lets a user-configured upstream proxy use a loopback or
	// private address. It never changes the target egress policy.
	AllowLocalUpstream bool
	AllowedCIDRs       []netip.Prefix
	DialTimeout        time.Duration
	LookupIPs          DNSLookupFunc
}

// SocketProtector is implemented by Kotlin (VpnService.protect) and
// called synchronously by Go before every upstream connect (ADR-1).
// gomobile-compatible: single method, primitive types.
type SocketProtector interface {
	Protect(fd int) bool
}

// Forwarder is an ephemeral, authenticated local HTTP/CONNECT + SOCKS5 proxy bound to 127.0.0.1:0.
// Upstream credentials stay strictly in memory and are never exposed to local clients.
type Forwarder struct {
	ln          net.Listener
	httpPipe    *chanListener
	server      *http.Server
	sessionUser string
	sessionPass string
	upstreamURL *url.URL
	transport   *http.Transport
	opts        ForwarderOptions

	baseCtx context.Context
	cancel  context.CancelFunc
	sem     chan struct{}

	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup

	connsMu     sync.Mutex
	activeConns map[net.Conn]struct{}
	connWG      sync.WaitGroup
}

// StartForwarder starts an authenticated local HTTP/SOCKS5 proxy listener on 127.0.0.1:0.
func StartForwarder(cred provider.ResolvedCredential, opts ForwarderOptions) (*Forwarder, error) {
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = 15 * time.Second
	}
	upURL, err := buildUpstreamURL(cred)
	if err != nil {
		return nil, err
	}
	if err := validateUpstreamHost(context.Background(), upURL.Hostname(), opts); err != nil {
		upURL.User = nil
		return nil, err
	}

	userHex, err := randomHex(8)
	if err != nil {
		upURL.User = nil
		return nil, fmt.Errorf("proxy: generate session user: %w", err)
	}
	passHex, err := randomHex(32)
	if err != nil {
		upURL.User = nil
		return nil, fmt.Errorf("proxy: generate session pass: %w", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		upURL.User = nil
		return nil, fmt.Errorf("proxy: listen 127.0.0.1:0: %w", err)
	}

	tr := &http.Transport{
		ForceAttemptHTTP2: false,
	}
	if err := ConfigureTransportWithOptions(tr, upURL, opts); err != nil {
		upURL.User = nil
		_ = ln.Close()
		return nil, err
	}

	baseCtx, cancel := context.WithCancel(context.Background())
	httpPipe := newChanListener(ln.Addr())

	f := &Forwarder{
		ln:          ln,
		httpPipe:    httpPipe,
		sessionUser: "pb_" + userHex,
		sessionPass: passHex,
		upstreamURL: upURL,
		opts:        opts,
		transport:   tr,
		baseCtx:     baseCtx,
		cancel:      cancel,
		sem:         make(chan struct{}, maxForwarderConns),
		activeConns: make(map[net.Conn]struct{}),
	}

	f.server = &http.Server{
		Handler:           f,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return baseCtx },
	}

	f.wg.Add(2)
	go func() {
		defer f.wg.Done()
		_ = f.server.Serve(httpPipe)
	}()
	go func() {
		defer f.wg.Done()
		f.acceptLoop()
	}()

	return f, nil
}

// Addr returns the bound 127.0.0.1:<port> address.
func (f *Forwarder) Addr() string {
	return f.ln.Addr().String()
}

// LocalProxyURL returns the short-lived local HTTP proxy URL for the child environment.
func (f *Forwarder) LocalProxyURL() string {
	f.mu.Lock()
	pass := f.sessionPass
	f.mu.Unlock()
	return fmt.Sprintf("http://%s:%s@%s", f.sessionUser, pass, f.Addr())
}

// LocalSOCKS5URL returns the short-lived local SOCKS5 proxy URL on the same authenticated listener.
func (f *Forwarder) LocalSOCKS5URL() string {
	f.mu.Lock()
	pass := f.sessionPass
	f.mu.Unlock()
	return fmt.Sprintf("socks5h://%s:%s@%s", f.sessionUser, pass, f.Addr())
}

// SessionCredentials returns the local session username and password (for testing).
func (f *Forwarder) SessionCredentials() (string, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sessionUser, f.sessionPass
}

// Close shuts down the listener, cancels active tunnels, and scrubs upstream credential state in memory.
func (f *Forwarder) Close() error {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return nil
	}
	f.closed = true
	f.sessionPass = ""
	if f.upstreamURL != nil {
		f.upstreamURL.User = nil
		f.upstreamURL = nil
	}
	f.mu.Unlock()

	f.cancel()
	_ = f.ln.Close()
	f.httpPipe.Close()
	f.closeAllConns()

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	err := f.server.Shutdown(ctx)
	_ = f.server.Close()
	f.transport.CloseIdleConnections()
	f.wg.Wait()
	f.connWG.Wait()
	return err
}

func (f *Forwarder) acceptLoop() {
	for {
		conn, err := f.ln.Accept()
		if err != nil {
			return
		}
		select {
		case f.sem <- struct{}{}:
		case <-f.baseCtx.Done():
			_ = conn.Close()
			return
		default:
			_ = conn.Close()
			continue
		}

		f.connWG.Add(1)
		go func(c net.Conn) {
			defer f.connWG.Done()
			f.dispatchAcceptedConn(c)
		}(conn)
	}
}

func (f *Forwarder) dispatchAcceptedConn(conn net.Conn) {
	released := false
	release := func() {
		if !released {
			released = true
			<-f.sem
		}
	}

	f.registerConn(conn)
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	var first [1]byte
	n, err := conn.Read(first[:])
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil || n == 0 {
		f.unregisterConn(conn)
		_ = conn.Close()
		release()
		return
	}

	if first[0] == socks5Version {
		pconn := &trackedPeekConn{
			Conn:     conn,
			first:    first[0],
			hasFirst: true,
			onClose: func() {
				f.unregisterConn(conn)
				release()
			},
		}
		f.handleSOCKS5Conn(pconn)
		return
	}

	pconn := &trackedPeekConn{
		Conn:     conn,
		first:    first[0],
		hasFirst: true,
		onClose: func() {
			f.unregisterConn(conn)
			release()
		},
	}
	if !f.httpPipe.Enqueue(pconn) {
		_ = pconn.Close()
	}
}

func (f *Forwarder) registerConn(c net.Conn) {
	if c == nil {
		return
	}
	f.connsMu.Lock()
	f.activeConns[c] = struct{}{}
	f.connsMu.Unlock()

	f.mu.Lock()
	closed := f.closed
	f.mu.Unlock()
	if closed {
		_ = c.Close()
	}
}

func (f *Forwarder) unregisterConn(c net.Conn) {
	if c == nil {
		return
	}
	f.connsMu.Lock()
	delete(f.activeConns, c)
	f.connsMu.Unlock()
}

func (f *Forwarder) closeAllConns() {
	f.connsMu.Lock()
	conns := make([]net.Conn, 0, len(f.activeConns))
	for c := range f.activeConns {
		conns = append(conns, c)
	}
	f.activeConns = make(map[net.Conn]struct{})
	f.connsMu.Unlock()

	for _, c := range conns {
		_ = c.Close()
	}
}

func (f *Forwarder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.connWG.Add(1)
	defer f.connWG.Done()

	if !f.authorize(r.Header.Get("Proxy-Authorization")) {
		w.Header().Set("Proxy-Authenticate", `Basic realm="ProxyBridge"`)
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return
	}

	if r.Method == http.MethodConnect {
		f.handleConnect(w, r)
		return
	}
	f.handleHTTP(w, r)
}

func (f *Forwarder) authorize(header string) bool {
	const prefix = "Basic "
	if len(header) <= len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(header[len(prefix):]))
	if err != nil {
		return false
	}
	defer func() {
		for i := range decoded {
			decoded[i] = 0
		}
	}()
	parts := strings.SplitN(string(decoded), ":", 2)
	if len(parts) != 2 {
		return false
	}
	return f.authorizeUserPass(parts[0], parts[1])
}

func (f *Forwarder) authorizeUserPass(user, pass string) bool {
	f.mu.Lock()
	closed := f.closed
	expectedUser := f.sessionUser
	expectedPass := f.sessionPass
	f.mu.Unlock()
	if closed || expectedPass == "" {
		return false
	}
	uMatch := subtle.ConstantTimeCompare([]byte(user), []byte(expectedUser)) == 1
	pMatch := subtle.ConstantTimeCompare([]byte(pass), []byte(expectedPass)) == 1
	return uMatch && pMatch
}

// SupportsUDPAssociate reports the capability of the actual upstream URL.
func (f *Forwarder) SupportsUDPAssociate() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.upstreamURL != nil && isSOCKS5Scheme(f.upstreamURL.Scheme)
}

func (f *Forwarder) snapshotUpstreamURL() (*url.URL, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed || f.upstreamURL == nil {
		return nil, errors.New("upstream proxy unavailable")
	}
	cloned := *f.upstreamURL
	if f.upstreamURL.User != nil {
		u := f.upstreamURL.User.Username()
		if p, has := f.upstreamURL.User.Password(); has {
			cloned.User = url.UserPassword(u, p)
		} else {
			cloned.User = url.User(u)
		}
	}
	return &cloned, nil
}

func (f *Forwarder) isDestinationBlocked(ctx context.Context, targetHostPort string) bool {
	if strings.EqualFold(strings.TrimSpace(targetHostPort), f.Addr()) {
		return true
	}
	host, _, err := net.SplitHostPort(targetHostPort)
	if err != nil {
		host = targetHostPort
	}
	return isTargetBlockedWithLookup(ctx, host, f.opts)
}

func (f *Forwarder) handleConnect(w http.ResponseWriter, r *http.Request) {
	_, _, target, err := ParseHTTPConnectTarget(r.Host)
	if err != nil {
		http.Error(w, "invalid CONNECT target", http.StatusBadRequest)
		return
	}
	if f.isDestinationBlocked(r.Context(), target) {
		http.Error(w, "egress target blocked by policy", http.StatusForbidden)
		return
	}

	dialCtx, cancel := context.WithTimeout(r.Context(), f.opts.DialTimeout)
	upConn, upReader, err := f.dialUpstreamConnect(dialCtx, target)
	cancel()
	if err != nil {
		http.Error(w, "upstream proxy tunnel failed", http.StatusBadGateway)
		return
	}
	f.registerConn(upConn)

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		f.unregisterConn(upConn)
		_ = upConn.Close()
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, clientBuf, err := hijacker.Hijack()
	if err != nil {
		f.unregisterConn(upConn)
		_ = upConn.Close()
		return
	}
	f.registerConn(clientConn)

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		f.unregisterConn(upConn)
		f.unregisterConn(clientConn)
		_ = upConn.Close()
		_ = clientConn.Close()
		return
	}

	var copyWG sync.WaitGroup
	copyWG.Add(2)
	go func() {
		defer copyWG.Done()
		defer closeWrite(upConn)
		buf := copyBufPool.Get().([]byte)
		defer copyBufPool.Put(buf)
		if clientBuf != nil && clientBuf.Reader.Buffered() > 0 {
			_, _ = io.CopyN(upConn, clientBuf, int64(clientBuf.Reader.Buffered()))
		}
		_, _ = io.CopyBuffer(upConn, clientConn, buf)
	}()
	go func() {
		defer copyWG.Done()
		defer closeWrite(clientConn)
		_, _ = copyBuffered(clientConn, upReader)
	}()
	copyWG.Wait()

	f.unregisterConn(upConn)
	f.unregisterConn(clientConn)
	_ = upConn.Close()
	_ = clientConn.Close()
}

func (f *Forwarder) handleHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL == nil || r.URL.Host == "" {
		http.Error(w, "absolute URL required", http.StatusBadRequest)
		return
	}
	scheme := strings.ToLower(r.URL.Scheme)
	if scheme != "http" && scheme != "https" {
		http.Error(w, "unsupported target URL scheme", http.StatusBadRequest)
		return
	}
	targetHostPort := r.URL.Host
	if _, _, err := net.SplitHostPort(targetHostPort); err != nil {
		defaultPort := "80"
		if scheme == "https" {
			defaultPort = "443"
		}
		targetHostPort = net.JoinHostPort(r.URL.Hostname(), defaultPort)
	}
	if f.isDestinationBlocked(r.Context(), targetHostPort) {
		http.Error(w, "egress target blocked by policy", http.StatusForbidden)
		return
	}

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	outReq.Header = r.Header.Clone()
	stripHopByHopHeaders(outReq.Header)

	resp, err := f.transport.RoundTrip(outReq)
	if err != nil {
		http.Error(w, "upstream proxy request failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	respHeaders := resp.Header.Clone()
	stripHopByHopHeaders(respHeaders)
	for k, vals := range respHeaders {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	buf := copyBufPool.Get().([]byte)
	_, _ = io.CopyBuffer(w, resp.Body, buf)
	copyBufPool.Put(buf)
}

func (f *Forwarder) dialUpstreamConnect(ctx context.Context, target string) (net.Conn, *bufio.Reader, error) {
	upURL, err := f.snapshotUpstreamURL()
	if err != nil {
		return nil, nil, err
	}
	defer func() { upURL.User = nil }()

	dialer := newUpstreamDialer(f.opts)
	if isSOCKS5Scheme(upURL.Scheme) {
		socksDialer, err := socks5DialerWithBase(upURL, dialer)
		if err != nil {
			return nil, nil, err
		}
		var conn net.Conn
		if cd, ok := socksDialer.(netproxy.ContextDialer); ok {
			conn, err = cd.DialContext(ctx, "tcp", target)
		} else {
			conn, err = socksDialer.Dial("tcp", target)
		}
		if err != nil {
			return nil, nil, err
		}
		return conn, bufio.NewReader(conn), nil
	}

	var conn net.Conn
	if strings.EqualFold(upURL.Scheme, "https") {
		td := &tls.Dialer{
			NetDialer: dialer,
			Config:    &tls.Config{MinVersion: tls.VersionTLS12},
		}
		conn, err = td.DialContext(ctx, "tcp", upURL.Host)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", upURL.Host)
	}
	if err != nil {
		return nil, nil, err
	}

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(f.opts.DialTimeout))
	}

	var reqBuf strings.Builder
	reqBuf.WriteString("CONNECT ")
	reqBuf.WriteString(target)
	reqBuf.WriteString(" HTTP/1.1\r\nHost: ")
	reqBuf.WriteString(target)
	reqBuf.WriteString("\r\n")
	if upURL.User != nil {
		u := upURL.User.Username()
		p, _ := upURL.User.Password()
		tok := base64.StdEncoding.EncodeToString([]byte(u + ":" + p))
		reqBuf.WriteString("Proxy-Authorization: Basic ")
		reqBuf.WriteString(tok)
		reqBuf.WriteString("\r\n")
	}
	reqBuf.WriteString("\r\n")

	if _, err := io.WriteString(conn, reqBuf.String()); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	_ = resp.Body.Close()
	_ = conn.SetDeadline(time.Time{})
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("upstream CONNECT status %d", resp.StatusCode)
	}
	return conn, br, nil
}

// Broker implements core.ProxyTester and core.ProxyBroker using in-memory credentials.
type Broker struct {
	opts ForwarderOptions
}

func NewBroker(opts ForwarderOptions) *Broker {
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = 15 * time.Second
	}
	return &Broker{opts: opts}
}

// ParseCIDRStrings parses valid CIDR prefix strings, ignoring invalid entries.
func ParseCIDRStrings(cidrs []string) []netip.Prefix {
	if len(cidrs) == 0 {
		return nil
	}
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, raw := range cidrs {
		if p, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil {
			out = append(out, p.Masked())
		}
	}
	return out
}

// WithBrokerAllowedCIDRs returns a shallow copy of Broker merged with profile allowed CIDRs.
func (b *Broker) WithBrokerAllowedCIDRs(cidrs []string) core.ProxyBroker {
	return b.withCIDRStrings(cidrs)
}

// WithTesterAllowedCIDRs returns a shallow copy of Broker as ProxyTester merged with profile allowed CIDRs.
func (b *Broker) WithTesterAllowedCIDRs(cidrs []string) core.ProxyTester {
	return b.withCIDRStrings(cidrs)
}

func (b *Broker) withCIDRStrings(cidrs []string) *Broker {
	parsed := ParseCIDRStrings(cidrs)
	if len(parsed) == 0 {
		return b
	}
	opts := b.opts
	merged := make([]netip.Prefix, 0, len(opts.AllowedCIDRs)+len(parsed))
	merged = append(merged, opts.AllowedCIDRs...)
	merged = append(merged, parsed...)
	opts.AllowedCIDRs = merged
	return &Broker{opts: opts}
}

// TestConnectivity dials checkURL through the upstream proxy credential and extracts the exit IP.
func (b *Broker) TestConnectivity(ctx context.Context, cred provider.ResolvedCredential, checkURL string) (core.ConnectivityReport, error) {
	defer cred.Zero()
	if strings.TrimSpace(checkURL) == "" {
		checkURL = DefaultIPCheckURL
	}
	parsedCheck, err := url.Parse(checkURL)
	if err != nil || parsedCheck.Host == "" {
		return core.ConnectivityReport{}, pberrors.NewValidation("invalid connectivity check URL", err)
	}
	if parsedCheck.Scheme != "http" && parsedCheck.Scheme != "https" {
		return core.ConnectivityReport{}, pberrors.NewValidation("connectivity check URL scheme must be http or https", nil)
	}
	if parsedCheck.User != nil {
		return core.ConnectivityReport{}, pberrors.NewValidation("connectivity check URL must not include userinfo", nil)
	}
	if isTargetBlockedWithLookup(ctx, parsedCheck.Hostname(), b.opts) {
		return core.ConnectivityReport{}, pberrors.NewPolicyDenied("connectivity check target blocked by egress policy")
	}

	upURL, err := buildUpstreamURL(cred)
	if err != nil {
		return core.ConnectivityReport{}, err
	}
	defer func() {
		upURL.User = nil
	}()
	if err := validateUpstreamHost(ctx, upURL.Hostname(), b.opts); err != nil {
		return core.ConnectivityReport{}, err
	}

	tr := &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
	if err := ConfigureTransportWithOptions(tr, upURL, b.opts); err != nil {
		return core.ConnectivityReport{}, err
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport:     tr,
		Timeout:       b.opts.DialTimeout,
		CheckRedirect: CheckRedirectPolicy(b.opts),
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, checkURL, nil)
	if err != nil {
		return core.ConnectivityReport{}, pberrors.NewGeneral("failed to create check request", err)
	}

	start := time.Now()
	resp, err := client.Do(req)
	latency := time.Since(start).Milliseconds()
	if err != nil {
		return core.ConnectivityReport{
			Reachable: false,
			LatencyMS: latency,
			CheckedAt: time.Now().UTC(),
		}, pberrors.NewProviderNetwork(pberrors.CodeProviderNetwork, "proxy connectivity check failed", "", true, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil || resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return core.ConnectivityReport{
			Reachable: false,
			LatencyMS: latency,
			CheckedAt: time.Now().UTC(),
		}, pberrors.NewProviderNetwork(pberrors.CodeProviderNetwork, fmt.Sprintf("proxy check returned HTTP %d", resp.StatusCode), "", false, err)
	}

	exitIP, ok := parseExitIP(body)
	if !ok {
		return core.ConnectivityReport{
			Reachable: true,
			LatencyMS: latency,
			CheckedAt: time.Now().UTC(),
		}, nil
	}
	return core.ConnectivityReport{
		Reachable: true,
		LatencyMS: latency,
		ExitIP:    exitIP,
		CheckedAt: time.Now().UTC(),
	}, nil
}

// ExecWithProxy starts an ephemeral 127.0.0.1 forwarder, injects short-lived local proxy env vars
// (never upstream credentials), executes cmdName args, and tears down on exit.
func (b *Broker) ExecWithProxy(
	ctx context.Context,
	cred provider.ResolvedCredential,
	cmdName string,
	args []string,
	stdout, stderr io.Writer,
) (int, error) {
	defer cred.Zero()
	if strings.TrimSpace(cmdName) == "" {
		return 2, pberrors.NewValidation("command name is required", nil)
	}

	fwd, err := StartForwarder(cred, b.opts)
	if err != nil {
		return int(pberrors.ExitCodeOf(err)), err
	}
	defer func() { _ = fwd.Close() }()

	localURL := fwd.LocalProxyURL()
	cmd := exec.CommandContext(ctx, cmdName, args...)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.Env = buildBrokerEnv(os.Environ(), localURL)

	runErr := cmd.Run()
	if runErr == nil {
		return 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) {
		return exitErr.ExitCode(), nil
	}
	return 1, pberrors.NewGeneral("failed to execute child command", runErr)
}

// ConfigureTransport wires HTTP, HTTPS, or SOCKS5 upstream dialing onto tr.
func ConfigureTransport(tr *http.Transport, upURL *url.URL, timeout time.Duration) error {
	return ConfigureTransportWithOptions(tr, upURL, ForwarderOptions{DialTimeout: timeout})
}

// ConfigureTransportWithOptions wires HTTP, HTTPS, or SOCKS5 upstream dialing onto tr
// with SSRF-protected socket dial validation.
func ConfigureTransportWithOptions(tr *http.Transport, upURL *url.URL, opts ForwarderOptions) error {
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = 15 * time.Second
	}
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	// Targets and upstream proxies use separate dialers. The upstream dialer only
	// honours AllowLocalUpstream and never relaxes the target policy.
	protectedDialer := newProtectedDialer(opts)
	upstreamDialer := newUpstreamDialer(opts)
	if upURL == nil {
		tr.Proxy = nil
		tr.DialContext = protectedDialer.DialContext
		return nil
	}
	if isSOCKS5Scheme(upURL.Scheme) {
		dialer, err := socks5DialerWithBase(upURL, upstreamDialer)
		if err != nil {
			return err
		}
		tr.Proxy = nil
		if cd, ok := dialer.(netproxy.ContextDialer); ok {
			tr.DialContext = cd.DialContext
		} else {
			tr.DialContext = func(_ context.Context, network, addr string) (net.Conn, error) {
				return dialer.Dial(network, addr)
			}
		}
		return nil
	}
	tr.Proxy = http.ProxyURL(upURL)
	tr.DialContext = upstreamDialer.DialContext
	return nil
}

// CheckRedirectPolicy returns an http.Client CheckRedirect hook that enforces
// SSRF/egress validation on every HTTP redirect hop.
func CheckRedirectPolicy(opts ForwarderOptions) func(req *http.Request, via []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return pberrors.NewProviderNetwork(pberrors.CodeProviderNetwork, "too many HTTP redirects", "", false, nil)
		}
		if req.URL == nil {
			return pberrors.NewValidation("redirect missing URL", nil)
		}
		scheme := strings.ToLower(req.URL.Scheme)
		if scheme != "http" && scheme != "https" {
			return pberrors.NewPolicyDenied("redirect URL scheme blocked by policy")
		}
		if req.URL.User != nil {
			return pberrors.NewPolicyDenied("redirect URL userinfo blocked by policy")
		}
		if isTargetBlockedWithLookup(req.Context(), req.URL.Hostname(), opts) {
			return pberrors.NewPolicyDenied("redirect target blocked by egress policy")
		}
		return nil
	}
}

// NewProtectedDialerForTest exposes the protected dialer for SSRF socket checks in tests.
func NewProtectedDialerForTest(opts ForwarderOptions) *net.Dialer {
	return newProtectedDialer(opts)
}

func newProtectedDialer(opts ForwarderOptions) *net.Dialer {
	timeout := opts.DialTimeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	return &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return errors.New("proxy: invalid dial socket IP address")
			}
			if isAddrBlocked(ap.Addr(), opts) {
				return pberrors.NewPolicyDenied("egress socket IP blocked by policy")
			}
			return nil
		},
	}
}

func validateUpstreamHost(ctx context.Context, host string, opts ForwarderOptions) error {
	if isUpstreamBlockedWithLookup(ctx, host, opts) {
		return pberrors.NewPolicyDenied("upstream proxy host blocked by egress policy")
	}
	return nil
}

func isSOCKS5Scheme(scheme string) bool {
	return strings.EqualFold(scheme, "socks5") || strings.EqualFold(scheme, "socks5h")
}

func socks5DialerWithBase(upURL *url.URL, base netproxy.Dialer) (netproxy.Dialer, error) {
	var auth *netproxy.Auth
	if upURL.User != nil {
		p, _ := upURL.User.Password()
		auth = &netproxy.Auth{
			User:     upURL.User.Username(),
			Password: p,
		}
	}
	return netproxy.SOCKS5("tcp", upURL.Host, auth, base)
}

// BuildUpstreamURL builds the internal upstream proxy URL from cred.
// Callers MUST clear User on the returned URL after use.
func BuildUpstreamURL(cred provider.ResolvedCredential) (*url.URL, error) {
	return buildUpstreamURL(cred)
}

// ParseExitIP extracts a validated IPv4/IPv6 literal from plain-text or {"ip":...} JSON.
func ParseExitIP(body []byte) (string, bool) {
	return parseExitIP(body)
}

// IsTargetBlocked enforces SSRF egress protection against loopback/private/link-local/mapped/obfuscated targets.
func IsTargetBlocked(host string, opts ForwarderOptions) bool {
	return isTargetBlocked(host, opts)
}

// IsTargetBlockedWithLookup enforces both static target checks and DNS-resolved IP checks.
func IsTargetBlockedWithLookup(ctx context.Context, host string, opts ForwarderOptions) bool {
	return isTargetBlockedWithLookup(ctx, host, opts)
}

func buildUpstreamURL(cred provider.ResolvedCredential) (*url.URL, error) {
	if cred.Protocol == provider.ProtocolWireGuard || cred.Protocol == provider.ProtocolSDK {
		return nil, pberrors.NewUnsupported("protocol not supported by HTTP credential broker yet", provider.ErrUnsupported)
	}
	if strings.TrimSpace(cred.Endpoint) != "" {
		u, err := url.Parse(cred.Endpoint)
		if err != nil || u.Host == "" {
			return nil, pberrors.NewValidation("invalid stored proxy endpoint", err)
		}
		if (cred.Username != "" || cred.Password != "") && u.User == nil {
			u.User = url.UserPassword(cred.Username, cred.Password)
		}
		return u, nil
	}
	if strings.TrimSpace(cred.Host) == "" || cred.Port <= 0 || cred.Port > 65535 {
		return nil, pberrors.NewValidation("proxy credential missing host or port", nil)
	}
	scheme := "http"
	if cred.Protocol == provider.ProtocolHTTPS {
		scheme = "https"
	} else if cred.Protocol == provider.ProtocolSOCKS5 {
		scheme = "socks5"
	}
	u := &url.URL{
		Scheme: scheme,
		Host:   net.JoinHostPort(cred.Host, strconv.Itoa(cred.Port)),
	}
	if cred.Username != "" || cred.Password != "" {
		u.User = url.UserPassword(cred.Username, cred.Password)
	}
	return u, nil
}

func buildBrokerEnv(base []string, localProxyURL string) []string {
	out := make([]string, 0, len(base)+6)
	for _, entry := range base {
		k, _, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		switch strings.ToUpper(k) {
		// NO_PROXY/no_proxy must be stripped too, otherwise a pre-existing exclusion
		// list (e.g. NO_PROXY=*) makes the child reach hosts directly, silently
		// bypassing the authenticated broker forwarder.
		case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY":
			continue
		default:
			out = append(out, entry)
		}
	}

	// Windows environment names are case-insensitive and Go de-duplicates them when
	// building the child environment, so emitting both casings would drop one set.
	if runtime.GOOS == "windows" {
		out = append(out,
			"HTTP_PROXY="+localProxyURL,
			"HTTPS_PROXY="+localProxyURL,
			"ALL_PROXY="+localProxyURL,
		)
		return out
	}
	out = append(out,
		"HTTP_PROXY="+localProxyURL,
		"HTTPS_PROXY="+localProxyURL,
		"ALL_PROXY="+localProxyURL,
		"http_proxy="+localProxyURL,
		"https_proxy="+localProxyURL,
		"all_proxy="+localProxyURL,
	)
	return out
}

func parseExitIP(body []byte) (string, bool) {
	trimmed := strings.TrimSpace(string(body))
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		return addr.Unmap().String(), true
	}
	var obj struct {
		IP string `json:"ip"`
	}
	if err := json.Unmarshal(body, &obj); err == nil {
		if addr, err := netip.ParseAddr(strings.TrimSpace(obj.IP)); err == nil {
			return addr.Unmap().String(), true
		}
	}
	return "", false
}

func normalizeTargetHost(host string) string {
	h := strings.TrimSpace(strings.ToLower(host))
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	// Fully-qualified names may carry a trailing dot ("127.0.0.1.", "localhost.").
	h = strings.TrimSuffix(h, ".")
	return h
}

func isTargetBlocked(host string, opts ForwarderOptions) bool {
	h := normalizeTargetHost(host)
	if h == "" || strings.ContainsAny(h, " \t\r\n\x00/\\@?#") {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return isAddrBlocked(addr, opts)
	}
	if isObfuscatedNumericIP(h) {
		return true
	}
	if h == "metadata" || h == "metadata.google.internal" ||
		strings.HasSuffix(h, ".internal") || strings.HasSuffix(h, ".local") {
		return true
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") ||
		h == "ip6-localhost" || h == "ip6-loopback" || h == "localhost.localdomain" {
		return !opts.AllowLoopbackForTest
	}
	return false
}

func isTargetBlockedWithLookup(ctx context.Context, host string, opts ForwarderOptions) bool {
	if isTargetBlocked(host, opts) {
		return true
	}
	h := normalizeTargetHost(host)
	if _, err := netip.ParseAddr(h); err == nil {
		return false
	}

	lookupCtx, cancel := context.WithTimeout(ctx, dnsLookupTimeout)
	defer cancel()

	var addrs []netip.Addr
	var err error
	if opts.LookupIPs != nil {
		addrs, err = opts.LookupIPs(lookupCtx, h)
	} else {
		ips, lErr := net.DefaultResolver.LookupIPAddr(lookupCtx, h)
		err = lErr
		for _, ip := range ips {
			if a, ok := netip.AddrFromSlice(ip.IP); ok {
				addrs = append(addrs, a)
			}
		}
	}
	if err != nil {
		// On isolated proxy-only networks where local DNS is unavailable, rely on
		// upstream proxy resolution while still blocking known local/internal names above.
		return false
	}
	for _, a := range addrs {
		if isAddrBlocked(a, opts) {
			return true
		}
	}
	return false
}

// newUpstreamDialer checks the resolved IP of upstream proxy sockets. It allows
// loopback and private IPs only when AllowLocalUpstream is set.
func newUpstreamDialer(opts ForwarderOptions) *net.Dialer {
	timeout := opts.DialTimeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	return &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
		Control: func(_, address string, raw syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return errors.New("proxy: invalid upstream socket IP address")
			}
			if isUpstreamAddrBlocked(ap.Addr(), opts) {
				return pberrors.NewPolicyDenied("upstream socket IP blocked by policy")
			}
			if opts.SocketProtector != nil {
				var protectErr error
				if err := raw.Control(func(fd uintptr) {
					if !opts.SocketProtector.Protect(int(fd)) {
						protectErr = errors.New("proxy: socket protection refused")
					}
				}); err != nil {
					return err
				}
				if protectErr != nil {
					return protectErr
				}
			}
			return nil
		},
	}
}

func isUpstreamAddrBlocked(addr netip.Addr, opts ForwarderOptions) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap().WithZone("")
	// Metadata endpoints are checked before the local-upstream exception so that
	// AllowLocalUpstream cannot reach them through a ULA address.
	if isCloudMetadataAddr(addr) {
		return true
	}
	if opts.AllowLocalUpstream && (addr.IsLoopback() || addr.IsPrivate()) {
		return false
	}
	return isAddrBlocked(addr, opts)
}

func isUpstreamHostBlocked(host string, opts ForwarderOptions) bool {
	if !opts.AllowLocalUpstream {
		return isTargetBlocked(host, opts)
	}
	h := normalizeTargetHost(host)
	if h == "" || strings.ContainsAny(h, " \t\r\n\x00/\\@?#") {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return isUpstreamAddrBlocked(addr, opts)
	}
	if isObfuscatedNumericIP(h) {
		return true
	}
	return h == "metadata" || h == "metadata.google.internal" || strings.HasSuffix(h, ".internal")
}

func isUpstreamBlockedWithLookup(ctx context.Context, host string, opts ForwarderOptions) bool {
	if isUpstreamHostBlocked(host, opts) {
		return true
	}
	h := normalizeTargetHost(host)
	if _, err := netip.ParseAddr(h); err == nil {
		return false
	}

	lookupCtx, cancel := context.WithTimeout(ctx, dnsLookupTimeout)
	defer cancel()

	var addrs []netip.Addr
	var err error
	if opts.LookupIPs != nil {
		addrs, err = opts.LookupIPs(lookupCtx, h)
	} else {
		ips, lErr := net.DefaultResolver.LookupIPAddr(lookupCtx, h)
		err = lErr
		for _, ip := range ips {
			if a, ok := netip.AddrFromSlice(ip.IP); ok {
				addrs = append(addrs, a)
			}
		}
	}
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if isUpstreamAddrBlocked(a, opts) {
			return true
		}
	}
	return false
}

// cloudMetadataAddrs lists known cloud metadata endpoints. They stay blocked even
// when a caller relaxes local address policy (AllowLocalUpstream, AllowedCIDRs, or
// AllowLoopbackForTest), on both the target and the upstream paths.
//
// 100.100.100.200 (Alibaba Cloud) and 169.254.169.254 are also covered by the
// generic CGNAT and link-local rules; they stay in this list so a future change to
// those rules cannot silently unblock them.
var cloudMetadataAddrs = []netip.Addr{
	netip.MustParseAddr("169.254.169.254"), // AWS, Azure, GCP, and Oracle IMDS (IPv4)
	netip.MustParseAddr("fd00:ec2::254"),   // AWS IMDS (IPv6, ULA)
	netip.MustParseAddr("fd20:ce::254"),    // GCP IMDS (IPv6-only VMs, ULA)
	netip.MustParseAddr("100.100.100.200"), // Alibaba Cloud metadata
}

func isCloudMetadataAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap().WithZone("")
	for _, m := range cloudMetadataAddrs {
		if addr == m {
			return true
		}
	}
	return false
}

func isAddrBlocked(addr netip.Addr, opts ForwarderOptions) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap().WithZone("")
	if isCloudMetadataAddr(addr) {
		return true
	}
	for _, prefix := range opts.AllowedCIDRs {
		if prefix.Contains(addr) {
			return false
		}
	}
	if opts.AllowLoopbackForTest && addr.IsLoopback() {
		return false
	}
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() ||
		addr.IsInterfaceLocalMulticast() || addr.IsUnspecified() {
		return true
	}
	if addr.Is4() {
		b := addr.As4()
		// 0.0.0.0/8 ("this network")
		if b[0] == 0 {
			return true
		}
		// 100.64.0.0/10 (CGNAT / shared space, e.g. 100.100.100.200 metadata)
		if b[0] == 100 && (b[1]&0xC0) == 64 {
			return true
		}
	}
	return false
}

// isObfuscatedNumericIP detects hex (0x7f000001), octal (0177.0.0.1), integer (2130706433),
// or shortened IPv4 forms (127.1) that standard netip.ParseAddr rejects.
func isObfuscatedNumericIP(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) == 0 || len(parts) > 4 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		if _, err := strconv.ParseUint(p, 0, 64); err != nil {
			return false
		}
	}
	return true
}

func stripHopByHopHeaders(h http.Header) {
	if conn := h.Get("Connection"); conn != "" {
		for _, f := range strings.Split(conn, ",") {
			if name := strings.TrimSpace(f); name != "" {
				h.Del(name)
			}
		}
	}
	for _, name := range []string{
		"Connection",
		"Proxy-Connection",
		"Keep-Alive",
		"Proxy-Authenticate",
		"Proxy-Authorization",
		"TE",
		"Trailer",
		"Transfer-Encoding",
		"Upgrade",
	} {
		h.Del(name)
	}
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}

func randomHex(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

type chanListener struct {
	addr net.Addr
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func newChanListener(addr net.Addr) *chanListener {
	return &chanListener{
		addr: addr,
		ch:   make(chan net.Conn, 64),
		done: make(chan struct{}),
	}
}

func (l *chanListener) Enqueue(c net.Conn) bool {
	select {
	case <-l.done:
		return false
	case l.ch <- c:
		return true
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c, ok := <-l.ch:
		if !ok {
			return nil, net.ErrClosed
		}
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() {
		close(l.done)
		for {
			select {
			case c := <-l.ch:
				_ = c.Close()
			default:
				return
			}
		}
	})
	return nil
}

func (l *chanListener) Addr() net.Addr {
	return l.addr
}

type trackedPeekConn struct {
	net.Conn
	first    byte
	hasFirst bool
	onClose  func()
	once     sync.Once
}

func (c *trackedPeekConn) Read(p []byte) (int, error) {
	if c.hasFirst && len(p) > 0 {
		p[0] = c.first
		c.hasFirst = false
		if len(p) == 1 {
			return 1, nil
		}
		n, err := c.Conn.Read(p[1:])
		return 1 + n, err
	}
	return c.Conn.Read(p)
}

func (c *trackedPeekConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}
