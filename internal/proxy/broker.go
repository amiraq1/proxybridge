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
	"strconv"
	"strings"
	"sync"
	"time"

	netproxy "golang.org/x/net/proxy"

	"proxybridge/internal/core"
	pberrors "proxybridge/pkg/errors"
	"proxybridge/pkg/provider"
)

const DefaultIPCheckURL = "https://api.ipify.org"

// ForwarderOptions configures optional test/egress policies for Forwarder and Tester.
type ForwarderOptions struct {
	AllowLoopbackForTest bool
	AllowedCIDRs         []netip.Prefix
	DialTimeout          time.Duration
}

// Forwarder is an ephemeral, authenticated local HTTP/CONNECT proxy bound to 127.0.0.1:0.
// Upstream credentials stay strictly in memory and are never exposed to local clients.
type Forwarder struct {
	ln          net.Listener
	server      *http.Server
	sessionUser string
	sessionPass string
	upstreamURL *url.URL
	transport   *http.Transport
	opts        ForwarderOptions

	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup
}

// StartForwarder starts an authenticated local HTTP proxy listener on 127.0.0.1:0.
func StartForwarder(cred provider.ResolvedCredential, opts ForwarderOptions) (*Forwarder, error) {
	upURL, err := buildUpstreamURL(cred)
	if err != nil {
		return nil, err
	}
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = 15 * time.Second
	}

	userHex, err := randomHex(8)
	if err != nil {
		return nil, fmt.Errorf("proxy: generate session user: %w", err)
	}
	passHex, err := randomHex(32)
	if err != nil {
		return nil, fmt.Errorf("proxy: generate session pass: %w", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("proxy: listen 127.0.0.1:0: %w", err)
	}

	tr := &http.Transport{
		ForceAttemptHTTP2: false,
	}
	if err := ConfigureTransport(tr, upURL, opts.DialTimeout); err != nil {
		_ = ln.Close()
		return nil, err
	}

	f := &Forwarder{
		ln:          ln,
		sessionUser: "pb_" + userHex,
		sessionPass: passHex,
		upstreamURL: upURL,
		opts:        opts,
		transport:   tr,
	}

	f.server = &http.Server{
		Handler:           f,
		ReadHeaderTimeout: 10 * time.Second,
	}

	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		_ = f.server.Serve(ln)
	}()

	return f, nil
}

// Addr returns the bound 127.0.0.1:<port> address.
func (f *Forwarder) Addr() string {
	return f.ln.Addr().String()
}

// LocalProxyURL returns the short-lived local proxy URL for the child environment.
func (f *Forwarder) LocalProxyURL() string {
	return fmt.Sprintf("http://%s:%s@%s", f.sessionUser, f.sessionPass, f.Addr())
}

// SessionCredentials returns the local session username and password (for testing).
func (f *Forwarder) SessionCredentials() (string, string) {
	return f.sessionUser, f.sessionPass
}

// Close shuts down the listener and scrubs upstream credential state in memory.
func (f *Forwarder) Close() error {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return nil
	}
	f.closed = true
	f.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err := f.server.Shutdown(ctx)
	_ = f.ln.Close()
	f.transport.CloseIdleConnections()
	f.wg.Wait()

	f.sessionPass = ""
	if f.upstreamURL != nil {
		f.upstreamURL.User = nil
		f.upstreamURL = nil
	}
	return err
}

func (f *Forwarder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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
	parts := strings.SplitN(string(decoded), ":", 2)
	if len(parts) != 2 {
		return false
	}
	uMatch := subtle.ConstantTimeCompare([]byte(parts[0]), []byte(f.sessionUser)) == 1
	pMatch := subtle.ConstantTimeCompare([]byte(parts[1]), []byte(f.sessionPass)) == 1
	return uMatch && pMatch
}

func (f *Forwarder) handleConnect(w http.ResponseWriter, r *http.Request) {
	targetHost, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		targetHost = r.Host
	}
	if isTargetBlocked(targetHost, f.opts) {
		http.Error(w, "egress target blocked by policy", http.StatusForbidden)
		return
	}

	upConn, upReader, err := f.dialUpstreamConnect(r.Context(), r.Host)
	if err != nil {
		http.Error(w, "upstream proxy tunnel failed", http.StatusBadGateway)
		return
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		_ = upConn.Close()
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, clientBuf, err := hijacker.Hijack()
	if err != nil {
		_ = upConn.Close()
		return
	}

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = upConn.Close()
		_ = clientConn.Close()
		return
	}

	// Flush any pre-buffered bytes from clientBuf/upReader before raw copy.
	var copyWG sync.WaitGroup
	copyWG.Add(2)
	go func() {
		defer copyWG.Done()
		defer closeWrite(upConn)
		if clientBuf != nil && clientBuf.Reader.Buffered() > 0 {
			_, _ = io.CopyN(upConn, clientBuf, int64(clientBuf.Reader.Buffered()))
		}
		_, _ = io.Copy(upConn, clientConn)
	}()
	go func() {
		defer copyWG.Done()
		defer closeWrite(clientConn)
		_, _ = io.Copy(clientConn, upReader)
	}()
	copyWG.Wait()
	_ = upConn.Close()
	_ = clientConn.Close()
}

func (f *Forwarder) handleHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL == nil || r.URL.Host == "" {
		http.Error(w, "absolute URL required", http.StatusBadRequest)
		return
	}
	if isTargetBlocked(r.URL.Hostname(), f.opts) {
		http.Error(w, "egress target blocked by policy", http.StatusForbidden)
		return
	}

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	outReq.Header = r.Header.Clone()
	outReq.Header.Del("Proxy-Authorization")
	outReq.Header.Del("Proxy-Connection")

	resp, err := f.transport.RoundTrip(outReq)
	if err != nil {
		http.Error(w, "upstream proxy request failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (f *Forwarder) dialUpstreamConnect(ctx context.Context, target string) (net.Conn, *bufio.Reader, error) {
	if f.upstreamURL == nil {
		return nil, nil, errors.New("upstream proxy unavailable")
	}
	if isSOCKS5Scheme(f.upstreamURL.Scheme) {
		dialer, err := socks5Dialer(f.upstreamURL, f.opts.DialTimeout)
		if err != nil {
			return nil, nil, err
		}
		var conn net.Conn
		if cd, ok := dialer.(netproxy.ContextDialer); ok {
			conn, err = cd.DialContext(ctx, "tcp", target)
		} else {
			conn, err = dialer.Dial("tcp", target)
		}
		if err != nil {
			return nil, nil, err
		}
		return conn, bufio.NewReader(conn), nil
	}
	dialer := &net.Dialer{Timeout: f.opts.DialTimeout}
	var conn net.Conn
	var err error
	if strings.EqualFold(f.upstreamURL.Scheme, "https") {
		td := &tls.Dialer{NetDialer: dialer}
		conn, err = td.DialContext(ctx, "tcp", f.upstreamURL.Host)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", f.upstreamURL.Host)
	}
	if err != nil {
		return nil, nil, err
	}

	var reqBuf strings.Builder
	reqBuf.WriteString("CONNECT ")
	reqBuf.WriteString(target)
	reqBuf.WriteString(" HTTP/1.1\r\nHost: ")
	reqBuf.WriteString(target)
	reqBuf.WriteString("\r\n")
	if f.upstreamURL.User != nil {
		u := f.upstreamURL.User.Username()
		p, _ := f.upstreamURL.User.Password()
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
	if isTargetBlocked(parsedCheck.Hostname(), b.opts) {
		return core.ConnectivityReport{}, pberrors.NewPolicyDenied("connectivity check target blocked by egress policy")
	}

	upURL, err := buildUpstreamURL(cred)
	if err != nil {
		return core.ConnectivityReport{}, err
	}
	defer func() {
		upURL.User = nil
	}()

	tr := &http.Transport{}
	if err := ConfigureTransport(tr, upURL, b.opts.DialTimeout); err != nil {
		return core.ConnectivityReport{}, err
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   b.opts.DialTimeout,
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
		return 1, pberrors.NewGeneral("failed to start ephemeral proxy forwarder", err)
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
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	baseDialer := &net.Dialer{Timeout: timeout}
	if upURL == nil {
		tr.Proxy = nil
		tr.DialContext = baseDialer.DialContext
		return nil
	}
	if isSOCKS5Scheme(upURL.Scheme) {
		dialer, err := socks5Dialer(upURL, timeout)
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
	tr.DialContext = baseDialer.DialContext
	return nil
}

func isSOCKS5Scheme(scheme string) bool {
	return strings.EqualFold(scheme, "socks5") || strings.EqualFold(scheme, "socks5h")
}

func socks5Dialer(upURL *url.URL, timeout time.Duration) (netproxy.Dialer, error) {
	var auth *netproxy.Auth
	if upURL.User != nil {
		p, _ := upURL.User.Password()
		auth = &netproxy.Auth{
			User:     upURL.User.Username(),
			Password: p,
		}
	}
	return netproxy.SOCKS5("tcp", upURL.Host, auth, &net.Dialer{Timeout: timeout})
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

// IsTargetBlocked enforces SSRF egress protection against loopback/private/link-local targets.
func IsTargetBlocked(host string, opts ForwarderOptions) bool {
	return isTargetBlocked(host, opts)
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
		case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY":
			continue
		default:
			out = append(out, entry)
		}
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
		return addr.String(), true
	}
	var obj struct {
		IP string `json:"ip"`
	}
	if err := json.Unmarshal(body, &obj); err == nil {
		if addr, err := netip.ParseAddr(strings.TrimSpace(obj.IP)); err == nil {
			return addr.String(), true
		}
	}
	return "", false
}

func isTargetBlocked(host string, opts ForwarderOptions) bool {
	h := strings.TrimSpace(strings.ToLower(host))
	if h == "" {
		return true
	}
	addr, err := netip.ParseAddr(h)
	if err != nil {
		if opts.AllowLoopbackForTest && (h == "localhost" || strings.HasSuffix(h, ".localhost")) {
			return false
		}
		return h == "localhost" || strings.HasSuffix(h, ".localhost")
	}

	for _, prefix := range opts.AllowedCIDRs {
		if prefix.Contains(addr) {
			return false
		}
	}
	if opts.AllowLoopbackForTest && addr.IsLoopback() {
		return false
	}
	return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsUnspecified()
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
