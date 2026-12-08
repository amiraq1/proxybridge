package diagnostics

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"proxybridge/internal/core"
	"proxybridge/internal/policy"
	"proxybridge/internal/proxy"
	"proxybridge/pkg/contracts"
	pberrors "proxybridge/pkg/errors"
	"proxybridge/pkg/provider"
)

const (
	DefaultTargetURL  = "https://www.gstatic.com/generate_204"
	DefaultIPEndpoint = proxy.DefaultIPCheckURL
	DefaultDNSHost    = "example.com"
	DefaultSamples    = 3
	DefaultTimeout    = 10 * time.Second
)

const (
	FailureTimeout             = "timeout"
	FailureDNSError            = "dns_error"
	FailureTLSError            = "tls_error"
	FailureProxyAuthError      = "proxy_auth_error"
	FailureUpstreamUnreachable = "upstream_unreachable"
)

const (
	HealthHealthy     = "healthy"
	HealthDegraded    = "degraded"
	HealthUnreachable = "unreachable"
)

// DNSResolver abstracts local DNS lookups for deterministic unit testing.
type DNSResolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// Engine executes modular reachability, latency, exit-IP, DNS, and stability diagnostics.
type Engine struct {
	opts     proxy.ForwarderOptions
	resolver DNSResolver
}

// NewEngine constructs a diagnostics Engine with explicit SSRF/dial options.
func NewEngine(opts proxy.ForwarderOptions) *Engine {
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = DefaultTimeout
	}
	return &Engine{
		opts:     opts,
		resolver: net.DefaultResolver,
	}
}

// WithResolver overrides the DNS resolver (used in offline tests).
func (e *Engine) WithResolver(r DNSResolver) {
	if r != nil {
		e.resolver = r
	}
}

// TestConnectivity implements core.ProxyTester by delegating to the diagnostics engine.
func (e *Engine) TestConnectivity(ctx context.Context, cred provider.ResolvedCredential, checkURL string) (core.ConnectivityReport, error) {
	defer cred.Zero()
	if strings.TrimSpace(checkURL) == "" {
		checkURL = DefaultIPEndpoint
	}
	rep, err := e.Run(ctx, &cred, core.DiagnosticsConfig{
		TargetURL:     checkURL,
		IPEndpoint:    checkURL,
		DNSHost:       "none",
		Samples:       1,
		Timeout:       e.opts.DialTimeout,
		CompareDirect: false,
	})
	if err != nil {
		return core.ConnectivityReport{
			Reachable: false,
			LatencyMS: rep.AvgMS,
			CheckedAt: rep.CheckedAt,
		}, err
	}
	if rep.Status == HealthUnreachable {
		msg := rep.ErrorSummary
		if msg == "" {
			msg = "proxy connectivity check failed"
		}
		return core.ConnectivityReport{
			Reachable: false,
			LatencyMS: rep.AvgMS,
			CheckedAt: rep.CheckedAt,
		}, pberrors.NewProviderNetwork(pberrors.CodeProviderNetwork, msg, "", true, nil)
	}
	return core.ConnectivityReport{
		Reachable: true,
		LatencyMS: rep.AvgMS,
		ExitIP:    rep.ExitIP,
		CheckedAt: rep.CheckedAt,
	}, nil
}

// Run executes reachability/latency samples, exit-IP comparison, DNS resolution (+ optional leak check),
// and health classification without exposing proxy URLs or upstream credentials.
func (e *Engine) Run(ctx context.Context, cred *provider.ResolvedCredential, cfg core.DiagnosticsConfig) (contracts.DiagnosticsReport, error) {
	cfg = e.normalizeConfig(cfg)

	mode := "direct"
	if cred != nil {
		mode = "proxy"
	}

	report := contracts.DiagnosticsReport{
		RunID:            cfg.RunID,
		Mode:             mode,
		ProxyID:          cfg.ProxyID,
		SamplesRequested: cfg.Samples,
		CheckedAt:        time.Now().UTC(),
	}

	if err := e.validateURLTarget(cfg.TargetURL); err != nil {
		return report, err
	}
	if !isDisabled(cfg.IPEndpoint) {
		if err := e.validateURLTarget(cfg.IPEndpoint); err != nil {
			return report, err
		}
	}
	if cfg.CheckDNSLeak && strings.TrimSpace(cfg.DNSLeakEndpoint) != "" {
		if err := e.validateURLTarget(cfg.DNSLeakEndpoint); err != nil {
			return report, err
		}
	}

	httpClient, cleanup, err := e.buildHTTPClient(cred, cfg.Timeout)
	if err != nil {
		return report, err
	}
	defer cleanup()

	// 1. Reachability & Latency Probe (N samples)
	samples := make([]contracts.DiagnosticsSampleResult, 0, cfg.Samples)
	latencies := make([]int64, 0, cfg.Samples)
	var firstFailureKind string
	var lastHTTPStatus int

	for i := 1; i <= cfg.Samples; i++ {
		sample := e.probeOnce(ctx, httpClient, cfg.TargetURL, cfg.Timeout, i)
		samples = append(samples, sample)
		if sample.HTTPStatus > 0 {
			lastHTTPStatus = sample.HTTPStatus
		}
		if sample.Success {
			latencies = append(latencies, sample.LatencyMS)
		} else if firstFailureKind == "" {
			firstFailureKind = sample.FailureKind
		}
	}

	report.Samples = samples
	report.SamplesSucceeded = len(latencies)
	report.SuccessRate = float64(report.SamplesSucceeded) / float64(report.SamplesRequested)
	report.HTTPStatus = lastHTTPStatus
	report.FailureKind = firstFailureKind

	if len(latencies) > 0 {
		minV, maxV, sumV := latencies[0], latencies[0], int64(0)
		for _, v := range latencies {
			if v < minV {
				minV = v
			}
			if v > maxV {
				maxV = v
			}
			sumV += v
		}
		report.MinMS = minV
		report.MaxMS = maxV
		report.AvgMS = sumV / int64(len(latencies))

		if len(latencies) > 1 {
			var diffSum int64
			for i := 1; i < len(latencies); i++ {
				d := latencies[i] - latencies[i-1]
				if d < 0 {
					d = -d
				}
				diffSum += d
			}
			report.JitterMS = diffSum / int64(len(latencies)-1)
		}
	}

	switch {
	case report.SamplesSucceeded == 0:
		report.Status = HealthUnreachable
	case report.SamplesSucceeded < report.SamplesRequested:
		report.Status = HealthDegraded
	default:
		report.Status = HealthHealthy
	}

	// 2. Exit IP Probe (+ optional direct vs proxy comparison)
	if !isDisabled(cfg.IPEndpoint) {
		if ip, ipErr := e.fetchExitIP(ctx, httpClient, cfg.IPEndpoint, cfg.Timeout); ipErr == nil {
			report.ExitIP = ip
		}
		if cred != nil && cfg.CompareDirect {
			directClient, directCleanup, dErr := e.buildHTTPClient(nil, cfg.Timeout)
			if dErr == nil {
				if directIP, dirErr := e.fetchExitIP(ctx, directClient, cfg.IPEndpoint, cfg.Timeout); dirErr == nil {
					report.DirectExitIP = directIP
					if report.ExitIP != "" {
						diff := report.DirectExitIP != report.ExitIP
						report.DirectVsProxyDiff = &diff
					}
				}
				directCleanup()
			}
		}
	}

	// 3. DNS Check (+ optional DNS leak check)
	if !isDisabled(cfg.DNSHost) {
		report.DNS = e.runDNSProbe(ctx, httpClient, cfg, report.ExitIP, report.DirectExitIP)
	}

	// 4. Safe, Allowlisted Error Summary (never echoes raw HTTP error bodies or proxy URLs)
	report.ErrorSummary = buildSafeErrorSummary(report)
	return report, nil
}

func (e *Engine) probeOnce(ctx context.Context, client *http.Client, targetURL string, timeout time.Duration, index int) contracts.DiagnosticsSampleResult {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return contracts.DiagnosticsSampleResult{
			SampleIndex: index,
			Success:     false,
			FailureKind: FailureUpstreamUnreachable,
		}
	}

	start := time.Now()
	resp, err := client.Do(req)
	latency := time.Since(start).Milliseconds()
	if latency < 0 {
		latency = 0
	}

	if err != nil {
		return contracts.DiagnosticsSampleResult{
			SampleIndex: index,
			Success:     false,
			LatencyMS:   latency,
			FailureKind: classifyNetworkError(err),
		}
	}
	// Drain capped response body safely without copying into errors/logs.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	if resp.StatusCode == http.StatusProxyAuthRequired {
		return contracts.DiagnosticsSampleResult{
			SampleIndex: index,
			Success:     false,
			HTTPStatus:  resp.StatusCode,
			LatencyMS:   latency,
			FailureKind: FailureProxyAuthError,
		}
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 400 {
		return contracts.DiagnosticsSampleResult{
			SampleIndex: index,
			Success:     true,
			HTTPStatus:  resp.StatusCode,
			LatencyMS:   latency,
		}
	}
	return contracts.DiagnosticsSampleResult{
		SampleIndex: index,
		Success:     false,
		HTTPStatus:  resp.StatusCode,
		LatencyMS:   latency,
		FailureKind: FailureUpstreamUnreachable,
	}
}

func (e *Engine) fetchExitIP(ctx context.Context, client *http.Client, endpoint string, timeout time.Duration) (string, error) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("unexpected HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", err
	}
	ip, ok := proxy.ParseExitIP(body)
	if !ok {
		return "", errors.New("invalid IP response")
	}
	return ip, nil
}

func (e *Engine) runDNSProbe(
	ctx context.Context,
	client *http.Client,
	cfg core.DiagnosticsConfig,
	proxyExitIP, directExitIP string,
) *contracts.DNSCheckResult {
	res := &contracts.DNSCheckResult{
		Hostname:    policy.SanitizeProviderText(cfg.DNSHost),
		LeakChecked: cfg.CheckDNSLeak,
	}

	dnsCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	start := time.Now()
	addrs, err := e.resolver.LookupIPAddr(dnsCtx, cfg.DNSHost)
	res.LatencyMS = time.Since(start).Milliseconds()
	cancel()

	if err != nil {
		res.Success = false
		res.ErrorSummary = "local DNS lookup failed"
	} else {
		res.Success = true
		for i, a := range addrs {
			if i >= 8 {
				break
			}
			if ip, ok := netip.AddrFromSlice(a.IP); ok {
				res.ResolvedAddrs = append(res.ResolvedAddrs, ip.Unmap().String())
			}
		}
	}

	if cfg.CheckDNSLeak {
		if strings.TrimSpace(cfg.DNSLeakEndpoint) == "" {
			res.LeakEndpointUsed = false
			res.LeakRisk = "unknown"
			if res.ErrorSummary == "" {
				res.ErrorSummary = "no dns leak endpoint configured; local resolution only"
			}
			return res
		}
		res.LeakEndpointUsed = true
		leakIP, leakErr := e.fetchDNSLeakIP(ctx, client, cfg.DNSLeakEndpoint, cfg.Timeout)
		if leakErr != nil {
			res.LeakRisk = "unknown"
			if res.ErrorSummary == "" {
				res.ErrorSummary = "dns leak endpoint unreachable"
			}
			return res
		}
		res.LeakDNSIP = leakIP
		switch {
		case directExitIP != "" && proxyExitIP != "" && directExitIP != proxyExitIP && leakIP == directExitIP:
			res.LeakRisk = "potential_leak"
		case proxyExitIP != "" && leakIP == proxyExitIP:
			res.LeakRisk = "none"
		default:
			res.LeakRisk = "unknown"
		}
	}

	return res
}

func (e *Engine) fetchDNSLeakIP(ctx context.Context, client *http.Client, endpoint string, timeout time.Duration) (string, error) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("unexpected HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", err
	}
	if ip, ok := proxy.ParseExitIP(body); ok {
		return ip, nil
	}
	var payload struct {
		DNSIP string `json:"dns_ip"`
		IP    string `json:"ip"`
	}
	if err := json.Unmarshal(body, &payload); err == nil {
		for _, candidate := range []string{payload.DNSIP, payload.IP} {
			if addr, pErr := netip.ParseAddr(strings.TrimSpace(candidate)); pErr == nil {
				return addr.String(), nil
			}
		}
	}
	return "", errors.New("dns leak response lacked valid IP")
}

func (e *Engine) buildHTTPClient(cred *provider.ResolvedCredential, timeout time.Duration) (*http.Client, func(), error) {
	tr := &http.Transport{
		TLSHandshakeTimeout: timeout,
	}

	var upURL *url.URL
	if cred != nil {
		var err error
		upURL, err = proxy.BuildUpstreamURL(*cred)
		if err != nil {
			return nil, func() {}, err
		}
	}
	if err := proxy.ConfigureTransport(tr, upURL, timeout); err != nil {
		if upURL != nil {
			upURL.User = nil
		}
		return nil, func() {}, err
	}

	cleanup := func() {
		tr.CloseIdleConnections()
		if upURL != nil {
			upURL.User = nil
			upURL = nil
		}
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}, cleanup, nil
}

func (e *Engine) validateURLTarget(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return pberrors.NewValidation("invalid diagnostic target URL", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return pberrors.NewValidation("diagnostic target URL scheme must be http or https", nil)
	}
	if proxy.IsTargetBlocked(u.Hostname(), e.opts) {
		return pberrors.NewPolicyDenied("diagnostic target blocked by egress policy")
	}
	return nil
}

func (e *Engine) normalizeConfig(cfg core.DiagnosticsConfig) core.DiagnosticsConfig {
	if strings.TrimSpace(cfg.RunID) == "" {
		cfg.RunID = newDiagID()
	}
	if strings.TrimSpace(cfg.TargetURL) == "" {
		cfg.TargetURL = DefaultTargetURL
	}
	if strings.TrimSpace(cfg.IPEndpoint) == "" {
		cfg.IPEndpoint = DefaultIPEndpoint
	}
	if strings.TrimSpace(cfg.DNSHost) == "" {
		cfg.DNSHost = DefaultDNSHost
	}
	if cfg.Samples <= 0 {
		cfg.Samples = DefaultSamples
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	return cfg
}

func classifyNetworkError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return FailureTimeout
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return FailureTimeout
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return FailureDNSError
	}
	var tlsRec tls.RecordHeaderError
	var x509Err x509.UnknownAuthorityError
	var certErr x509.CertificateInvalidError
	var hostErr x509.HostnameError
	if errors.As(err, &tlsRec) || errors.As(err, &x509Err) || errors.As(err, &certErr) || errors.As(err, &hostErr) {
		return FailureTLSError
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "proxy authentication required") || strings.Contains(msg, "status 407") {
		return FailureProxyAuthError
	}
	if strings.Contains(msg, "tls:") || strings.Contains(msg, "x509:") {
		return FailureTLSError
	}
	return FailureUpstreamUnreachable
}

func buildSafeErrorSummary(rep contracts.DiagnosticsReport) string {
	switch rep.Status {
	case HealthHealthy:
		return ""
	case HealthDegraded:
		return policy.SanitizeProviderText(fmt.Sprintf(
			"partial probe failures (%d/%d succeeded, failure_kind=%s)",
			rep.SamplesSucceeded, rep.SamplesRequested, nonEmptyOr(rep.FailureKind, FailureUpstreamUnreachable),
		))
	default:
		switch rep.FailureKind {
		case FailureTimeout:
			return "request timed out"
		case FailureDNSError:
			return "DNS resolution failed"
		case FailureTLSError:
			return "TLS handshake failed"
		case FailureProxyAuthError:
			return "proxy authentication failed (HTTP 407)"
		default:
			if rep.HTTPStatus > 0 {
				return fmt.Sprintf("upstream unreachable (HTTP %d)", rep.HTTPStatus)
			}
			return "upstream unreachable"
		}
	}
}

func isDisabled(val string) bool {
	trimmed := strings.TrimSpace(strings.ToLower(val))
	return trimmed == "" || trimmed == "none" || trimmed == "-"
}

func nonEmptyOr(v, fallback string) string {
	if v != "" {
		return v
	}
	return fallback
}

func newDiagID() string {
	var b [12]byte
	_, _ = io.ReadFull(rand.Reader, b[:])
	return "diag_" + hex.EncodeToString(b[:])
}
