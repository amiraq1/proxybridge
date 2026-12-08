package diagnostics_test

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"proxybridge/internal/core"
	"proxybridge/internal/diagnostics"
	"proxybridge/internal/proxy"
	"proxybridge/pkg/provider"
)

type stubResolver struct {
	addrs []net.IPAddr
	err   error
}

func (s stubResolver) LookupIPAddr(_ context.Context, _ string) ([]net.IPAddr, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.addrs, nil
}

func startAuthProxyServer(t *testing.T, user, pass, exitIP string, statusOverride int) *httptest.Server {
	t.Helper()
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != wantAuth {
			w.Header().Set("Proxy-Authenticate", `Basic realm="TestProxy"`)
			http.Error(w, "auth failed CANARY_BODY_407_SECRET", http.StatusProxyAuthRequired)
			return
		}
		if statusOverride > 0 {
			http.Error(w, "proxy error CANARY_BODY_502_SECRET", statusOverride)
			return
		}
		if strings.Contains(r.URL.String(), "/ip") {
			_, _ = io.WriteString(w, exitIP)
			return
		}
		if strings.Contains(r.URL.String(), "/dns-leak") {
			_, _ = io.WriteString(w, `{"dns_ip":"`+exitIP+`"}`)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestDiagnosticsDirectVsProxyAndLatencyAggregation(t *testing.T) {
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ip":
			_, _ = io.WriteString(w, `{"ip":"198.51.100.10"}`)
		case "/dns-leak":
			_, _ = io.WriteString(w, `{"dns_ip":"203.0.113.55"}`)
		default:
			time.Sleep(5 * time.Millisecond)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer targetSrv.Close()

	proxySrv := startAuthProxyServer(t, "u1", "CANARY_PROXY_PASS_12345", "203.0.113.55", 0)

	eng := diagnostics.NewEngine(proxy.ForwarderOptions{
		AllowLoopbackForTest: true,
		DialTimeout:          2 * time.Second,
	})
	eng.WithResolver(stubResolver{
		addrs: []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}},
	})

	// 1. Direct check
	directRep, err := eng.Run(context.Background(), nil, core.DiagnosticsConfig{
		TargetURL:  targetSrv.URL + "/probe",
		IPEndpoint: targetSrv.URL + "/ip",
		DNSHost:    "example.com",
		Samples:    3,
		Timeout:    2 * time.Second,
	})
	if err != nil {
		t.Fatalf("direct Run failed: %v", err)
	}
	if directRep.Mode != "direct" || directRep.Status != diagnostics.HealthHealthy || directRep.SamplesSucceeded != 3 {
		t.Fatalf("unexpected direct report: %+v", directRep)
	}
	if directRep.ExitIP != "198.51.100.10" || directRep.DNS == nil || !directRep.DNS.Success {
		t.Fatalf("unexpected direct IP/DNS result: %+v", directRep)
	}
	if directRep.MinMS > directRep.AvgMS || directRep.AvgMS > directRep.MaxMS {
		t.Fatalf("invalid latency bounds: min=%d avg=%d max=%d", directRep.MinMS, directRep.AvgMS, directRep.MaxMS)
	}

	// 2. Proxied check with direct comparison + DNS leak endpoint
	cred := provider.ResolvedCredential{
		Track:    provider.TrackHostedProxy,
		Protocol: provider.ProtocolHTTPS,
		Endpoint: strings.Replace(proxySrv.URL, "http://", "http://u1:CANARY_PROXY_PASS_12345@", 1),
	}
	proxyRep, err := eng.Run(context.Background(), &cred, core.DiagnosticsConfig{
		ProxyID:         "px_1",
		TargetURL:       targetSrv.URL + "/probe",
		IPEndpoint:      targetSrv.URL + "/ip",
		DNSHost:         "example.com",
		CheckDNSLeak:    true,
		DNSLeakEndpoint: targetSrv.URL + "/dns-leak",
		Samples:         4,
		Timeout:         2 * time.Second,
		CompareDirect:   true,
	})
	if err != nil {
		t.Fatalf("proxy Run failed: %v", err)
	}
	if proxyRep.Status != diagnostics.HealthHealthy || proxyRep.ExitIP != "203.0.113.55" || proxyRep.DirectExitIP != "198.51.100.10" {
		t.Fatalf("unexpected proxy IP comparison: %+v", proxyRep)
	}
	if proxyRep.DirectVsProxyDiff == nil || !*proxyRep.DirectVsProxyDiff {
		t.Fatalf("expected DirectVsProxyDiff=true, got %+v", proxyRep.DirectVsProxyDiff)
	}
	if proxyRep.DNS == nil || !proxyRep.DNS.LeakChecked || !proxyRep.DNS.LeakEndpointUsed || proxyRep.DNS.LeakRisk != "none" {
		t.Fatalf("unexpected DNS leak check result: %+v", proxyRep.DNS)
	}
}

func TestDiagnosticsDegradedAndUnreachableClassifications(t *testing.T) {
	var calls atomic.Int32
	flakySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := calls.Add(1)
		if n == 2 {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = io.WriteString(w, "CANARY_FLAKY_BODY_SECRET")
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer flakySrv.Close()

	eng := diagnostics.NewEngine(proxy.ForwarderOptions{
		AllowLoopbackForTest: true,
		DialTimeout:          500 * time.Millisecond,
	})
	eng.WithResolver(stubResolver{addrs: []net.IPAddr{{IP: net.ParseIP("192.0.2.1")}}})

	degraded, err := eng.Run(context.Background(), nil, core.DiagnosticsConfig{
		TargetURL:  flakySrv.URL,
		IPEndpoint: "none",
		DNSHost:    "example.com",
		Samples:    3,
		Timeout:    500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("degraded Run error: %v", err)
	}
	if degraded.Status != diagnostics.HealthDegraded || degraded.SamplesSucceeded != 2 || degraded.SamplesRequested != 3 {
		t.Fatalf("expected degraded 2/3, got %+v", degraded)
	}
	if strings.Contains(degraded.ErrorSummary, "CANARY_FLAKY_BODY_SECRET") {
		t.Fatalf("error body leaked into ErrorSummary: %q", degraded.ErrorSummary)
	}

	// Timeout -> unreachable + failure_kind=timeout
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(250 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer slowSrv.Close()

	timedOut, err := eng.Run(context.Background(), nil, core.DiagnosticsConfig{
		TargetURL:  slowSrv.URL,
		IPEndpoint: "none",
		DNSHost:    "none",
		Samples:    2,
		Timeout:    40 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("timeout Run unexpected err: %v", err)
	}
	if timedOut.Status != diagnostics.HealthUnreachable || timedOut.FailureKind != diagnostics.FailureTimeout || timedOut.SuccessRate != 0 {
		t.Fatalf("expected unreachable timeout, got %+v", timedOut)
	}

	// Proxy auth 407 failure classification without body leakage
	authFailProxy := startAuthProxyServer(t, "good", "goodpass", "203.0.113.55", 0)
	badCred := provider.ResolvedCredential{
		Track:    provider.TrackHostedProxy,
		Protocol: provider.ProtocolHTTPS,
		Endpoint: strings.Replace(authFailProxy.URL, "http://", "http://bad:wrongpass@", 1),
	}
	authRep, err := eng.Run(context.Background(), &badCred, core.DiagnosticsConfig{
		ProxyID:    "px_authfail",
		TargetURL:  flakySrv.URL,
		IPEndpoint: "none",
		DNSHost:    "none",
		Samples:    1,
		Timeout:    500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("auth fail Run err: %v", err)
	}
	if authRep.Status != diagnostics.HealthUnreachable || authRep.FailureKind != diagnostics.FailureProxyAuthError {
		t.Fatalf("expected proxy_auth_error, got %+v", authRep)
	}
	if strings.Contains(authRep.ErrorSummary, "CANARY_BODY_407_SECRET") || strings.Contains(authRep.ErrorSummary, "wrongpass") {
		t.Fatalf("secret leaked in auth ErrorSummary: %q", authRep.ErrorSummary)
	}

	// DNS lookup error inside DNS check
	eng.WithResolver(stubResolver{err: errors.New("lookup failed")})
	dnsFailRep, err := eng.Run(context.Background(), nil, core.DiagnosticsConfig{
		TargetURL:  flakySrv.URL,
		IPEndpoint: "none",
		DNSHost:    "nonexistent.invalid",
		Samples:    1,
		Timeout:    300 * time.Millisecond,
	})
	if err != nil || dnsFailRep.DNS == nil || dnsFailRep.DNS.Success {
		t.Fatalf("expected DNS failure in DNS probe, got %+v, err=%v", dnsFailRep.DNS, err)
	}
}
