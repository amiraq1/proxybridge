package proxy_test

import (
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

func BenchmarkForwarderHTTP(b *testing.B) {
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer targetSrv.Close()

	upSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("u:p"))
		if r.Header.Get("Proxy-Authorization") != wantAuth {
			http.Error(w, "auth", http.StatusProxyAuthRequired)
			return
		}
		resp, err := http.Get(r.URL.String())
		if err != nil {
			http.Error(w, "err", http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	defer upSrv.Close()

	upURL, _ := url.Parse(upSrv.URL)
	upHost, _, _ := net.SplitHostPort(upURL.Host)
	cred := provider.ResolvedCredential{
		Track:    provider.TrackHostedProxy,
		Protocol: provider.ProtocolHTTP,
		Host:     upHost,
		Endpoint: strings.Replace(upSrv.URL, "http://", "http://u:p@", 1),
		Username: "u",
		Password: "p",
	}

	b.Run("StartAndClose", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			fwd, err := proxy.StartForwarder(cred, proxy.ForwarderOptions{AllowLoopbackForTest: true})
			if err != nil {
				b.Fatalf("StartForwarder: %v", err)
			}
			_ = fwd.Close()
		}
	})

	fwd, err := proxy.StartForwarder(cred, proxy.ForwarderOptions{AllowLoopbackForTest: true})
	if err != nil {
		b.Fatalf("StartForwarder: %v", err)
	}
	defer func() { _ = fwd.Close() }()

	localURL, _ := url.Parse(fwd.LocalProxyURL())
	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(localURL),
		},
	}

	b.Run("HTTPThroughput", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			resp, err := client.Get(targetSrv.URL)
			if err != nil {
				b.Fatalf("Get: %v", err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
	})
}
