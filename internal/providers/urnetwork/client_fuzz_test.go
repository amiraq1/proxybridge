package urnetwork_test

import (
	"testing"

	"proxybridge/internal/providers/urnetwork"
)

func FuzzURnetworkResponseParsing(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{"clients":[],"plan":{"pro":false,"pro_features_enforced":true}}`),
		[]byte(`{"clients":[{"client_id":"cid-1","device_name":"pb_tag_1","proxy_config_result":{"https_proxy_url":"https://127.0.0.1:8443"}}],"error":{"message":"ok"}}`),
		[]byte(`{"error":"rate limit exceeded"}`),
		[]byte(`{"error":{"code":"PLAN_REQUIRED"}}`),
		[]byte(`{"client_id":"cid-2","proxy_config_result":{"socks5_proxy_url":"socks5://user:pass@proxy.example:1080"}}`),
		[]byte(`{"clients":null,"error":123}`),
		[]byte(`{invalid-json`),
		[]byte(``),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		_, _ = urnetwork.DecodeProxiesResponse(raw)
		_, _ = urnetwork.DecodeAuthClientResponse(raw)
	})
}
