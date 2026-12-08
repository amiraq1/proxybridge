package proxy

import (
	"strings"
	"testing"
)

// TestBuildBrokerEnvStripsNoProxyAndInheritedProxyVars proves a child process cannot
// silently bypass the authenticated local forwarder through inherited proxy settings.
func TestBuildBrokerEnvStripsNoProxyAndInheritedProxyVars(t *testing.T) {
	base := []string{
		"PATH=/usr/bin",
		"NO_PROXY=*",
		"no_proxy=example.com,localhost",
		"HTTP_PROXY=http://corp-proxy:3128",
		"http_proxy=http://corp-proxy:3128",
		"HTTPS_PROXY=http://corp-proxy:3128",
		"ALL_PROXY=http://corp-proxy:3128",
		"REQUEST_METHOD=GET",
	}
	const localProxyURL = "http://pb_session:token@127.0.0.1:45678"

	env := buildBrokerEnv(base, localProxyURL)
	joined := strings.Join(env, "\n")

	for _, forbidden := range []string{"NO_PROXY", "no_proxy", "corp-proxy:3128", "example.com"} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("child env must not contain %q:\n%s", forbidden, joined)
		}
	}
	if !strings.Contains(joined, "127.0.0.1:45678") {
		t.Fatalf("child env must point at the local forwarder:\n%s", joined)
	}
	if !strings.Contains(joined, "PATH=/usr/bin") {
		t.Fatalf("unrelated environment variables must be preserved:\n%s", joined)
	}
}
