package standard

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"proxybridge/internal/policy"
	pberrors "proxybridge/pkg/errors"
	"proxybridge/pkg/provider"
)

// Provider implements pkg/provider.Provider and provider.Importer/RedactedExporter
// for manually configured HTTP CONNECT, HTTPS, and SOCKS5 proxies.
type Provider struct{}

func NewProvider() *Provider {
	return &Provider{}
}

func (p *Provider) Kind() string {
	return "standard"
}

func (p *Provider) Capabilities() provider.CapabilitySet {
	return provider.CapabilitySet{
		Tracks: []provider.Track{provider.TrackHostedProxy},
		Supported: map[provider.Capability]bool{
			provider.CapOperatorAuth:          false,
			provider.CapClientList:            false,
			provider.CapClientCreate:          false,
			provider.CapClientDelete:          false,
			provider.CapHostedProxyList:       false,
			provider.CapHostedProxyCreate:     false,
			provider.CapHostedProxyDelete:     true,
			provider.CapHostedProxyHTTP:       true,
			provider.CapHostedProxyHTTPS:      true,
			provider.CapHostedProxySOCKS5:     true,
			provider.CapHostedProxyWireGuard:  false,
			provider.CapHostedProxyUniqueExit: false,
			provider.CapProfileImport:         true,
			provider.CapProfileInspect:        true,
			provider.CapProfileRedactedExport: true,
			provider.CapWireGuardProfile:      false,
			provider.CapSDKSession:            false,
			provider.CapUsageRead:             false,
			provider.CapCorrelationTagMatch:   false,
		},
	}
}

func (p *Provider) ValidateCredentials(ctx context.Context, _ provider.AuthMaterial) (provider.AccountStatus, error) {
	if err := ctx.Err(); err != nil {
		return provider.AccountStatus{}, err
	}
	return provider.AccountStatus{
		ProviderKind: p.Kind(),
		SubjectID:    "local-standard",
		PlanLabel:    "manual",
		VerifiedAt:   time.Now().UTC(),
	}, nil
}

func (p *Provider) Usage(_ context.Context, _ provider.AuthMaterial) (provider.UsageSummary, error) {
	return provider.UsageSummary{}, fmt.Errorf("%w: standard provider has no cloud usage API", provider.ErrUnsupported)
}

func (p *Provider) ListClients(_ context.Context, _ provider.AuthMaterial) ([]provider.RemoteClient, error) {
	return nil, fmt.Errorf("%w: standard provider has no operator API", provider.ErrUnsupported)
}

func (p *Provider) CreateClient(_ context.Context, _ provider.AuthMaterial, _ provider.ClientSpec) (provider.RemoteClient, error) {
	return provider.RemoteClient{}, fmt.Errorf("%w: standard provider has no operator API", provider.ErrUnsupported)
}

func (p *Provider) DeleteClient(_ context.Context, _ provider.AuthMaterial, _ string) error {
	return fmt.Errorf("%w: standard provider has no operator API", provider.ErrUnsupported)
}

func (p *Provider) ListHostedProxies(_ context.Context, _ provider.AuthMaterial) ([]provider.RemoteHostedProxy, error) {
	return nil, fmt.Errorf("%w: standard provider proxies are locally imported only", provider.ErrUnsupported)
}

func (p *Provider) CreateHostedProxy(_ context.Context, _ provider.AuthMaterial, _ provider.HostedProxySpec) (provider.RemoteHostedProxy, error) {
	return provider.RemoteHostedProxy{}, fmt.Errorf("%w: standard provider requires manual proxy import, not cloud creation", provider.ErrUnsupported)
}

func (p *Provider) DeleteHostedProxy(ctx context.Context, auth provider.AuthMaterial, _ string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if auth.Track != provider.TrackHostedProxy {
		return fmt.Errorf("%w: invalid track for standard proxy delete", provider.ErrUnsupported)
	}
	return nil
}

func (p *Provider) ResolveProxyCredential(_ context.Context, _ provider.AuthMaterial, _ string, track provider.Track) (provider.ResolvedCredential, error) {
	if track != provider.TrackHostedProxy {
		return provider.ResolvedCredential{}, fmt.Errorf("%w: track %s unsupported by standard provider", provider.ErrUnsupported, track)
	}
	return provider.ResolvedCredential{}, fmt.Errorf("%w: standard proxy credentials are stored directly in SecretStore", provider.ErrUnsupported)
}

func (p *Provider) DialSDK(_ context.Context, _ provider.AuthMaterial, _ string, _ string, _ string) (net.Conn, error) {
	return nil, fmt.Errorf("%w: standard provider does not support SDK track", provider.ErrUnsupported)
}

// ImportResource parses and validates a manual proxy URL (http, https, socks5),
// returning sanitized non-secret metadata and an isolated ResolvedCredential.
func (p *Provider) ImportResource(ctx context.Context, spec provider.ImportSpec) (provider.ImportedResource, error) {
	if err := ctx.Err(); err != nil {
		return provider.ImportedResource{}, err
	}
	raw := strings.TrimSpace(string(spec.Payload))
	if raw == "" {
		return provider.ImportedResource{}, pberrors.NewValidation("proxy URL cannot be empty", nil)
	}

	u, err := url.Parse(raw)
	if err != nil {
		return provider.ImportedResource{}, pberrors.NewValidation("invalid proxy URL syntax", err)
	}

	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	var proto provider.Protocol
	switch scheme {
	case "http":
		proto = provider.ProtocolHTTP
	case "https":
		proto = provider.ProtocolHTTPS
	case "socks5", "socks5h":
		proto = provider.ProtocolSOCKS5
		scheme = "socks5"
	default:
		return provider.ImportedResource{}, pberrors.NewValidation("proxy scheme must be http, https, or socks5", nil)
	}

	if spec.Protocol != "" && spec.Protocol != proto {
		return provider.ImportedResource{}, pberrors.NewValidation("proxy URL scheme does not match --type", nil)
	}

	if u.RawQuery != "" || u.Fragment != "" {
		return provider.ImportedResource{}, pberrors.NewValidation("proxy URL must not contain query or fragment", nil)
	}
	if u.Path != "" && u.Path != "/" {
		return provider.ImportedResource{}, pberrors.NewValidation("proxy URL must not contain a path", nil)
	}

	host := policy.SanitizeProviderText(strings.TrimSpace(u.Hostname()))
	if !isValidProxyHost(host) {
		return provider.ImportedResource{}, pberrors.NewValidation("proxy URL missing valid host", nil)
	}
	portStr := u.Port()
	if portStr == "" {
		return provider.ImportedResource{}, pberrors.NewValidation("proxy URL must include explicit port", nil)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return provider.ImportedResource{}, pberrors.NewValidation("proxy port must be between 1 and 65535", err)
	}

	var username, password string
	authConfigured := false
	if u.User != nil {
		username = u.User.Username()
		password, _ = u.User.Password()
		authConfigured = username != "" || password != ""
	}

	cleanLabel := policy.SanitizeProviderText(spec.Label)
	if cleanLabel == "" {
		cleanLabel = fmt.Sprintf("%s-%s-%d", scheme, host, port)
	}

	endpointURL := &url.URL{
		Scheme: scheme,
		Host:   net.JoinHostPort(host, strconv.Itoa(port)),
	}
	if authConfigured {
		endpointURL.User = url.UserPassword(username, password)
	}

	return provider.ImportedResource{
		ExternalID: spec.CorrelationTag,
		Track:      provider.TrackHostedProxy,
		Protocol:   proto,
		Label:      cleanLabel,
		SafeMetadata: map[string]any{
			"scheme":          scheme,
			"host":            host,
			"port":            port,
			"auth_configured": authConfigured,
		},
		Credential: provider.ResolvedCredential{
			Track:    provider.TrackHostedProxy,
			Protocol: proto,
			Host:     host,
			Port:     port,
			Username: username,
			Password: password,
			Endpoint: endpointURL.String(),
		},
	}, nil
}

// FormatRedactedExport formats a credential-free proxy URL strictly from safe metadata.
func (p *Provider) FormatRedactedExport(_ string, metadata map[string]any) (string, error) {
	scheme, _ := metadata["scheme"].(string)
	host, _ := metadata["host"].(string)
	portNum := 0
	switch v := metadata["port"].(type) {
	case int:
		portNum = v
	case int64:
		portNum = int(v)
	case float64:
		portNum = int(v)
	case json.Number:
		if n, err := v.Int64(); err == nil {
			portNum = int(n)
		}
	}
	authConfigured, _ := metadata["auth_configured"].(bool)
	if scheme == "" || !isValidProxyHost(host) || portNum <= 0 || portNum > 65535 {
		return "", pberrors.NewValidation("standard proxy metadata incomplete", nil)
	}
	hostPort := net.JoinHostPort(host, strconv.Itoa(portNum))
	if authConfigured {
		return fmt.Sprintf("%s://[REDACTED]:[REDACTED]@%s", scheme, hostPort), nil
	}
	return fmt.Sprintf("%s://%s", scheme, hostPort), nil
}

func isValidProxyHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	if strings.ContainsAny(host, " \t\r\n/\\?#@[]") {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	trimmed := strings.TrimSuffix(host, ".")
	if trimmed == "" || strings.HasPrefix(trimmed, ".") || strings.Contains(trimmed, "..") {
		return false
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.') {
			return false
		}
	}
	return true
}
