package wireguard

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"proxybridge/internal/policy"
	pberrors "proxybridge/pkg/errors"
	"proxybridge/pkg/provider"
)

// Provider implements pkg/provider.Provider, provider.Importer, and provider.RedactedExporter
// for WireGuard .conf profile validation, secret-isolated storage, and redacted export.
type Provider struct{}

func NewProvider() *Provider {
	return &Provider{}
}

func (p *Provider) Kind() string {
	return "wireguard"
}

func (p *Provider) Capabilities() provider.CapabilitySet {
	return provider.CapabilitySet{
		Tracks: []provider.Track{},
		Supported: map[provider.Capability]bool{
			provider.CapOperatorAuth:          false,
			provider.CapClientList:            false,
			provider.CapClientCreate:          false,
			provider.CapClientDelete:          false,
			provider.CapHostedProxyList:       false,
			provider.CapHostedProxyCreate:     false,
			provider.CapHostedProxyDelete:     true,
			provider.CapHostedProxyHTTP:       false,
			provider.CapHostedProxyHTTPS:      false,
			provider.CapHostedProxySOCKS5:     false,
			provider.CapHostedProxyWireGuard:  false,
			provider.CapHostedProxyUniqueExit: false,
			provider.CapProfileImport:         true,
			provider.CapProfileInspect:        true,
			provider.CapProfileRedactedExport: true,
			provider.CapWireGuardProfile:      true,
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
		SubjectID:    "local-wireguard",
		PlanLabel:    "profile",
		VerifiedAt:   time.Now().UTC(),
	}, nil
}

func (p *Provider) Usage(_ context.Context, _ provider.AuthMaterial) (provider.UsageSummary, error) {
	return provider.UsageSummary{}, fmt.Errorf("%w: wireguard provider has no cloud usage API", provider.ErrUnsupported)
}

func (p *Provider) ListClients(_ context.Context, _ provider.AuthMaterial) ([]provider.RemoteClient, error) {
	return nil, fmt.Errorf("%w: wireguard provider has no operator API", provider.ErrUnsupported)
}

func (p *Provider) CreateClient(_ context.Context, _ provider.AuthMaterial, _ provider.ClientSpec) (provider.RemoteClient, error) {
	return provider.RemoteClient{}, fmt.Errorf("%w: wireguard provider has no operator API", provider.ErrUnsupported)
}

func (p *Provider) DeleteClient(_ context.Context, _ provider.AuthMaterial, _ string) error {
	return fmt.Errorf("%w: wireguard provider has no operator API", provider.ErrUnsupported)
}

func (p *Provider) ListHostedProxies(_ context.Context, _ provider.AuthMaterial) ([]provider.RemoteHostedProxy, error) {
	return nil, fmt.Errorf("%w: wireguard profiles are managed locally", provider.ErrUnsupported)
}

func (p *Provider) CreateHostedProxy(_ context.Context, _ provider.AuthMaterial, _ provider.HostedProxySpec) (provider.RemoteHostedProxy, error) {
	return provider.RemoteHostedProxy{}, fmt.Errorf("%w: wireguard profile import uses profile import-wg, not HTTP proxy creation", provider.ErrUnsupported)
}

func (p *Provider) DeleteHostedProxy(ctx context.Context, _ provider.AuthMaterial, _ string) error {
	return ctx.Err()
}

func (p *Provider) ResolveProxyCredential(_ context.Context, _ provider.AuthMaterial, _ string, _ provider.Track) (provider.ResolvedCredential, error) {
	return provider.ResolvedCredential{}, fmt.Errorf("%w: wireguard profiles cannot be resolved as HTTP/SOCKS5 proxies", provider.ErrUnsupported)
}

func (p *Provider) DialSDK(_ context.Context, _ provider.AuthMaterial, _ string, _ string, _ string) (net.Conn, error) {
	return nil, fmt.Errorf("%w: wireguard provider does not support SDK track", provider.ErrUnsupported)
}

type peerConfig struct {
	PublicKey           string
	PresharedKey        string
	Endpoint            string
	AllowedIPs          []string
	PersistentKeepalive int
	HasKeepalive        bool
}

const maxWGConfigBytes = 256 << 10 // 256 KiB cap

// ImportResource parses and validates an INI-style WireGuard .conf file,
// stripping PrivateKey and PresharedKey into Credential while emitting ONLY
// non-secret metadata into SafeMetadata.
func (p *Provider) ImportResource(ctx context.Context, spec provider.ImportSpec) (provider.ImportedResource, error) {
	if err := ctx.Err(); err != nil {
		return provider.ImportedResource{}, err
	}
	if spec.Protocol != "" && spec.Protocol != provider.ProtocolWireGuard {
		return provider.ImportedResource{}, pberrors.NewValidation("wireguard provider requires wireguard protocol", nil)
	}
	if len(bytes.TrimSpace(spec.Payload)) == 0 {
		return provider.ImportedResource{}, pberrors.NewValidation("wireguard config cannot be empty", nil)
	}
	if len(spec.Payload) > maxWGConfigBytes {
		return provider.ImportedResource{}, pberrors.NewValidation("wireguard config exceeds maximum 256 KiB size", nil)
	}

	scanner := bufio.NewScanner(bytes.NewReader(spec.Payload))
	scanner.Buffer(make([]byte, 4096), maxWGConfigBytes)
	section := ""
	interfaceSeen := false

	// ResolvedCredential stores PrivateKey as a string, so only a mutable copy of the
	// parsed key can be zeroed here; immutable source strings may remain until GC.
	var privKey string
	var privKeyBytes []byte
	defer func() {
		for i := range privKeyBytes {
			privKeyBytes[i] = 0
		}
		privKeyBytes = nil
	}()
	var addresses []string
	var dnsServers []string
	var mtu int

	var peers []*peerConfig
	var curPeer *peerConfig

	flushPeer := func() error {
		if curPeer == nil {
			return nil
		}
		if curPeer.PublicKey == "" {
			return pberrors.NewValidation("wireguard [Peer] missing PublicKey", nil)
		}
		if curPeer.Endpoint == "" {
			return pberrors.NewValidation("wireguard [Peer] missing Endpoint", nil)
		}
		if len(curPeer.AllowedIPs) == 0 {
			return pberrors.NewValidation("wireguard [Peer] missing AllowedIPs", nil)
		}
		peers = append(peers, curPeer)
		curPeer = nil
		return nil
	}

	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if idx := strings.IndexAny(line, "#;"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			secName := strings.TrimSpace(line[1 : len(line)-1])
			switch strings.ToLower(secName) {
			case "interface":
				if interfaceSeen {
					return provider.ImportedResource{}, pberrors.NewValidation("multiple [Interface] sections not allowed", nil)
				}
				if err := flushPeer(); err != nil {
					return provider.ImportedResource{}, err
				}
				interfaceSeen = true
				section = "interface"
			case "peer":
				if err := flushPeer(); err != nil {
					return provider.ImportedResource{}, err
				}
				curPeer = &peerConfig{}
				section = "peer"
			default:
				return provider.ImportedResource{}, pberrors.NewValidation(fmt.Sprintf("unknown wireguard section at line %d", lineNum), nil)
			}
			continue
		}

		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return provider.ImportedResource{}, pberrors.NewValidation(fmt.Sprintf("invalid key=value syntax at line %d", lineNum), nil)
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)

		switch section {
		case "interface":
			switch key {
			case "privatekey":
				if privKey != "" {
					return provider.ImportedResource{}, pberrors.NewValidation("duplicate Interface.PrivateKey not allowed", nil)
				}
				if err := validateWGKey(val); err != nil {
					return provider.ImportedResource{}, pberrors.NewValidation("invalid Interface.PrivateKey", err)
				}
				privKeyBytes = []byte(val)
				privKey = string(privKeyBytes)
			case "address":
				parsed, err := parseCIDRList(val)
				if err != nil {
					return provider.ImportedResource{}, pberrors.NewValidation("invalid Interface.Address CIDR", err)
				}
				addresses = append(addresses, parsed...)
			case "dns":
				parsed, err := parseDNSList(val)
				if err != nil {
					return provider.ImportedResource{}, pberrors.NewValidation("invalid Interface.DNS", err)
				}
				dnsServers = append(dnsServers, parsed...)
			case "mtu":
				if mtu != 0 {
					return provider.ImportedResource{}, pberrors.NewValidation("duplicate Interface.MTU not allowed", nil)
				}
				m, err := strconv.Atoi(val)
				if err != nil || m < 576 || m > 9000 {
					return provider.ImportedResource{}, pberrors.NewValidation("Interface.MTU must be between 576 and 9000", err)
				}
				mtu = m
			case "postup", "preup", "postdown", "predown", "saveconfig":
				return provider.ImportedResource{}, pberrors.NewValidation(fmt.Sprintf("unsupported wireguard directive %q at line %d", key, lineNum), nil)
			default:
				return provider.ImportedResource{}, pberrors.NewValidation(fmt.Sprintf("unknown Interface key %q at line %d", key, lineNum), nil)
			}
		case "peer":
			switch key {
			case "publickey":
				if curPeer.PublicKey != "" {
					return provider.ImportedResource{}, pberrors.NewValidation("duplicate Peer.PublicKey not allowed", nil)
				}
				if err := validateWGKey(val); err != nil {
					return provider.ImportedResource{}, pberrors.NewValidation("invalid Peer.PublicKey", err)
				}
				curPeer.PublicKey = val
			case "presharedkey":
				if curPeer.PresharedKey != "" {
					return provider.ImportedResource{}, pberrors.NewValidation("duplicate Peer.PresharedKey not allowed", nil)
				}
				if err := validateWGKey(val); err != nil {
					return provider.ImportedResource{}, pberrors.NewValidation("invalid Peer.PresharedKey", err)
				}
				curPeer.PresharedKey = val
			case "endpoint":
				if curPeer.Endpoint != "" {
					return provider.ImportedResource{}, pberrors.NewValidation("duplicate Peer.Endpoint not allowed", nil)
				}
				cleanEP, err := validateEndpoint(val)
				if err != nil {
					return provider.ImportedResource{}, pberrors.NewValidation("invalid Peer.Endpoint", err)
				}
				curPeer.Endpoint = cleanEP
			case "allowedips":
				parsed, err := parseCIDRList(val)
				if err != nil {
					return provider.ImportedResource{}, pberrors.NewValidation("invalid Peer.AllowedIPs CIDR", err)
				}
				curPeer.AllowedIPs = append(curPeer.AllowedIPs, parsed...)
			case "persistentkeepalive":
				if curPeer.HasKeepalive {
					return provider.ImportedResource{}, pberrors.NewValidation("duplicate Peer.PersistentKeepalive not allowed", nil)
				}
				ka, err := strconv.Atoi(val)
				if err != nil || ka < 0 || ka > 65535 {
					return provider.ImportedResource{}, pberrors.NewValidation("invalid Peer.PersistentKeepalive", err)
				}
				curPeer.PersistentKeepalive = ka
				curPeer.HasKeepalive = true
			default:
				return provider.ImportedResource{}, pberrors.NewValidation(fmt.Sprintf("unknown Peer key %q at line %d", key, lineNum), nil)
			}
		default:
			return provider.ImportedResource{}, pberrors.NewValidation(fmt.Sprintf("key outside [Interface]/[Peer] at line %d", lineNum), nil)
		}
	}
	if err := scanner.Err(); err != nil {
		return provider.ImportedResource{}, pberrors.NewGeneral("failed scanning wireguard config", err)
	}
	if err := flushPeer(); err != nil {
		return provider.ImportedResource{}, err
	}
	if !interfaceSeen || privKey == "" {
		return provider.ImportedResource{}, pberrors.NewValidation("wireguard config missing [Interface] PrivateKey", nil)
	}
	if len(addresses) == 0 {
		return provider.ImportedResource{}, pberrors.NewValidation("wireguard config missing [Interface] Address", nil)
	}
	if len(peers) == 0 {
		return provider.ImportedResource{}, pberrors.NewValidation("wireguard config requires at least one [Peer]", nil)
	}

	safePeers := make([]map[string]any, 0, len(peers))
	secretPSKs := make(map[string]string)
	for i, peer := range peers {
		pm := map[string]any{
			"public_key":               peer.PublicKey,
			"endpoint":                 peer.Endpoint,
			"allowed_ips":              peer.AllowedIPs,
			"preshared_key_configured": peer.PresharedKey != "",
		}
		if peer.HasKeepalive {
			pm["persistent_keepalive"] = peer.PersistentKeepalive
		}
		safePeers = append(safePeers, pm)
		if peer.PresharedKey != "" {
			secretPSKs[fmt.Sprintf("peer_%d", i)] = peer.PresharedKey
			peer.PresharedKey = ""
		}
	}

	var pskBlob string
	if len(secretPSKs) > 0 {
		b, _ := json.Marshal(secretPSKs)
		pskBlob = string(b)
		for k := range secretPSKs {
			delete(secretPSKs, k)
		}
	}

	cleanLabel := policy.SanitizeProviderText(spec.Label)
	if cleanLabel == "" {
		cleanLabel = "wg-profile"
	}

	safeMeta := map[string]any{
		"interface_addresses": addresses,
		"dns":                 dnsServers,
		"peers":               safePeers,
	}
	if mtu > 0 {
		safeMeta["mtu"] = mtu
	}

	return provider.ImportedResource{
		ExternalID:   spec.CorrelationTag,
		Track:        provider.TrackHostedProxy,
		Protocol:     provider.ProtocolWireGuard,
		Label:        cleanLabel,
		SafeMetadata: safeMeta,
		Credential: provider.ResolvedCredential{
			Track:      provider.TrackHostedProxy,
			Protocol:   provider.ProtocolWireGuard,
			PrivateKey: privKey,
			Password:   pskBlob, // Stored encrypted in SecretStore; never exposed to SQLite/CLI.
			Endpoint:   peers[0].Endpoint,
		},
	}, nil
}

// FormatRedactedExport renders an INI WireGuard profile strictly from sanitized metadata,
// replacing PrivateKey and PresharedKey with [REDACTED].
func (p *Provider) FormatRedactedExport(_ string, metadata map[string]any) (string, error) {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	b.WriteString("PrivateKey = [REDACTED]\n")

	if addrs := toStringSlice(metadata["interface_addresses"]); len(addrs) > 0 {
		b.WriteString("Address = ")
		b.WriteString(strings.Join(addrs, ", "))
		b.WriteByte('\n')
	}
	if dnsList := toStringSlice(metadata["dns"]); len(dnsList) > 0 {
		b.WriteString("DNS = ")
		b.WriteString(strings.Join(dnsList, ", "))
		b.WriteByte('\n')
	}
	if mtu := toInt(metadata["mtu"]); mtu > 0 {
		b.WriteString(fmt.Sprintf("MTU = %d\n", mtu))
	}

	rawPeers, ok := metadata["peers"].([]any)
	if !ok || len(rawPeers) == 0 {
		return "", pberrors.NewValidation("wireguard profile metadata missing peers", nil)
	}
	for _, item := range rawPeers {
		pm, ok := item.(map[string]any)
		if !ok {
			continue
		}
		b.WriteString("\n[Peer]\n")
		if pub, _ := pm["public_key"].(string); pub != "" {
			b.WriteString("PublicKey = ")
			b.WriteString(pub)
			b.WriteByte('\n')
		}
		if hasPSK, _ := pm["preshared_key_configured"].(bool); hasPSK {
			b.WriteString("PresharedKey = [REDACTED]\n")
		}
		if ep, _ := pm["endpoint"].(string); ep != "" {
			b.WriteString("Endpoint = ")
			b.WriteString(ep)
			b.WriteByte('\n')
		}
		if allowed := toStringSlice(pm["allowed_ips"]); len(allowed) > 0 {
			b.WriteString("AllowedIPs = ")
			b.WriteString(strings.Join(allowed, ", "))
			b.WriteByte('\n')
		}
		if ka := toInt(pm["persistent_keepalive"]); ka > 0 {
			b.WriteString(fmt.Sprintf("PersistentKeepalive = %d\n", ka))
		}
	}
	return b.String(), nil
}

func validateWGKey(b64 string) error {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return errors.New("invalid base64 encoding")
	}
	defer func() {
		for i := range raw {
			raw[i] = 0
		}
	}()
	if len(raw) != 32 {
		return fmt.Errorf("expected 32-byte key, got %d bytes", len(raw))
	}
	var zero [32]byte
	if subtle.ConstantTimeCompare(raw, zero[:]) == 1 {
		return errors.New("all-zero key is invalid")
	}
	return nil
}

func parseCIDRList(val string) ([]string, error) {
	parts := strings.Split(val, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		if pfx, err := netip.ParsePrefix(trimmed); err == nil {
			out = append(out, pfx.Masked().String())
			continue
		}
		if addr, err := netip.ParseAddr(trimmed); err == nil {
			out = append(out, netip.PrefixFrom(addr, addr.BitLen()).String())
			continue
		}
		return nil, fmt.Errorf("invalid CIDR %q", trimmed)
	}
	if len(out) == 0 {
		return nil, errors.New("empty CIDR list")
	}
	return out, nil
}

func parseDNSList(val string) ([]string, error) {
	parts := strings.Split(val, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		if addr, err := netip.ParseAddr(trimmed); err == nil {
			out = append(out, addr.String())
			continue
		}
		clean := policy.SanitizeProviderText(trimmed)
		if !isValidWGHost(clean) {
			return nil, errors.New("invalid DNS entry")
		}
		out = append(out, clean)
	}
	return out, nil
}

func validateEndpoint(raw string) (string, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil {
		return "", err
	}
	host = policy.SanitizeProviderText(strings.TrimSpace(host))
	if !isValidWGHost(host) {
		return "", errors.New("invalid endpoint host")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", errors.New("invalid endpoint port")
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

func isValidWGHost(host string) bool {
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

func toStringSlice(v any) []string {
	switch s := v.(type) {
	case []string:
		return s
	case []any:
		out := make([]string, 0, len(s))
		for _, item := range s {
			if str, ok := item.(string); ok {
				out = append(out, str)
			}
		}
		return out
	default:
		return nil
	}
}

func toInt(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	case json.Number:
		if iv, err := n.Int64(); err == nil {
			return int(iv)
		}
	}
	return 0
}
