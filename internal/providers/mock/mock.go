package mock

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"proxybridge/pkg/provider"
)

// MockProvider is an in-memory implementation of provider.Provider for M1 testing.
// It enforces capability checks, ErrUnsupported semantics, and supports simulating
// ambiguous timeout/HTTP-200 error states for reconciliation testing.
type MockProvider struct {
	mu            sync.Mutex
	kind          string
	caps          provider.CapabilitySet
	clients       map[string]provider.RemoteClient
	hostedProxies map[string]provider.RemoteHostedProxy
	credentials   map[string]provider.ResolvedCredential
	seq           int

	// Test simulation hooks
	CreateProxyCalls       int
	NextCreateErr          error
	CommitBeforeCreateErr  bool
	NextDeleteErr          error
	InjectedProxySecretVal string
}

// NewMockProvider creates a MockProvider with realistic default M1 capabilities
// (Operator API + Hosted Proxy HTTPS/SOCKS5 + CorrelationTag matching; WireGuard & SDK disabled).
func NewMockProvider() *MockProvider {
	return &MockProvider{
		kind: "mock",
		caps: provider.CapabilitySet{
			Tracks: []provider.Track{
				provider.TrackOperatorAPI,
				provider.TrackHostedProxy,
			},
			Supported: map[provider.Capability]bool{
				provider.CapOperatorAuth:        true,
				provider.CapClientList:          true,
				provider.CapClientCreate:        true,
				provider.CapClientDelete:        true,
				provider.CapHostedProxyList:     true,
				provider.CapHostedProxyCreate:   true,
				provider.CapHostedProxyDelete:   true,
				provider.CapHostedProxyHTTPS:    true,
				provider.CapHostedProxySOCKS5:   true,
				provider.CapUsageRead:           true,
				provider.CapCorrelationTagMatch: true,
				// Intentionally unsupported by default to verify ErrUnsupported paths:
				provider.CapHostedProxyWireGuard: false,
				provider.CapSDKSession:           false,
			},
		},
		clients:       make(map[string]provider.RemoteClient),
		hostedProxies: make(map[string]provider.RemoteHostedProxy),
		credentials:   make(map[string]provider.ResolvedCredential),
	}
}

func (m *MockProvider) Kind() string {
	return m.kind
}

func (m *MockProvider) Capabilities() provider.CapabilitySet {
	m.mu.Lock()
	defer m.mu.Unlock()
	copied := make(map[provider.Capability]bool, len(m.caps.Supported))
	for k, v := range m.caps.Supported {
		copied[k] = v
	}
	tracks := append([]provider.Track(nil), m.caps.Tracks...)
	return provider.CapabilitySet{
		Tracks:    tracks,
		Supported: copied,
	}
}

func (m *MockProvider) ValidateCredentials(ctx context.Context, auth provider.AuthMaterial) (provider.AccountStatus, error) {
	if err := ctx.Err(); err != nil {
		return provider.AccountStatus{}, err
	}
	if len(auth.Secret) == 0 {
		return provider.AccountStatus{}, fmt.Errorf("mock: empty auth secret")
	}
	return provider.AccountStatus{
		ProviderKind: m.kind,
		SubjectID:    "mock_subject_1",
		PlanLabel:    "mock_plan",
		VerifiedAt:   time.Now().UTC(),
	}, nil
}

func (m *MockProvider) Usage(ctx context.Context, auth provider.AuthMaterial) (provider.UsageSummary, error) {
	if err := ctx.Err(); err != nil {
		return provider.UsageSummary{}, err
	}
	if !m.Capabilities().Has(provider.CapUsageRead) {
		return provider.UsageSummary{}, fmt.Errorf("%w: usage read disabled", provider.ErrUnsupported)
	}
	return provider.UsageSummary{
		PlanName:       "mock_plan",
		QuotaLimitText: "UNLIMITED_MOCK",
		QuotaUsedText:  "0 B",
		CapturedAt:     time.Now().UTC(),
	}, nil
}

func (m *MockProvider) ListClients(ctx context.Context, auth provider.AuthMaterial) ([]provider.RemoteClient, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if auth.Track != provider.TrackOperatorAPI {
		return nil, fmt.Errorf("%w: track %s invalid for operator clients", provider.ErrUnsupported, auth.Track)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]provider.RemoteClient, 0, len(m.clients))
	for _, c := range m.clients {
		out = append(out, c)
	}
	return out, nil
}

func (m *MockProvider) CreateClient(ctx context.Context, auth provider.AuthMaterial, spec provider.ClientSpec) (provider.RemoteClient, error) {
	if err := ctx.Err(); err != nil {
		return provider.RemoteClient{}, err
	}
	if auth.Track != provider.TrackOperatorAPI || !m.Capabilities().Has(provider.CapClientCreate) {
		return provider.RemoteClient{}, fmt.Errorf("%w: create client unsupported", provider.ErrUnsupported)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seq++
	id := fmt.Sprintf("mock-client-%d", m.seq)
	c := provider.RemoteClient{
		ExternalID:     id,
		CorrelationTag: spec.CorrelationTag,
		Label:          spec.Label,
		CreatedAt:      time.Now().UTC(),
		Status:         "active",
	}
	m.clients[id] = c
	return c, nil
}

func (m *MockProvider) DeleteClient(ctx context.Context, auth provider.AuthMaterial, externalID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if auth.Track != provider.TrackOperatorAPI || !m.Capabilities().Has(provider.CapClientDelete) {
		return fmt.Errorf("%w: delete client unsupported", provider.ErrUnsupported)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.clients, externalID)
	return nil
}

func (m *MockProvider) ListHostedProxies(ctx context.Context, auth provider.AuthMaterial) ([]provider.RemoteHostedProxy, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if auth.Track != provider.TrackHostedProxy || !m.Capabilities().Has(provider.CapHostedProxyList) {
		return nil, fmt.Errorf("%w: list hosted proxies unsupported", provider.ErrUnsupported)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]provider.RemoteHostedProxy, 0, len(m.hostedProxies))
	for _, p := range m.hostedProxies {
		out = append(out, p)
	}
	return out, nil
}

func (m *MockProvider) CreateHostedProxy(ctx context.Context, auth provider.AuthMaterial, spec provider.HostedProxySpec) (provider.RemoteHostedProxy, error) {
	if err := ctx.Err(); err != nil {
		return provider.RemoteHostedProxy{}, err
	}
	if auth.Track != provider.TrackHostedProxy || !m.Capabilities().Has(provider.CapHostedProxyCreate) {
		return provider.RemoteHostedProxy{}, fmt.Errorf("%w: hosted proxy creation unsupported", provider.ErrUnsupported)
	}
	if spec.Protocol == provider.ProtocolWireGuard && !m.Capabilities().Has(provider.CapHostedProxyWireGuard) {
		return provider.RemoteHostedProxy{}, fmt.Errorf("%w: wireguard protocol unsupported on mock provider", provider.ErrUnsupported)
	}
	if spec.Protocol == provider.ProtocolSDK {
		return provider.RemoteHostedProxy{}, fmt.Errorf("%w: sdk protocol invalid on hosted_proxy track", provider.ErrUnsupported)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.CreateProxyCalls++

	createRemote := func() provider.RemoteHostedProxy {
		m.seq++
		id := fmt.Sprintf("mock-proxy-%d", m.seq)
		px := provider.RemoteHostedProxy{
			ExternalID:     id,
			CorrelationTag: spec.CorrelationTag,
			Protocol:       spec.Protocol,
			LocationCode:   spec.LocationCode,
			Label:          spec.Label,
			Status:         "active",
			CreatedAt:      time.Now().UTC(),
		}
		m.hostedProxies[id] = px

		pass := "mock-pass-001"
		if m.InjectedProxySecretVal != "" {
			pass = m.InjectedProxySecretVal
		}
		m.credentials[id] = provider.ResolvedCredential{
			Track:    provider.TrackHostedProxy,
			Protocol: spec.Protocol,
			Host:     "198.51.100.10",
			Port:     8443,
			Username: "mock-user-001",
			Password: pass,
			Endpoint: fmt.Sprintf("%s://mock-user-001:%s@198.51.100.10:8443", spec.Protocol, pass),
		}
		return px
	}

	if m.NextCreateErr != nil {
		err := m.NextCreateErr
		commit := m.CommitBeforeCreateErr
		m.NextCreateErr = nil
		m.CommitBeforeCreateErr = false
		if commit {
			_ = createRemote()
		}
		return provider.RemoteHostedProxy{}, err
	}

	return createRemote(), nil
}

func (m *MockProvider) DeleteHostedProxy(ctx context.Context, auth provider.AuthMaterial, externalID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if auth.Track != provider.TrackHostedProxy || !m.Capabilities().Has(provider.CapHostedProxyDelete) {
		return fmt.Errorf("%w: hosted proxy deletion unsupported", provider.ErrUnsupported)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.NextDeleteErr != nil {
		err := m.NextDeleteErr
		m.NextDeleteErr = nil
		return err
	}
	delete(m.hostedProxies, externalID)
	delete(m.credentials, externalID)
	return nil
}

func (m *MockProvider) ResolveProxyCredential(ctx context.Context, auth provider.AuthMaterial, externalID string, track provider.Track) (provider.ResolvedCredential, error) {
	if err := ctx.Err(); err != nil {
		return provider.ResolvedCredential{}, err
	}
	if track != provider.TrackHostedProxy {
		return provider.ResolvedCredential{}, fmt.Errorf("%w: credential resolution unsupported for track %s", provider.ErrUnsupported, track)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cred, ok := m.credentials[externalID]
	if !ok {
		return provider.ResolvedCredential{}, fmt.Errorf("mock: credential not found")
	}
	return cred, nil
}

func (m *MockProvider) DialSDK(ctx context.Context, auth provider.AuthMaterial, locationCode string, network string, addr string) (net.Conn, error) {
	return nil, fmt.Errorf("%w: mock provider does not implement SDK track", provider.ErrUnsupported)
}
