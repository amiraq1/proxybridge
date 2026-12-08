package provider

import (
	"context"
	"errors"
	"net"
	"time"
)

// ErrUnsupported indicates a capability, track, or protocol is not supported
// by the provider or active plan/track. Maps to contracts.ExitUnsupported (5).
var ErrUnsupported = errors.New("provider: unsupported operation")

// Track identifies one of the strictly isolated provider operational tracks.
type Track string

const (
	TrackOperatorAPI Track = "operator_api"
	TrackHostedProxy Track = "hosted_proxy"
	TrackSDK         Track = "sdk"
)

// Valid reports whether t is a recognized provider track.
func (t Track) Valid() bool {
	switch t {
	case TrackOperatorAPI, TrackHostedProxy, TrackSDK:
		return true
	default:
		return false
	}
}

// Protocol identifies the proxy/tunnel transport protocol.
type Protocol string

const (
	ProtocolHTTP      Protocol = "http"
	ProtocolHTTPS     Protocol = "https"
	ProtocolSOCKS5    Protocol = "socks5"
	ProtocolWireGuard Protocol = "wireguard"
	ProtocolSDK       Protocol = "sdk"
)

// Valid reports whether p is a recognized protocol.
func (p Protocol) Valid() bool {
	switch p {
	case ProtocolHTTP, ProtocolHTTPS, ProtocolSOCKS5, ProtocolWireGuard, ProtocolSDK:
		return true
	default:
		return false
	}
}

// Capability identifies an individual provider capability flag.
type Capability string

const (
	CapOperatorAuth          Capability = "operator.auth"
	CapClientList            Capability = "operator.client.list"
	CapClientCreate          Capability = "operator.client.create"
	CapClientDelete          Capability = "operator.client.delete"
	CapHostedProxyList       Capability = "hosted_proxy.list"
	CapHostedProxyCreate     Capability = "hosted_proxy.create"
	CapHostedProxyDelete     Capability = "hosted_proxy.delete"
	CapHostedProxyHTTP       Capability = "hosted_proxy.protocol.http"
	CapHostedProxyHTTPS      Capability = "hosted_proxy.protocol.https"
	CapHostedProxySOCKS5     Capability = "hosted_proxy.protocol.socks5"
	CapHostedProxyWireGuard  Capability = "hosted_proxy.protocol.wireguard"
	CapHostedProxyUniqueExit Capability = "hosted_proxy.feature.unique_exit"
	CapProfileImport         Capability = "profile.import"
	CapProfileInspect        Capability = "profile.inspect"
	CapProfileRedactedExport Capability = "profile.export.redacted"
	CapWireGuardProfile      Capability = "wireguard.profile"
	CapSDKSession            Capability = "sdk.session"
	CapUsageRead             Capability = "account.usage.read"
	CapCorrelationTagMatch   Capability = "reconcile.correlation_tag"
)

// CapabilitySet advertises deterministic tracks, operations, and constraints.
type CapabilitySet struct {
	Tracks      []Track             `json:"tracks"`
	Supported   map[Capability]bool `json:"supported"`
	Constraints map[string]string   `json:"constraints,omitempty"`
}

// Has reports whether the capability flag is enabled.
func (c CapabilitySet) Has(cap Capability) bool {
	return c.Supported != nil && c.Supported[cap]
}

// HasTrack reports whether the given track is enabled in this capability set.
func (c CapabilitySet) HasTrack(track Track) bool {
	for _, t := range c.Tracks {
		if t == track {
			return true
		}
	}
	return false
}

// AuthMaterial carries track-scoped authentication material strictly in memory.
type AuthMaterial struct {
	Track  Track
	Secret []byte
	Meta   map[string]string
}

// Zero overwrites Secret in memory to limit exposure lifetime.
func (a *AuthMaterial) Zero() {
	for i := range a.Secret {
		a.Secret[i] = 0
	}
	a.Secret = nil
}

// AccountStatus represents verified account state returned by ValidateCredentials.
type AccountStatus struct {
	ProviderKind        string
	SubjectID           string
	PlanLabel           string
	Pro                 bool
	ProFeaturesEnforced bool
	RemoteClientCount   int
	APIKeyCount         int
	VerifiedAt          time.Time
}

// ClientSpec specifies creation parameters for an Operator API client.
type ClientSpec struct {
	CorrelationTag string
	Label          string
	Meta           map[string]string
}

// RemoteClient is the normalized representation of an upstream client.
type RemoteClient struct {
	ExternalID     string
	CorrelationTag string
	Label          string
	CreatedAt      time.Time
	Status         string
}

// HostedProxySpec specifies creation parameters for a hosted proxy instance.
type HostedProxySpec struct {
	CorrelationTag string
	Protocol       Protocol
	LocationCode   string
	Label          string
	ClientID       string
	UniqueExit     bool
}

// RemoteHostedProxy is the normalized representation of an upstream hosted proxy.
type RemoteHostedProxy struct {
	ExternalID     string
	CorrelationTag string
	Protocol       Protocol
	LocationCode   string
	Label          string
	Status         string
	CreatedAt      time.Time
}

// ResolvedCredential contains sensitive upstream proxy material kept strictly
// inside the in-memory credential broker and NEVER serialized to CLI/MCP output.
type ResolvedCredential struct {
	Track      Track
	Protocol   Protocol
	Host       string
	Port       int
	Username   string
	Password   string
	PrivateKey string
	Endpoint   string
	ExpiresAt  *time.Time
}

// Zero clears sensitive credential fields from the struct.
func (r *ResolvedCredential) Zero() {
	r.Username = ""
	r.Password = ""
	r.PrivateKey = ""
	r.Endpoint = ""
}

// UsageSummary contains allowlisted account quota/usage metadata.
type UsageSummary struct {
	PlanName       string
	QuotaLimitText string
	QuotaUsedText  string
	CapturedAt     time.Time
}

// Provider is the outbound port implemented by every proxy backend adapter.
// Implementations MUST keep tracks strictly isolated and return ErrUnsupported
// (never silently falling back across tracks) for unsupported capabilities.
type Provider interface {
	Kind() string
	Capabilities() CapabilitySet

	ValidateCredentials(ctx context.Context, auth AuthMaterial) (AccountStatus, error)
	Usage(ctx context.Context, auth AuthMaterial) (UsageSummary, error)

	// Operator API track operations
	ListClients(ctx context.Context, auth AuthMaterial) ([]RemoteClient, error)
	CreateClient(ctx context.Context, auth AuthMaterial, spec ClientSpec) (RemoteClient, error)
	DeleteClient(ctx context.Context, auth AuthMaterial, externalID string) error

	// Hosted Proxy track operations
	ListHostedProxies(ctx context.Context, auth AuthMaterial) ([]RemoteHostedProxy, error)
	CreateHostedProxy(ctx context.Context, auth AuthMaterial, spec HostedProxySpec) (RemoteHostedProxy, error)
	DeleteHostedProxy(ctx context.Context, auth AuthMaterial, externalID string) error
	ResolveProxyCredential(ctx context.Context, auth AuthMaterial, externalID string, track Track) (ResolvedCredential, error)

	// SDK track operations (returns ErrUnsupported if provider lacks embedded SDK support)
	DialSDK(ctx context.Context, auth AuthMaterial, locationCode string, network string, addr string) (net.Conn, error)
}

// DynamicCapable is optionally implemented by providers whose capabilities depend
// on live account/plan state (e.g. URnetwork GET /network/proxies plan flags).
type DynamicCapable interface {
	ResolveCapabilities(ctx context.Context, auth AuthMaterial) (CapabilitySet, error)
}

// ImportSpec passes local user-imported proxy/profile payloads to an Importer provider.
type ImportSpec struct {
	CorrelationTag string
	Protocol       Protocol
	Label          string
	Payload        []byte // Raw URL or config text; caller zeroes after use.
}

// Zero clears sensitive payload bytes in memory.
func (s *ImportSpec) Zero() {
	for i := range s.Payload {
		s.Payload[i] = 0
	}
	s.Payload = nil
}

// ImportedResource holds normalized non-secret metadata + isolated SecretStore Credential.
type ImportedResource struct {
	ExternalID   string
	Track        Track
	Protocol     Protocol
	LocationCode string
	Label        string
	SafeMetadata map[string]any // Strictly non-secret metadata stored in SQLite
	Credential   ResolvedCredential
}

// Importer is optionally implemented by providers supporting manual proxy/profile import.
type Importer interface {
	ImportResource(ctx context.Context, spec ImportSpec) (ImportedResource, error)
}

// RedactedExporter is optionally implemented by providers supporting redacted config export.
type RedactedExporter interface {
	FormatRedactedExport(label string, metadata map[string]any) (string, error)
}
