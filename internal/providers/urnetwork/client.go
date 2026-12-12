package urnetwork

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"proxybridge/internal/policy"
	pberrors "proxybridge/pkg/errors"
	"proxybridge/pkg/provider"
)

const (
	DefaultBaseURL     = "https://api.bringyour.com"
	defaultHTTPTimeout = 15 * time.Second
	maxResponseBytes   = 4 << 20 // 4 MiB guard
)

// Option configures a URnetwork Client.
type Option func(*Client)

// WithBaseURL overrides the API base URL (used in httptest contract suites).
func WithBaseURL(baseURL string) Option {
	return func(c *Client) {
		if strings.TrimSpace(baseURL) != "" {
			c.baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
		}
	}
}

// WithHTTPClient injects a custom *http.Client.
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		if hc != nil {
			c.httpClient = hc
		}
	}
}

// WithRetryConfig customizes bounded GET retry attempts and backoff bounds.
func WithRetryConfig(maxRetries int, baseBackoff, maxBackoff time.Duration) Option {
	return func(c *Client) {
		if maxRetries >= 0 {
			c.maxRetries = maxRetries
		}
		if baseBackoff > 0 {
			c.baseBackoff = baseBackoff
		}
		if maxBackoff > 0 {
			c.maxBackoff = maxBackoff
		}
	}
}

// WithRateLimit configures conservative per-track token-bucket rate limits.
func WithRateLimit(rps float64, burst int) Option {
	return func(c *Client) {
		if rps > 0 && burst > 0 {
			c.opLimiter = newTokenBucket(rps, burst)
			c.hostedLimiter = newTokenBucket(rps, burst)
		}
	}
}

// Client implements provider.Provider and provider.DynamicCapable for URnetwork
// while enforcing strict isolation between Operator API, Hosted Proxy, and SDK tracks.
type Client struct {
	baseURL       string
	httpClient    *http.Client
	maxRetries    int
	baseBackoff   time.Duration
	maxBackoff    time.Duration
	opLimiter     *tokenBucket
	hostedLimiter *tokenBucket

	mu          sync.RWMutex
	planKnown   bool
	lastPlan    PlanInfo
	caps        provider.CapabilitySet
	resolvedMap map[string]provider.ResolvedCredential
}

// NewClient constructs a URnetwork provider adapter.
func NewClient(opts ...Option) *Client {
	tr := &http.Transport{
		DialContext:         (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout: 10 * time.Second,
		IdleConnTimeout:     30 * time.Second,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
	}
	c := &Client{
		baseURL: DefaultBaseURL,
		httpClient: &http.Client{
			Timeout:   defaultHTTPTimeout,
			Transport: tr,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		maxRetries:    3,
		baseBackoff:   150 * time.Millisecond,
		maxBackoff:    5 * time.Second,
		opLimiter:     newTokenBucket(20, 20),
		hostedLimiter: newTokenBucket(20, 20),
		caps:          buildCapabilities(PlanInfo{Pro: false, ProFeaturesEnforced: true}),
		resolvedMap:   make(map[string]provider.ResolvedCredential),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c
}

func (c *Client) Kind() string {
	return "urnetwork"
}

// Capabilities returns the current cached CapabilitySet snapshot.
func (c *Client) Capabilities() provider.CapabilitySet {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return cloneCapSet(c.caps)
}

// ResolveCapabilities queries GET /network/proxies dynamically to compute
// plan-enforced capabilities (Pro vs Free tier restrictions).
func (c *Client) ResolveCapabilities(ctx context.Context, auth provider.AuthMaterial) (provider.CapabilitySet, error) {
	if auth.Track == provider.TrackSDK {
		return provider.CapabilitySet{}, fmt.Errorf("%w: urnetwork SDK track is unsupported in v0.1", provider.ErrUnsupported)
	}
	if len(auth.Secret) == 0 {
		return provider.CapabilitySet{}, pberrors.NewValidation("urnetwork token is empty", nil)
	}

	resp, err := c.fetchProxies(ctx, auth.Track, auth.Secret)
	if err != nil {
		return provider.CapabilitySet{}, err
	}

	plan := PlanInfo{Pro: false, ProFeaturesEnforced: true}
	if resp.Plan != nil {
		plan = *resp.Plan
	}
	caps := buildCapabilities(plan)

	c.mu.Lock()
	c.planKnown = true
	c.lastPlan = plan
	c.caps = cloneCapSet(caps)
	c.mu.Unlock()

	return caps, nil
}

// ValidateCredentials verifies the token using TrackOperatorAPI endpoints
// (GET /network/proxies + GET /network/clients + GET /account/api-keys).
func (c *Client) ValidateCredentials(ctx context.Context, auth provider.AuthMaterial) (provider.AccountStatus, error) {
	if auth.Track == provider.TrackSDK {
		return provider.AccountStatus{}, fmt.Errorf("%w: urnetwork SDK track unsupported in v0.1", provider.ErrUnsupported)
	}
	if !auth.Track.Valid() {
		return provider.AccountStatus{}, pberrors.NewValidation("invalid provider auth track", nil)
	}
	if len(auth.Secret) == 0 {
		return provider.AccountStatus{}, pberrors.NewValidation("urnetwork token is empty", nil)
	}

	proxiesResp, err := c.fetchProxies(ctx, auth.Track, auth.Secret)
	if err != nil {
		return provider.AccountStatus{}, err
	}
	clientsResp, err := c.fetchClients(ctx, auth.Track, auth.Secret)
	if err != nil {
		return provider.AccountStatus{}, err
	}
	keysResp, err := c.fetchAPIKeys(ctx, auth.Track, auth.Secret)
	if err != nil {
		return provider.AccountStatus{}, err
	}

	plan := PlanInfo{Pro: false, ProFeaturesEnforced: true}
	if proxiesResp.Plan != nil {
		plan = *proxiesResp.Plan
	}
	caps := buildCapabilities(plan)

	c.mu.Lock()
	c.planKnown = true
	c.lastPlan = plan
	c.caps = cloneCapSet(caps)
	c.mu.Unlock()

	planLabel := "free"
	if plan.Pro {
		planLabel = "pro"
	} else if !plan.ProFeaturesEnforced {
		planLabel = "unrestricted"
	}

	subject := ""
	if len(clientsResp.Clients) > 0 {
		subject = policy.SanitizeProviderText(clientsResp.Clients[0].NetworkID)
	}

	return provider.AccountStatus{
		ProviderKind:        c.Kind(),
		SubjectID:           subject,
		PlanLabel:           planLabel,
		Pro:                 plan.Pro,
		ProFeaturesEnforced: plan.ProFeaturesEnforced,
		RemoteClientCount:   len(clientsResp.Clients),
		APIKeyCount:         len(keysResp.APIKeys),
		VerifiedAt:          time.Now().UTC(),
	}, nil
}

func (c *Client) Usage(ctx context.Context, auth provider.AuthMaterial) (provider.UsageSummary, error) {
	status, err := c.ValidateCredentials(ctx, auth)
	if err != nil {
		return provider.UsageSummary{}, err
	}
	return provider.UsageSummary{
		PlanName:       status.PlanLabel,
		QuotaLimitText: "UNVERIFIED_NEEDS_SOURCE",
		QuotaUsedText:  "UNVERIFIED_NEEDS_SOURCE",
		CapturedAt:     status.VerifiedAt,
	}, nil
}

// --- Track 1: Operator API ---

func (c *Client) ListClients(ctx context.Context, auth provider.AuthMaterial) ([]provider.RemoteClient, error) {
	if auth.Track != provider.TrackOperatorAPI {
		return nil, fmt.Errorf("%w: ListClients requires operator_api track", provider.ErrUnsupported)
	}
	resp, err := c.fetchClients(ctx, auth.Track, auth.Secret)
	if err != nil {
		return nil, err
	}
	out := make([]provider.RemoteClient, 0, len(resp.Clients))
	for _, cl := range resp.Clients {
		created, _ := time.Parse(time.RFC3339, cl.CreateTime)
		label := firstNonEmpty(policy.SanitizeProviderText(cl.Description), policy.SanitizeProviderText(cl.DeviceName))
		corrTag := extractCorrelationTag(cl)
		out = append(out, provider.RemoteClient{
			ExternalID:     policy.SanitizeProviderText(cl.ClientID),
			CorrelationTag: corrTag,
			Label:          label,
			CreatedAt:      created.UTC(),
			Status:         "active",
		})
	}
	return out, nil
}

func (c *Client) CreateClient(_ context.Context, _ provider.AuthMaterial, _ provider.ClientSpec) (provider.RemoteClient, error) {
	return provider.RemoteClient{}, fmt.Errorf("%w: standalone operator client creation uses hosted_proxy auth-client in v0.1", provider.ErrUnsupported)
}

func (c *Client) DeleteClient(ctx context.Context, auth provider.AuthMaterial, externalID string) error {
	if auth.Track != provider.TrackOperatorAPI {
		return fmt.Errorf("%w: DeleteClient requires operator_api track", provider.ErrUnsupported)
	}
	return c.removeClientAndVerify(ctx, auth.Track, auth.Secret, externalID)
}

// --- Track 2: Hosted Proxy ---

func (c *Client) ListHostedProxies(ctx context.Context, auth provider.AuthMaterial) ([]provider.RemoteHostedProxy, error) {
	if auth.Track != provider.TrackHostedProxy {
		return nil, fmt.Errorf("%w: ListHostedProxies requires hosted_proxy track", provider.ErrUnsupported)
	}

	proxiesResp, err := c.fetchProxies(ctx, auth.Track, auth.Secret)
	if err != nil {
		return nil, err
	}
	clientsResp, err := c.fetchClients(ctx, auth.Track, auth.Secret)
	if err != nil {
		return nil, err
	}

	if proxiesResp.Plan != nil {
		c.mu.Lock()
		c.planKnown = true
		c.lastPlan = *proxiesResp.Plan
		c.caps = buildCapabilities(*proxiesResp.Plan)
		c.mu.Unlock()
	}

	byID := make(map[string]ClientItem)
	order := make([]string, 0, len(proxiesResp.Clients)+len(clientsResp.Clients))
	addItem := func(cl ClientItem) {
		id := strings.TrimSpace(cl.ClientID)
		if id == "" {
			return
		}
		if existing, exists := byID[id]; !exists {
			byID[id] = cl
			order = append(order, id)
		} else {
			if existing.ProxyConfigResult == nil && cl.ProxyConfigResult != nil {
				existing.ProxyConfigResult = cl.ProxyConfigResult
			}
			if existing.Description == "" {
				existing.Description = cl.Description
			}
			if existing.DeviceName == "" {
				existing.DeviceName = cl.DeviceName
			}
			byID[id] = existing
		}
	}

	for _, cl := range proxiesResp.Clients {
		addItem(cl)
	}
	for _, cl := range clientsResp.Clients {
		addItem(cl)
	}

	out := make([]provider.RemoteHostedProxy, 0, len(order))
	for _, id := range order {
		cl := byID[id]
		created, _ := time.Parse(time.RFC3339, cl.CreateTime)
		cleanID := policy.SanitizeProviderText(cl.ClientID)
		corrTag := extractCorrelationTag(cl)
		label := firstNonEmpty(policy.SanitizeProviderText(cl.Description), policy.SanitizeProviderText(cl.DeviceName))

		proto := inferHostedProxyProtocol(cl.ProxyConfigResult)
		if cl.ProxyConfigResult != nil {
			if cred, parseErr := parseProxyConfigResult(cl.ProxyConfigResult, proto); parseErr == nil {
				c.mu.Lock()
				c.resolvedMap[cleanID] = cred
				c.mu.Unlock()
			}
		}

		out = append(out, provider.RemoteHostedProxy{
			ExternalID:     cleanID,
			CorrelationTag: corrTag,
			Protocol:       proto,
			LocationCode:   "",
			Label:          label,
			Status:         "active",
			CreatedAt:      created.UTC(),
		})
	}
	return out, nil
}

func (c *Client) CreateHostedProxy(ctx context.Context, auth provider.AuthMaterial, spec provider.HostedProxySpec) (provider.RemoteHostedProxy, error) {
	if auth.Track != provider.TrackHostedProxy {
		return provider.RemoteHostedProxy{}, fmt.Errorf("%w: CreateHostedProxy requires hosted_proxy track", provider.ErrUnsupported)
	}

	// Enforce live plan capabilities before issuing mutating POST /network/auth-client.
	caps, err := c.ResolveCapabilities(ctx, auth)
	if err != nil {
		return provider.RemoteHostedProxy{}, err
	}

	switch spec.Protocol {
	case provider.ProtocolHTTPS:
		if !caps.Has(provider.CapHostedProxyHTTPS) {
			return provider.RemoteHostedProxy{}, fmt.Errorf("%w: https hosted proxy unsupported", provider.ErrUnsupported)
		}
	case provider.ProtocolSOCKS5:
		if !caps.Has(provider.CapHostedProxySOCKS5) {
			return provider.RemoteHostedProxy{}, fmt.Errorf("%w: socks5 hosted proxy requires Pro plan", provider.ErrUnsupported)
		}
	case provider.ProtocolWireGuard:
		if !caps.Has(provider.CapHostedProxyWireGuard) {
			return provider.RemoteHostedProxy{}, fmt.Errorf("%w: wireguard requires Pro plan", provider.ErrUnsupported)
		}
	default:
		return provider.RemoteHostedProxy{}, fmt.Errorf("%w: protocol %s unsupported on hosted_proxy track", provider.ErrUnsupported, spec.Protocol)
	}

	if spec.UniqueExit && !caps.Has(provider.CapHostedProxyUniqueExit) {
		return provider.RemoteHostedProxy{}, fmt.Errorf("%w: unique_exit requires Pro plan", provider.ErrUnsupported)
	}

	cleanLabel := policy.SanitizeProviderText(spec.Label)
	desc := spec.CorrelationTag
	if cleanLabel != "" && cleanLabel != spec.CorrelationTag {
		desc = cleanLabel + " [" + spec.CorrelationTag + "]"
	}

	countryCode := normalizeCountryCodeOrDefault(policy.SanitizeProviderText(spec.LocationCode))

	reqBody := AuthClientRequest{
		Description: desc,
		DeviceName:  spec.CorrelationTag,
		DeviceSpec:  "proxybridge-cli",
		ProxyConfig: &ProxyConfig{
			ProxyType:  string(spec.Protocol),
			UniqueExit: spec.UniqueExit,
			InitialDeviceState: &InitialDeviceState{
				CountryCode: countryCode,
			},
		},
	}

	// CRITICAL INVARIANT: Never auto-retry POST /network/auth-client.
	raw, err := c.doPOSTNoRetry(ctx, auth.Track, auth.Secret, "/network/auth-client", reqBody)
	if err != nil {
		return provider.RemoteHostedProxy{}, err
	}

	var resp AuthClientResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return provider.RemoteHostedProxy{}, pberrors.NewProviderNetwork(pberrors.CodeProviderAppError, "invalid urnetwork auth-client response payload", spec.CorrelationTag, false, err)
	}
	if hasAPIError(resp.Error) {
		return provider.RemoteHostedProxy{}, pberrors.NewProviderNetwork(
			pberrors.CodeProviderAppError,
			"urnetwork returned error: "+formatAPIError(resp.Error),
			spec.CorrelationTag,
			false,
			nil,
		)
	}

	extID := strings.TrimSpace(resp.ClientID)
	if extID == "" && resp.ProxyConfigResult != nil {
		extID = strings.TrimSpace(resp.ProxyConfigResult.ClientID)
	}
	extID = policy.SanitizeProviderText(extID)
	if extID == "" {
		return provider.RemoteHostedProxy{}, pberrors.NewProviderNetwork(pberrors.CodeProviderAppError, "urnetwork auth-client response missing client_id", spec.CorrelationTag, false, nil)
	}

	if resp.ProxyConfigResult != nil {
		if cred, parseErr := parseProxyConfigResult(resp.ProxyConfigResult, spec.Protocol); parseErr == nil {
			c.mu.Lock()
			c.resolvedMap[extID] = cred
			c.mu.Unlock()
		}
	}

	return provider.RemoteHostedProxy{
		ExternalID:     extID,
		CorrelationTag: spec.CorrelationTag,
		Protocol:       spec.Protocol,
		LocationCode:   policy.SanitizeProviderText(spec.LocationCode),
		Label:          cleanLabel,
		Status:         "active",
		CreatedAt:      time.Now().UTC(),
	}, nil
}

func (c *Client) DeleteHostedProxy(ctx context.Context, auth provider.AuthMaterial, externalID string) error {
	if auth.Track != provider.TrackHostedProxy {
		return fmt.Errorf("%w: DeleteHostedProxy requires hosted_proxy track", provider.ErrUnsupported)
	}
	if err := c.removeClientAndVerify(ctx, auth.Track, auth.Secret, externalID); err != nil {
		return err
	}
	c.mu.Lock()
	delete(c.resolvedMap, externalID)
	c.mu.Unlock()
	return nil
}

func (c *Client) ResolveProxyCredential(ctx context.Context, auth provider.AuthMaterial, externalID string, track provider.Track) (provider.ResolvedCredential, error) {
	if err := ctx.Err(); err != nil {
		return provider.ResolvedCredential{}, err
	}
	if track != provider.TrackHostedProxy {
		return provider.ResolvedCredential{}, fmt.Errorf("%w: credential resolution unsupported for track %s", provider.ErrUnsupported, track)
	}

	c.mu.RLock()
	cred, ok := c.resolvedMap[externalID]
	c.mu.RUnlock()
	if ok {
		return cred, nil
	}

	// Attempt to refresh via GET /network/proxies if proxy_config_result is included there.
	if _, err := c.ListHostedProxies(ctx, auth); err == nil {
		c.mu.RLock()
		cred, ok = c.resolvedMap[externalID]
		c.mu.RUnlock()
		if ok {
			return cred, nil
		}
	}
	return provider.ResolvedCredential{}, pberrors.NewNotFound("upstream proxy credential unavailable")
}

// --- Track 3: SDK ---

func (c *Client) DialSDK(_ context.Context, _ provider.AuthMaterial, _ string, _ string, _ string) (net.Conn, error) {
	return nil, fmt.Errorf("%w: urnetwork SDK track is unsupported in v0.1", provider.ErrUnsupported)
}

// --- Internal HTTP Helpers ---

func (c *Client) limiterForTrack(track provider.Track) *tokenBucket {
	switch track {
	case provider.TrackOperatorAPI:
		return c.opLimiter
	case provider.TrackHostedProxy:
		return c.hostedLimiter
	default:
		return nil
	}
}

func (c *Client) waitTrackLimit(ctx context.Context, track provider.Track) error {
	return c.limiterForTrack(track).wait(ctx)
}

type tokenBucket struct {
	mu     sync.Mutex
	rps    float64
	burst  float64
	tokens float64
	last   time.Time
}

func newTokenBucket(rps float64, burst int) *tokenBucket {
	if rps <= 0 || burst <= 0 {
		return nil
	}
	return &tokenBucket{
		rps:    rps,
		burst:  float64(burst),
		tokens: float64(burst),
		last:   time.Now(),
	}
}

func (tb *tokenBucket) wait(ctx context.Context) error {
	if tb == nil || tb.rps <= 0 || tb.burst <= 0 {
		return ctx.Err()
	}
	tb.mu.Lock()
	now := time.Now()
	if tb.last.IsZero() {
		tb.last = now
	}
	if elapsed := now.Sub(tb.last).Seconds(); elapsed > 0 {
		tb.tokens += elapsed * tb.rps
		if tb.tokens > tb.burst {
			tb.tokens = tb.burst
		}
		tb.last = now
	}
	tb.tokens -= 1.0
	var waitDur time.Duration
	if tb.tokens < 0 {
		waitDur = time.Duration((-tb.tokens / tb.rps) * float64(time.Second))
	}
	tb.mu.Unlock()

	if waitDur > 0 {
		return sleepWithContext(ctx, waitDur)
	}
	return ctx.Err()
}

func hasAPIError(errObj *APIError) bool {
	if errObj == nil {
		return false
	}
	return strings.TrimSpace(errObj.Message) != "" || strings.TrimSpace(errObj.Code) != ""
}

func formatAPIError(errObj *APIError) string {
	if errObj == nil {
		return ""
	}
	msg := policy.SanitizeProviderText(strings.TrimSpace(errObj.Message))
	code := policy.SanitizeProviderText(strings.TrimSpace(errObj.Code))
	switch {
	case code != "" && msg != "":
		return code + ": " + msg
	case msg != "":
		return msg
	case code != "":
		return code
	default:
		return ""
	}
}

func inferHostedProxyProtocol(res *ProxyConfigResult) provider.Protocol {
	if res == nil {
		return provider.ProtocolHTTPS
	}
	if strings.TrimSpace(res.HTTPSProxyURL) == "" && strings.TrimSpace(res.HTTPProxyURL) == "" {
		if strings.TrimSpace(res.SOCKS5URL) != "" || strings.TrimSpace(res.SOCKSProxyURL) != "" {
			return provider.ProtocolSOCKS5
		}
		if raw := strings.TrimSpace(res.ProxyURL); raw != "" {
			if u, err := url.Parse(raw); err == nil {
				switch strings.ToLower(u.Scheme) {
				case "socks", "socks5", "socks5h":
					return provider.ProtocolSOCKS5
				}
			}
		}
	}
	return provider.ProtocolHTTPS
}

// DecodeProxiesResponse decodes and checks application-level errors in /network/proxies payloads.
func DecodeProxiesResponse(raw []byte) (ProxiesResponse, error) {
	var resp ProxiesResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return ProxiesResponse{}, pberrors.NewProviderNetwork(pberrors.CodeProviderAppError, "invalid /network/proxies JSON payload", "", false, err)
	}
	if hasAPIError(resp.Error) {
		return ProxiesResponse{}, pberrors.NewProviderNetwork(pberrors.CodeProviderAppError, "urnetwork error: "+formatAPIError(resp.Error), "", false, nil)
	}
	return resp, nil
}

// DecodeAuthClientResponse decodes and checks application-level errors in /network/auth-client payloads.
func DecodeAuthClientResponse(raw []byte) (AuthClientResponse, error) {
	var resp AuthClientResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return AuthClientResponse{}, pberrors.NewProviderNetwork(pberrors.CodeProviderAppError, "invalid urnetwork auth-client response payload", "", false, err)
	}
	if hasAPIError(resp.Error) {
		return AuthClientResponse{}, pberrors.NewProviderNetwork(pberrors.CodeProviderAppError, "urnetwork returned error: "+formatAPIError(resp.Error), "", false, nil)
	}
	return resp, nil
}

func (c *Client) fetchClients(ctx context.Context, track provider.Track, token []byte) (ClientsResponse, error) {
	raw, err := c.doGETWithRetry(ctx, track, token, "/network/clients")
	if err != nil {
		return ClientsResponse{}, err
	}
	var resp ClientsResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return ClientsResponse{}, pberrors.NewProviderNetwork(pberrors.CodeProviderAppError, "invalid /network/clients JSON payload", "", false, err)
	}
	if hasAPIError(resp.Error) {
		return ClientsResponse{}, pberrors.NewProviderNetwork(pberrors.CodeProviderAppError, "urnetwork error: "+formatAPIError(resp.Error), "", false, nil)
	}
	return resp, nil
}

func (c *Client) fetchProxies(ctx context.Context, track provider.Track, token []byte) (ProxiesResponse, error) {
	raw, err := c.doGETWithRetry(ctx, track, token, "/network/proxies")
	if err != nil {
		return ProxiesResponse{}, err
	}
	return DecodeProxiesResponse(raw)
}

func (c *Client) fetchAPIKeys(ctx context.Context, track provider.Track, token []byte) (APIKeysResponse, error) {
	raw, err := c.doGETWithRetry(ctx, track, token, "/account/api-keys")
	if err != nil {
		return APIKeysResponse{}, err
	}
	var resp APIKeysResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return APIKeysResponse{}, pberrors.NewProviderNetwork(pberrors.CodeProviderAppError, "invalid /account/api-keys JSON payload", "", false, err)
	}
	if hasAPIError(resp.Error) {
		return APIKeysResponse{}, pberrors.NewProviderNetwork(pberrors.CodeProviderAppError, "urnetwork error: "+formatAPIError(resp.Error), "", false, nil)
	}
	return resp, nil
}

func (c *Client) removeClientAndVerify(ctx context.Context, track provider.Track, token []byte, externalID string) error {
	if strings.TrimSpace(externalID) == "" {
		return pberrors.NewValidation("external_id is required", nil)
	}
	raw, err := c.doPOSTNoRetry(ctx, track, token, "/network/remove-clients", RemoveClientsRequest{
		ClientIDs: []string{externalID},
	})
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(raw)) > 0 {
		var resp RemoveClientsResponse
		if err := json.Unmarshal(raw, &resp); err != nil {
			return pberrors.NewProviderNetwork(pberrors.CodeProviderAppError, "invalid /network/remove-clients response", "", false, err)
		}
		if hasAPIError(resp.Error) {
			return pberrors.NewProviderNetwork(pberrors.CodeProviderAppError, "urnetwork remove error: "+formatAPIError(resp.Error), "", false, nil)
		}
	}

	// Mandatory post-delete verification read.
	proxiesResp, err := c.fetchProxies(ctx, track, token)
	if err != nil {
		return err
	}
	for _, cl := range proxiesResp.Clients {
		if strings.TrimSpace(cl.ClientID) == externalID {
			return pberrors.NewProviderNetwork(pberrors.CodeProviderAppError, "client still listed in /network/proxies after removal", "", false, nil)
		}
	}
	clientsResp, err := c.fetchClients(ctx, track, token)
	if err != nil {
		return err
	}
	for _, cl := range clientsResp.Clients {
		if strings.TrimSpace(cl.ClientID) == externalID {
			return pberrors.NewProviderNetwork(pberrors.CodeProviderAppError, "client still listed in /network/clients after removal", "", false, nil)
		}
	}
	return nil
}

func (c *Client) doGETWithRetry(ctx context.Context, track provider.Track, token []byte, path string) ([]byte, error) {
	if len(token) == 0 {
		return nil, pberrors.NewValidation("urnetwork token is empty", nil)
	}

	var lastErr error
	attempts := c.maxRetries + 1
	for attempt := 0; attempt < attempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, pberrors.NewProviderNetwork(pberrors.CodeProviderTimeout, "request cancelled or timed out", "", false, err)
		}
		if err := c.waitTrackLimit(ctx, track); err != nil {
			return nil, pberrors.NewProviderNetwork(pberrors.CodeProviderTimeout, "request cancelled while rate limited", "", false, err)
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
		if err != nil {
			return nil, pberrors.NewGeneral("failed to build HTTP request", err)
		}
		req.Header.Set("Authorization", "Bearer "+string(token))
		req.Header.Set("Accept", "application/json")

		resp, err := c.httpClient.Do(req)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
				lastErr = pberrors.NewProviderNetwork(pberrors.CodeProviderTimeout, "urnetwork GET request timed out", "", true, err)
			} else {
				lastErr = pberrors.NewProviderNetwork(pberrors.CodeProviderNetwork, "urnetwork GET transport failure", "", true, err)
			}
			if attempt < attempts-1 {
				if sleepErr := sleepWithContext(ctx, c.backoffDuration(attempt, "")); sleepErr != nil {
					return nil, lastErr
				}
				continue
			}
			return nil, lastErr
		}

		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = pberrors.NewProviderNetwork(pberrors.CodeProviderNetwork, "failed reading urnetwork response", "", true, readErr)
			if attempt < attempts-1 {
				if sleepErr := sleepWithContext(ctx, c.backoffDuration(attempt, "")); sleepErr != nil {
					return nil, lastErr
				}
				continue
			}
			return nil, lastErr
		}

		if resp.StatusCode == http.StatusTooManyRequests ||
			resp.StatusCode == http.StatusBadGateway ||
			resp.StatusCode == http.StatusServiceUnavailable ||
			resp.StatusCode == http.StatusGatewayTimeout {
			retryAfter := resp.Header.Get("Retry-After")
			lastErr = pberrors.NewProviderNetwork(pberrors.CodeProviderNetwork, fmt.Sprintf("urnetwork transient HTTP %d", resp.StatusCode), "", true, nil)
			if attempt < attempts-1 {
				if sleepErr := sleepWithContext(ctx, c.backoffDuration(attempt, retryAfter)); sleepErr != nil {
					return nil, lastErr
				}
				continue
			}
			return nil, lastErr
		}

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, pberrors.NewProviderNetwork(pberrors.CodeProviderNetwork, fmt.Sprintf("urnetwork HTTP %d", resp.StatusCode), "", false, nil)
		}
		return body, nil
	}
	return nil, lastErr
}

func (c *Client) doPOSTNoRetry(ctx context.Context, track provider.Track, token []byte, path string, payload any) ([]byte, error) {
	if len(token) == 0 {
		return nil, pberrors.NewValidation("urnetwork token is empty", nil)
	}
	if err := c.waitTrackLimit(ctx, track); err != nil {
		return nil, pberrors.NewProviderNetwork(pberrors.CodeProviderTimeout, "request cancelled while rate limited", "", false, err)
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil, pberrors.NewGeneral("failed to marshal urnetwork request", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(encoded))
	if err != nil {
		return nil, pberrors.NewGeneral("failed to build HTTP request", err)
	}
	req.Header.Set("Authorization", "Bearer "+string(token))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || isTimeoutErr(err) {
			return nil, pberrors.NewProviderNetwork(pberrors.CodeProviderTimeout, "urnetwork POST request timed out; run reconciliation before retrying", "", false, err)
		}
		return nil, pberrors.NewProviderNetwork(pberrors.CodeProviderNetwork, "urnetwork POST transport failure", "", false, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, pberrors.NewProviderNetwork(pberrors.CodeProviderNetwork, "failed reading urnetwork POST response", "", false, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, pberrors.NewProviderNetwork(pberrors.CodeProviderNetwork, fmt.Sprintf("urnetwork HTTP %d", resp.StatusCode), "", false, nil)
	}
	return body, nil
}

func (c *Client) backoffDuration(attempt int, retryAfter string) time.Duration {
	if retryAfter != "" {
		if secs, err := strconv.Atoi(strings.TrimSpace(retryAfter)); err == nil && secs >= 0 {
			d := time.Duration(secs) * time.Second
			if d > c.maxBackoff {
				return c.maxBackoff
			}
			return d
		}
		if t, err := http.ParseTime(retryAfter); err == nil {
			d := time.Until(t)
			if d > 0 {
				if d > c.maxBackoff {
					return c.maxBackoff
				}
				return d
			}
		}
	}

	if attempt < 0 {
		attempt = 0
	}
	if attempt > 30 {
		attempt = 30
	}
	d := c.baseBackoff << attempt
	if d > c.maxBackoff || d <= 0 {
		d = c.maxBackoff
	}
	// Full jitter between 50% and 100% of d.
	half := d / 2
	if half <= 0 {
		return d
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err == nil {
		n := binary.BigEndian.Uint64(b[:])
		jitter := time.Duration(n % uint64(half))
		return half + jitter
	}
	return d
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func buildCapabilities(plan PlanInfo) provider.CapabilitySet {
	proAllowed := plan.Pro || !plan.ProFeaturesEnforced
	return provider.CapabilitySet{
		Tracks: []provider.Track{
			provider.TrackOperatorAPI,
			provider.TrackHostedProxy,
		},
		Supported: map[provider.Capability]bool{
			provider.CapOperatorAuth:          true,
			provider.CapClientList:            true,
			provider.CapClientCreate:          false,
			provider.CapClientDelete:          true,
			provider.CapHostedProxyList:       true,
			provider.CapHostedProxyCreate:     true,
			provider.CapHostedProxyDelete:     true,
			provider.CapHostedProxyHTTPS:      true,
			provider.CapHostedProxySOCKS5:     proAllowed,
			provider.CapHostedProxyWireGuard:  proAllowed,
			provider.CapHostedProxyUniqueExit: proAllowed,
			provider.CapSDKSession:            false,
			provider.CapUsageRead:             true,
			provider.CapCorrelationTagMatch:   true,
		},
		Constraints: map[string]string{
			"pro":                   strconv.FormatBool(plan.Pro),
			"pro_features_enforced": strconv.FormatBool(plan.ProFeaturesEnforced),
		},
	}
}

func cloneCapSet(src provider.CapabilitySet) provider.CapabilitySet {
	sup := make(map[provider.Capability]bool, len(src.Supported))
	for k, v := range src.Supported {
		sup[k] = v
	}
	con := make(map[string]string, len(src.Constraints))
	for k, v := range src.Constraints {
		con[k] = v
	}
	return provider.CapabilitySet{
		Tracks:      append([]provider.Track(nil), src.Tracks...),
		Supported:   sup,
		Constraints: con,
	}
}

func extractCorrelationTag(cl ClientItem) string {
	devName := policy.SanitizeProviderText(cl.DeviceName)
	desc := policy.SanitizeProviderText(cl.Description)
	if strings.HasPrefix(devName, "pb_") || strings.HasPrefix(devName, "pb-") {
		return devName
	}
	for _, marker := range []string{"[pb_", "[pb-"} {
		if idx := strings.Index(desc, marker); idx >= 0 {
			rest := desc[idx+1:]
			if end := strings.IndexByte(rest, ']'); end > 0 {
				return rest[:end]
			}
		}
	}
	if strings.HasPrefix(desc, "pb_") || strings.HasPrefix(desc, "pb-") {
		return desc
	}
	return devName
}

func parseProxyConfigResult(res *ProxyConfigResult, fallbackProto provider.Protocol) (provider.ResolvedCredential, error) {
	if res == nil {
		return provider.ResolvedCredential{}, errors.New("empty proxy_config_result")
	}

	rawURL := firstNonEmpty(
		res.HTTPSProxyURL,
		res.HTTPProxyURL,
		res.ProxyURL,
		res.SOCKSProxyURL,
		res.SOCKS5URL,
	)

	proto := fallbackProto
	if strings.TrimSpace(res.HTTPSProxyURL) == "" && strings.TrimSpace(res.HTTPProxyURL) == "" &&
		(strings.TrimSpace(res.SOCKS5URL) != "" || strings.TrimSpace(res.SOCKSProxyURL) != "") {
		proto = provider.ProtocolSOCKS5
	}

	cred := provider.ResolvedCredential{
		Track:    provider.TrackHostedProxy,
		Protocol: proto,
		Host:     policy.SanitizeProviderText(strings.TrimSpace(res.Host)),
		Port:     res.Port,
		Username: res.Username,
		Password: res.Password,
		Endpoint: rawURL,
	}

	if rawURL != "" {
		u, err := url.Parse(rawURL)
		if err != nil {
			return provider.ResolvedCredential{}, fmt.Errorf("invalid proxy URL in proxy_config_result: %w", err)
		}
		switch strings.ToLower(u.Scheme) {
		case "socks", "socks5", "socks5h":
			cred.Protocol = provider.ProtocolSOCKS5
		case "https", "http", "":
			// Keep fallbackProto (ProtocolHTTPS for HostedProxy) when httptest uses http:// in https_proxy_url.
		default:
			return provider.ResolvedCredential{}, fmt.Errorf("unsupported proxy URL scheme %q", u.Scheme)
		}
		if cred.Host == "" {
			cred.Host = policy.SanitizeProviderText(strings.TrimSpace(u.Hostname()))
		}
		if portStr := u.Port(); portStr != "" {
			p, pErr := strconv.Atoi(portStr)
			if pErr != nil || p < 1 || p > 65535 {
				return provider.ResolvedCredential{}, fmt.Errorf("invalid proxy port %q", portStr)
			}
			if cred.Port == 0 {
				cred.Port = p
			}
		}
		if u.User != nil {
			if cred.Username == "" {
				cred.Username = u.User.Username()
			}
			if p, has := u.User.Password(); has && cred.Password == "" {
				cred.Password = p
			}
		}
	}
	if cred.Port < 0 || cred.Port > 65535 {
		return provider.ResolvedCredential{}, fmt.Errorf("invalid proxy port %d", cred.Port)
	}
	if strings.ContainsAny(cred.Host, " \t\r\n/\\?#") {
		return provider.ResolvedCredential{}, errors.New("invalid proxy host in proxy_config_result")
	}
	if cred.Password == "" && res.AuthToken != "" {
		cred.Password = res.AuthToken
	}
	if cred.Host == "" && cred.Endpoint == "" {
		return provider.ResolvedCredential{}, errors.New("proxy_config_result missing host/url")
	}
	return cred, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func isTimeoutErr(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
