package bridge

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"proxybridge/internal/audit"
	"proxybridge/internal/core"
	"proxybridge/internal/diagnostics"
	"proxybridge/internal/policy"
	"proxybridge/internal/providers/mock"
	"proxybridge/internal/providers/standard"
	"proxybridge/internal/providers/urnetwork"
	"proxybridge/internal/providers/wireguard"
	"proxybridge/internal/proxy"
	"proxybridge/internal/secrets"
	"proxybridge/internal/storage"
	"proxybridge/pkg/contracts"
	pberrors "proxybridge/pkg/errors"
	"proxybridge/pkg/provider"
)

const (
	bridgeActor         = "android:local"
	bridgeOperatorActor = "android:operator"

	localOpTimeout   = 15 * time.Second
	networkOpTimeout = 60 * time.Second
	maxDiagSamples   = int64(20)
)

type bridgeOptions struct {
	urBaseURL     string
	allowLoopback bool
	includeMock   bool
	mockProvider  *mock.MockProvider
}

// Bridge exposes a gomobile-compatible, zero-secret JSON facade over ProxyBridge's
// core service, storage, encrypted vault, policy engine, audit logger, and providers.
//
// All exported types and method signatures obey gomobile bind constraints
// (only string, []byte, int64, bool, error, and *Bridge).
type Bridge struct {
	mu         sync.RWMutex
	sessionsMu sync.Mutex
	dbPath     string
	vaultPath  string
	store      *storage.SQLiteStore
	vault      *secrets.VaultStore
	service    *core.Service
	diagOpts   proxy.ForwarderOptions
	protector  SocketProtector
	sessions   map[string]*proxySession
	closed     bool
	accepting  bool // true if new sessions may be started; Lock sets false, Close sets false permanently
}

// NewBridge opens SQLite state at dbPath, wires core and providers, and initializes
// or unlocks the encrypted SecretStore vault at vaultPath when passphrase is non-empty.
func NewBridge(dbPath, vaultPath, passphrase string) (*Bridge, error) {
	return newBridgeWithOptions(dbPath, vaultPath, passphrase, bridgeOptions{})
}

func newBridgeWithOptions(dbPath, vaultPath, passphrase string, opts bridgeOptions) (*Bridge, error) {
	dbPath = strings.TrimSpace(dbPath)
	vaultPath = strings.TrimSpace(vaultPath)
	if dbPath == "" {
		return nil, pberrors.NewValidation("db_path cannot be empty", nil)
	}
	if vaultPath == "" {
		return nil, pberrors.NewValidation("vault_path cannot be empty", nil)
	}

	ctx, cancel := context.WithTimeout(context.Background(), localOpTimeout)
	defer cancel()

	store, err := storage.OpenSQLite(ctx, dbPath)
	if err != nil {
		return nil, pberrors.NewGeneral("failed to open SQLite store", err)
	}

	vault := secrets.NewVaultStore(vaultPath)
	if passphrase != "" {
		if err := unlockOrInitVault(ctx, vault, passphrase); err != nil {
			_ = store.Close()
			return nil, err
		}
	}

	pol := policy.NewEngine(store, policy.DefaultApprovalTTL)
	aud := audit.NewLogger(store)
	san := policy.NewProviderSanitizer()
	svc := core.NewService(store, store, pol, aud, vault, san)

	var urOpts []urnetwork.Option
	if strings.TrimSpace(opts.urBaseURL) != "" {
		urOpts = append(urOpts, urnetwork.WithBaseURL(opts.urBaseURL))
	}
	svc.RegisterProviderAdapter(urnetwork.NewClient(urOpts...))
	svc.RegisterProviderAdapter(standard.NewProvider())
	svc.RegisterProviderAdapter(wireguard.NewProvider())
	if opts.includeMock {
		mp := opts.mockProvider
		if mp == nil {
			mp = mock.NewMockProvider()
		}
		svc.RegisterProviderAdapter(mp)
	}

	return &Bridge{
		dbPath:    dbPath,
		vaultPath: vaultPath,
		store:     store,
		vault:     vault,
		service:   svc,
		diagOpts: proxy.ForwarderOptions{
			AllowLoopbackForTest: opts.allowLoopback,
		},
		sessions:  make(map[string]*proxySession),
		accepting: true,
	}, nil
}

func unlockOrInitVault(ctx context.Context, vault *secrets.VaultStore, passphrase string) error {
	if passphrase == "" {
		return pberrors.NewValidation("passphrase cannot be empty", nil)
	}
	passBytes := []byte(passphrase)
	defer secrets.ZeroBytes(passBytes)

	initialized, err := vault.IsInitialized(ctx)
	if err != nil {
		return pberrors.NewGeneral("failed to inspect secret vault", err)
	}
	if !initialized {
		if err := vault.Init(ctx, passBytes); err != nil {
			return pberrors.NewGeneral("failed to initialize encrypted vault", err)
		}
		return nil
	}
	if err := vault.Unlock(ctx, passBytes); err != nil {
		if errors.Is(err, secrets.ErrInvalidPassphrase) {
			return pberrors.NewVaultLocked("invalid vault passphrase")
		}
		return pberrors.NewGeneral("failed to unlock encrypted vault", err)
	}
	return nil
}

// Unlock initializes (if absent) or unlocks the local encrypted vault in memory.
func (b *Bridge) Unlock(passphrase string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b == nil || b.closed {
		return pberrors.NewGeneral("bridge is closed", nil)
	}
	ctx, cancel := context.WithTimeout(context.Background(), localOpTimeout)
	defer cancel()
	return unlockOrInitVault(ctx, b.vault, passphrase)
}

// Lock clears the decrypted vault master key from memory.
// Acquires b.mu then sessionsMu to avoid deadlock with session operations.
// Sets accepting=false under sessionsMu so no new sessions may be started
// while the bridge is locked. Drain all sessions (collect+delete, stop timers,
// close forwarders) without re-locking sessionsMu.
func (b *Bridge) Lock() error {
	b.mu.Lock()
	if b == nil || b.closed {
		b.mu.Unlock()
		return pberrors.NewGeneral("bridge is closed", nil)
	}
	b.sessionsMu.Lock()
	b.accepting = false
	// Drain all sessions: collect references, delete from map, then outside the
	// lock stop timers and close forwarders. This avoids re-locking sessionsMu
	// (which would deadlock with Go's non-reentrant Mutex).
	items := make([]*proxySession, 0, len(b.sessions))
	for id, s := range b.sessions {
		items = append(items, s)
		delete(b.sessions, id)
	}
	b.sessionsMu.Unlock()
	// Stop timers and close forwarders outside sessionsMu.
	for _, s := range items {
		if s.timer != nil {
			s.timer.Stop()
		}
		_ = s.forwarder.Close()
	}
	b.mu.Unlock()
	return b.vault.Lock()
}

// Close locks the encrypted vault and closes the SQLite store.
// Acquires b.mu then sessionsMu to avoid deadlock with session operations.
// Sets closed=true and accepting=false under sessionsMu so no new sessions
// may be started after close. Drain all sessions without re-locking sessionsMu.
func (b *Bridge) Close() error {
	b.mu.Lock()
	if b == nil || b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	b.sessionsMu.Lock()
	b.accepting = false
	// Drain all sessions: collect references, delete from map, then outside the
	// lock stop timers and close forwarders.
	items := make([]*proxySession, 0, len(b.sessions))
	for id, s := range b.sessions {
		items = append(items, s)
		delete(b.sessions, id)
	}
	b.sessionsMu.Unlock()
	// Stop timers and close forwarders outside sessionsMu.
	for _, s := range items {
		if s.timer != nil {
			s.timer.Stop()
		}
		_ = s.forwarder.Close()
	}
	b.mu.Unlock()
	var lockErr error
	if b.vault != nil {
		lockErr = b.vault.Lock()
	}
	var closeErr error
	if b.store != nil {
		closeErr = b.store.Close()
	}
	return errors.Join(lockErr, closeErr)
}

// StatusJSON returns the allowlisted status envelope (schema_version "proxybridge/v1").
func (b *Bridge) StatusJSON() string {
	const cmd = "proxybridge status"
	release, errEnv := b.acquireRead(cmd)
	if errEnv != "" {
		return errEnv
	}
	defer release()

	ctx, cancel := context.WithTimeout(context.Background(), localOpTimeout)
	defer cancel()
	sum, err := b.service.Status(ctx, b.dbPath, b.vaultPath)
	if err != nil {
		return marshalEnvelope(cmd, nil, err, nil)
	}
	return marshalEnvelope(cmd, sum, nil, nil)
}

// ListProvidersJSON lists configured providers using strictly allowlisted metadata.
func (b *Bridge) ListProvidersJSON() string {
	const cmd = "proxybridge provider list"
	release, errEnv := b.acquireRead(cmd)
	if errEnv != "" {
		return errEnv
	}
	defer release()

	ctx, cancel := context.WithTimeout(context.Background(), localOpTimeout)
	defer cancel()
	items, err := b.service.ListProvidersAs(ctx, bridgeActor)
	if err != nil {
		return marshalEnvelope(cmd, nil, err, nil)
	}
	return marshalEnvelope(cmd, items, nil, nil)
}

// ProviderStatusJSON fetches live plan, entitlement, and capability status for providerID.
func (b *Bridge) ProviderStatusJSON(providerID string) string {
	const cmd = "proxybridge provider status"
	release, errEnv := b.acquireRead(cmd)
	if errEnv != "" {
		return errEnv
	}
	defer release()

	ctx, cancel := context.WithTimeout(context.Background(), networkOpTimeout)
	defer cancel()
	sum, err := b.service.ProviderStatusAs(ctx, bridgeActor, strings.TrimSpace(providerID))
	if err != nil {
		return marshalEnvelope(cmd, nil, err, nil)
	}
	return marshalEnvelope(cmd, sum, nil, nil)
}

// AddURnetworkProviderJSON registers a URnetwork provider using an isolated vault token.
// Without a pre-approved approvalID, core returns an APPROVAL_REQUIRED envelope with params_hash.
func (b *Bridge) AddURnetworkProviderJSON(displayName, token, approvalID string) string {
	const cmd = "proxybridge provider add"
	release, errEnv := b.acquireRead(cmd)
	if errEnv != "" {
		return errEnv
	}
	defer release()

	tokenBytes := []byte(strings.TrimSpace(token))
	defer secrets.ZeroBytes(tokenBytes)

	ctx, cancel := context.WithTimeout(context.Background(), networkOpTimeout)
	defer cancel()
	sum, pending, err := b.service.AddProvider(ctx, core.AddProviderInput{
		Actor:       bridgeActor,
		Interactive: false,
		ApprovalID:  strings.TrimSpace(approvalID),
		Kind:        "urnetwork",
		DisplayName: displayName,
		Token:       tokenBytes,
	})
	if err != nil {
		return marshalEnvelope(cmd, nil, err, pending)
	}
	return marshalEnvelope(cmd, sum, nil, nil)
}

// AddLocalProviderJSON registers a local non-authenticated provider ("standard" or "wireguard").
func (b *Bridge) AddLocalProviderJSON(kind, displayName, approvalID string) string {
	const cmd = "proxybridge provider add"
	release, errEnv := b.acquireRead(cmd)
	if errEnv != "" {
		return errEnv
	}
	defer release()

	cleanKind := strings.TrimSpace(strings.ToLower(kind))
	if cleanKind != "standard" && cleanKind != "wireguard" {
		return marshalEnvelope(cmd, nil, pberrors.NewValidation("local provider kind must be standard or wireguard", nil), nil)
	}

	ctx, cancel := context.WithTimeout(context.Background(), localOpTimeout)
	defer cancel()
	sum, pending, err := b.service.AddProvider(ctx, core.AddProviderInput{
		Actor:       bridgeActor,
		Interactive: false,
		ApprovalID:  strings.TrimSpace(approvalID),
		Kind:        cleanKind,
		DisplayName: displayName,
	})
	if err != nil {
		return marshalEnvelope(cmd, nil, err, pending)
	}
	return marshalEnvelope(cmd, sum, nil, nil)
}

// ImportStandardProxyJSON imports an HTTP/HTTPS/SOCKS5 proxy URL into SecretVault via standard provider.
func (b *Bridge) ImportStandardProxyJSON(providerID, label, proxyURL, approvalID string) string {
	const cmd = "proxybridge proxy import"
	release, errEnv := b.acquireRead(cmd)
	if errEnv != "" {
		return errEnv
	}
	defer release()

	payload := []byte(strings.TrimSpace(proxyURL))
	defer secrets.ZeroBytes(payload)

	ctx, cancel := context.WithTimeout(context.Background(), localOpTimeout)
	defer cancel()
	sum, pending, err := b.service.ImportResource(ctx, core.ImportResourceInput{
		Actor:       bridgeActor,
		Interactive: false,
		ApprovalID:  strings.TrimSpace(approvalID),
		Command:     cmd,
		Action:      "proxy.import",
		ProviderID:  strings.TrimSpace(providerID),
		Label:       label,
		Payload:     payload,
	})
	if err != nil {
		return marshalEnvelope(cmd, nil, err, pending)
	}
	return marshalEnvelope(cmd, sum, nil, nil)
}

// ImportWireGuardProfileJSON validates and imports a WireGuard .conf profile with PrivateKey isolation.
func (b *Bridge) ImportWireGuardProfileJSON(providerID, label, confText, approvalID string) string {
	const cmd = "proxybridge profile import-wg"
	release, errEnv := b.acquireRead(cmd)
	if errEnv != "" {
		return errEnv
	}
	defer release()

	payload := []byte(confText)
	defer secrets.ZeroBytes(payload)

	ctx, cancel := context.WithTimeout(context.Background(), localOpTimeout)
	defer cancel()
	sum, pending, err := b.service.ImportResource(ctx, core.ImportResourceInput{
		Actor:       bridgeActor,
		Interactive: false,
		ApprovalID:  strings.TrimSpace(approvalID),
		Command:     cmd,
		Action:      "profile.import",
		ProviderID:  strings.TrimSpace(providerID),
		Protocol:    provider.ProtocolWireGuard,
		Label:       label,
		Payload:     payload,
	})
	if err != nil {
		return marshalEnvelope(cmd, nil, err, pending)
	}
	return marshalEnvelope(cmd, sum, nil, nil)
}

// ListProxiesJSON lists registered proxy handles without emitting raw credentials.
func (b *Bridge) ListProxiesJSON(providerID string) string {
	const cmd = "proxybridge proxy list"
	release, errEnv := b.acquireRead(cmd)
	if errEnv != "" {
		return errEnv
	}
	defer release()

	ctx, cancel := context.WithTimeout(context.Background(), localOpTimeout)
	defer cancel()
	items, err := b.service.ListProxiesAs(ctx, bridgeActor, strings.TrimSpace(providerID))
	if err != nil {
		return marshalEnvelope(cmd, nil, err, nil)
	}
	return marshalEnvelope(cmd, items, nil, nil)
}

// CreateHTTPSProxyJSON provisions a hosted HTTPS proxy through core's journaled workflow.
func (b *Bridge) CreateHTTPSProxyJSON(providerID, label, locationCode, approvalID string, uniqueExit bool) string {
	const cmd = "proxybridge proxy create"
	release, errEnv := b.acquireRead(cmd)
	if errEnv != "" {
		return errEnv
	}
	defer release()

	ctx, cancel := context.WithTimeout(context.Background(), networkOpTimeout)
	defer cancel()
	sum, pending, err := b.service.CreateHostedProxy(ctx, core.CreateHostedProxyInput{
		Actor:        bridgeActor,
		Interactive:  false,
		ApprovalID:   strings.TrimSpace(approvalID),
		ProviderID:   strings.TrimSpace(providerID),
		Protocol:     provider.ProtocolHTTPS,
		LocationCode: strings.TrimSpace(locationCode),
		Label:        label,
		UniqueExit:   uniqueExit,
	})
	if err != nil {
		return marshalEnvelope(cmd, nil, err, pending)
	}
	return marshalEnvelope(cmd, sum, nil, nil)
}

// TestProxyJSON tests proxy reachability and exit IP without exposing upstream credentials.
func (b *Bridge) TestProxyJSON(proxyID, checkURL string) string {
	const cmd = "proxybridge proxy test"
	release, errEnv := b.acquireRead(cmd)
	if errEnv != "" {
		return errEnv
	}
	defer release()

	ctx, cancel := context.WithTimeout(context.Background(), networkOpTimeout)
	defer cancel()
	tester := diagnostics.NewEngine(b.diagOpts)
	res, err := b.service.TestProxyAs(ctx, bridgeActor, strings.TrimSpace(proxyID), strings.TrimSpace(checkURL), tester)
	if err != nil {
		var data any
		if res.ProxyID != "" {
			data = res
		}
		return marshalEnvelope(cmd, data, err, nil)
	}
	return marshalEnvelope(cmd, res, nil, nil)
}

// DeleteProxyJSON deletes a proxy while enforcing ScopeDestructive out-of-band approval.
func (b *Bridge) DeleteProxyJSON(proxyID, approvalID string) string {
	const cmd = "proxybridge proxy delete"
	release, errEnv := b.acquireRead(cmd)
	if errEnv != "" {
		return errEnv
	}
	defer release()

	cleanID := strings.TrimSpace(proxyID)
	ctx, cancel := context.WithTimeout(context.Background(), networkOpTimeout)
	defer cancel()
	pending, err := b.service.DeleteHostedProxy(ctx, core.DeleteHostedProxyInput{
		Actor:       bridgeActor,
		Interactive: false,
		ApprovalID:  strings.TrimSpace(approvalID),
		ProxyID:     cleanID,
	})
	if err != nil {
		return marshalEnvelope(cmd, nil, err, pending)
	}
	return marshalEnvelope(cmd, map[string]string{
		"proxy_id": cleanID,
		"status":   "deleted",
	}, nil, nil)
}

// RunDiagnosticsJSON executes direct (when proxyID is empty) or proxied diagnostics checks.
func (b *Bridge) RunDiagnosticsJSON(proxyID, targetURL, ipEndpoint, dnsHost string, samples int64, compareDirect bool) string {
	cleanProxyID := strings.TrimSpace(proxyID)
	cmd := "proxybridge diag check"
	if cleanProxyID == "" {
		cmd = "proxybridge diag direct"
	}

	release, errEnv := b.acquireRead(cmd)
	if errEnv != "" {
		return errEnv
	}
	defer release()

	if strings.TrimSpace(targetURL) == "" {
		targetURL = diagnostics.DefaultTargetURL
	}
	if strings.TrimSpace(ipEndpoint) == "" {
		ipEndpoint = diagnostics.DefaultIPEndpoint
	}
	if strings.TrimSpace(dnsHost) == "" {
		dnsHost = diagnostics.DefaultDNSHost
	}
	sampleCount := diagnostics.DefaultSamples
	if samples > 0 {
		if samples > maxDiagSamples {
			samples = maxDiagSamples
		}
		sampleCount = int(samples)
	}

	ctx, cancel := context.WithTimeout(context.Background(), networkOpTimeout)
	defer cancel()
	runner := diagnostics.NewEngine(b.diagOpts)
	rep, err := b.service.RunDiagnostics(ctx, core.RunDiagnosticsInput{
		Actor:   bridgeActor,
		Command: cmd,
		ProxyID: cleanProxyID,
		Config: core.DiagnosticsConfig{
			TargetURL:     strings.TrimSpace(targetURL),
			IPEndpoint:    strings.TrimSpace(ipEndpoint),
			DNSHost:       strings.TrimSpace(dnsHost),
			Samples:       sampleCount,
			Timeout:       diagnostics.DefaultTimeout,
			CompareDirect: compareDirect,
		},
	}, runner)
	if err != nil {
		var data any
		if rep.RunID != "" {
			data = rep
		}
		return marshalEnvelope(cmd, data, err, nil)
	}
	return marshalEnvelope(cmd, rep, nil, nil)
}

// DiagnosticsHistoryJSON lists historical diagnostics runs recorded in SQLite.
func (b *Bridge) DiagnosticsHistoryJSON(proxyID string, limit int64) string {
	const cmd = "proxybridge diag history"
	release, errEnv := b.acquireRead(cmd)
	if errEnv != "" {
		return errEnv
	}
	defer release()

	lim := 20
	if limit > 0 {
		if limit > 100 {
			limit = 100
		}
		lim = int(limit)
	}

	ctx, cancel := context.WithTimeout(context.Background(), localOpTimeout)
	defer cancel()
	items, err := b.service.DiagnosticsHistory(ctx, bridgeActor, strings.TrimSpace(proxyID), lim)
	if err != nil {
		return marshalEnvelope(cmd, nil, err, nil)
	}
	return marshalEnvelope(cmd, items, nil, nil)
}

// ListApprovalsJSON lists out-of-band approval records optionally filtered by status.
func (b *Bridge) ListApprovalsJSON(statusFilter string) string {
	const cmd = "proxybridge approval list"
	release, errEnv := b.acquireRead(cmd)
	if errEnv != "" {
		return errEnv
	}
	defer release()

	ctx, cancel := context.WithTimeout(context.Background(), localOpTimeout)
	defer cancel()
	items, err := b.service.ListApprovals(ctx, strings.TrimSpace(statusFilter))
	if err != nil {
		return marshalEnvelope(cmd, nil, err, nil)
	}
	return marshalEnvelope(cmd, items, nil, nil)
}

// ApproveRequestJSON approves a pending out-of-band request as the Android operator.
// Android callers MUST gate invocations behind BiometricPrompt / device credential confirmation.
func (b *Bridge) ApproveRequestJSON(approvalID, note string) string {
	const cmd = "proxybridge approval approve"
	release, errEnv := b.acquireRead(cmd)
	if errEnv != "" {
		return errEnv
	}
	defer release()

	ctx, cancel := context.WithTimeout(context.Background(), localOpTimeout)
	defer cancel()
	sum, err := b.service.ApproveRequest(ctx, strings.TrimSpace(approvalID), bridgeOperatorActor, note)
	if err != nil {
		return marshalEnvelope(cmd, nil, err, nil)
	}
	return marshalEnvelope(cmd, sum, nil, nil)
}

// DenyRequestJSON denies a pending out-of-band request as the Android operator.
func (b *Bridge) DenyRequestJSON(approvalID, note string) string {
	const cmd = "proxybridge approval deny"
	release, errEnv := b.acquireRead(cmd)
	if errEnv != "" {
		return errEnv
	}
	defer release()

	ctx, cancel := context.WithTimeout(context.Background(), localOpTimeout)
	defer cancel()
	sum, err := b.service.DenyRequest(ctx, strings.TrimSpace(approvalID), bridgeOperatorActor, note)
	if err != nil {
		return marshalEnvelope(cmd, nil, err, nil)
	}
	return marshalEnvelope(cmd, sum, nil, nil)
}

// VerifyAuditJSON verifies the tamper-evident SHA-256 hash chain across audit_log.
func (b *Bridge) VerifyAuditJSON() string {
	const cmd = "proxybridge audit verify"
	release, errEnv := b.acquireRead(cmd)
	if errEnv != "" {
		return errEnv
	}
	defer release()

	ctx, cancel := context.WithTimeout(context.Background(), localOpTimeout)
	defer cancel()
	res, err := b.service.VerifyAuditChain(ctx)
	if err != nil {
		var data any
		if res.CheckedCount > 0 || res.BrokenAtSeq != nil {
			data = res
		}
		return marshalEnvelope(cmd, data, err, nil)
	}
	return marshalEnvelope(cmd, res, nil, nil)
}

// ExportProfileRedactedJSON returns a profile configuration with secrets replaced by [REDACTED].
func (b *Bridge) ExportProfileRedactedJSON(profileID string) string {
	const cmd = "proxybridge profile export"
	release, errEnv := b.acquireRead(cmd)
	if errEnv != "" {
		return errEnv
	}
	defer release()

	ctx, cancel := context.WithTimeout(context.Background(), localOpTimeout)
	defer cancel()
	res, err := b.service.ExportProfile(ctx, bridgeActor, strings.TrimSpace(profileID))
	if err != nil {
		return marshalEnvelope(cmd, nil, err, nil)
	}
	return marshalEnvelope(cmd, res, nil, nil)
}

func (b *Bridge) acquireRead(cmd string) (func(), string) {
	if b == nil {
		return nil, marshalEnvelope(cmd, nil, pberrors.NewGeneral("bridge is not initialized", nil), nil)
	}
	b.mu.RLock()
	if b.closed || b.service == nil {
		b.mu.RUnlock()
		return nil, marshalEnvelope(cmd, nil, pberrors.NewGeneral("bridge is closed", nil), nil)
	}
	return b.mu.RUnlock, ""
}

func marshalEnvelope(cmd string, data any, err error, approval *contracts.PendingApproval) string {
	now := time.Now().UTC()
	reqID := randomBridgeRequestID()
	var env contracts.ResponseEnvelope
	if err == nil {
		env = contracts.NewSuccessEnvelope(cmd, reqID, now, data)
	} else {
		detail := pberrors.ToErrorDetail(err)
		if detail != nil {
			detail.Message = policy.SanitizeProviderText(detail.Message)
		}
		env = contracts.NewErrorEnvelope(cmd, reqID, now, detail, approval)
		env.Data = data
	}
	raw, mErr := json.Marshal(env)
	if mErr != nil {
		fallback := contracts.NewErrorEnvelope(cmd, reqID, now, &contracts.ErrorDetail{
			Code:    pberrors.CodeGeneralError,
			Message: "failed to serialize response envelope",
		}, nil)
		raw, _ = json.Marshal(fallback)
	}
	return string(raw)
}

func randomBridgeRequestID() string {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "req_bridge"
	}
	return "req_" + hex.EncodeToString(buf)
}
