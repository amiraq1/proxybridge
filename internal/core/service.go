package core

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"proxybridge/pkg/contracts"
	pberrors "proxybridge/pkg/errors"
	"proxybridge/pkg/provider"
)

// Service orchestrates core ProxyBridge domain workflows across ports.
type Service struct {
	repo      Repository
	journal   OperationJournal
	policy    PolicyEngine
	audit     AuditLogger
	vault     SecretVault
	sanitizer Sanitizer
	// providers is populated during startup before serving requests; it is not mutated concurrently.
	providers map[string]provider.Provider
	now       func() time.Time
}

// NewService constructs a core Service from hexagonal port implementations.
func NewService(
	repo Repository,
	journal OperationJournal,
	policy PolicyEngine,
	audit AuditLogger,
	vault SecretVault,
	sanitizer Sanitizer,
) *Service {
	return &Service{
		repo:      repo,
		journal:   journal,
		policy:    policy,
		audit:     audit,
		vault:     vault,
		sanitizer: sanitizer,
		providers: make(map[string]provider.Provider),
		now:       func() time.Time { return time.Now().UTC() },
	}
}

// RegisterProviderAdapter registers a provider implementation by its Kind().
func (s *Service) RegisterProviderAdapter(p provider.Provider) {
	// Registration happens only during process startup, before the service is used.
	if p == nil {
		return
	}
	s.providers[p.Kind()] = p
}

// ProviderRequiresAuth reports whether the named provider kind requires an operator token.
func (s *Service) ProviderRequiresAuth(kind string) (bool, error) {
	adapter, ok := s.providers[strings.TrimSpace(strings.ToLower(kind))]
	if !ok {
		return false, pberrors.NewUnsupported("unknown or unsupported provider kind", provider.ErrUnsupported)
	}
	return adapter.Capabilities().Has(provider.CapOperatorAuth), nil
}

// Status returns an allowlisted summary of local DB, vault, and pending operations.
func (s *Service) Status(ctx context.Context, dbPath, vaultPath string) (contracts.StatusSummary, error) {
	return s.StatusAs(ctx, "cli:local", dbPath, vaultPath)
}

// StatusAs returns an allowlisted status summary enforcing policy under actor.
func (s *Service) StatusAs(ctx context.Context, actor, dbPath, vaultPath string) (contracts.StatusSummary, error) {
	if err := s.requireReadPolicy(ctx, defaultActor(actor), "proxybridge status", "status.read", ""); err != nil {
		return contracts.StatusSummary{}, err
	}
	now := s.now()
	var vaultInit bool
	var vaultUnlocked bool
	if s.vault != nil {
		var err error
		vaultInit, err = s.vault.IsInitialized(ctx)
		if err != nil {
			return contracts.StatusSummary{}, pberrors.NewGeneral("failed to inspect secret vault state", err)
		}
		vaultUnlocked = s.vault.IsUnlocked()
	}

	providers, err := s.repo.ListProviders(ctx)
	if err != nil {
		return contracts.StatusSummary{}, pberrors.NewGeneral("failed to query providers", err)
	}
	proxies, err := s.repo.ListProxies(ctx, "")
	if err != nil {
		return contracts.StatusSummary{}, pberrors.NewGeneral("failed to query proxies", err)
	}
	pendingApprovals, err := s.repo.CountPendingApprovals(ctx, now)
	if err != nil {
		return contracts.StatusSummary{}, pberrors.NewGeneral("failed to query pending approvals", err)
	}
	pendingJournal, err := s.journal.ListPendingReconciliation(ctx, "")
	if err != nil {
		return contracts.StatusSummary{}, pberrors.NewGeneral("failed to query operation journal", err)
	}
	activeProfileName := "none"
	if profile, err := s.repo.GetActiveProfile(ctx); err != nil {
		return contracts.StatusSummary{}, pberrors.NewGeneral("failed to query active profile", err)
	} else if profile != nil {
		activeProfileName = profile.Name
	}

	return contracts.StatusSummary{
		DBPath:           dbPath,
		VaultPath:        vaultPath,
		VaultInitialized: vaultInit,
		VaultUnlocked:    vaultUnlocked,
		ActiveProfile:    activeProfileName,
		ProviderCount:    len(providers),
		ProxyCount:       len(proxies),
		PendingApprovals: pendingApprovals,
		PendingJournal:   len(pendingJournal),
	}, nil
}

// ListProviders returns strictly allowlisted provider summaries (no auth_ref or secrets).
func (s *Service) ListProviders(ctx context.Context) ([]contracts.ProviderSummary, error) {
	return s.ListProvidersAs(ctx, "cli:local")
}

// ListProvidersAs returns allowlisted provider summaries enforcing policy under actor.
func (s *Service) ListProvidersAs(ctx context.Context, actor string) ([]contracts.ProviderSummary, error) {
	if err := s.requireReadPolicy(ctx, actor, "proxybridge provider list", "provider.list", ""); err != nil {
		return nil, err
	}
	records, err := s.repo.ListProviders(ctx)
	if err != nil {
		return nil, pberrors.NewGeneral("failed to list providers", err)
	}
	out := make([]contracts.ProviderSummary, 0, len(records))
	for _, r := range records {
		caps := make(map[string]bool, len(r.Capabilities.Supported))
		for k, v := range r.Capabilities.Supported {
			caps[string(k)] = v
		}
		out = append(out, contracts.ProviderSummary{
			ID:           r.ID,
			Kind:         r.Kind,
			DisplayName:  s.sanitizeLabel(r.DisplayName),
			Status:       r.Status,
			Capabilities: caps,
			CreatedAt:    r.CreatedAt,
			UpdatedAt:    r.UpdatedAt,
		})
	}
	return out, nil
}

// ListProxies returns strictly allowlisted proxy summaries (no cred_ref or credentials).
func (s *Service) ListProxies(ctx context.Context, providerID string) ([]contracts.ProxySummary, error) {
	return s.ListProxiesAs(ctx, "cli:local", providerID)
}

// ListProxiesAs returns allowlisted proxy summaries enforcing policy under actor.
func (s *Service) ListProxiesAs(ctx context.Context, actor, providerID string) ([]contracts.ProxySummary, error) {
	if err := s.requireReadPolicy(ctx, actor, "proxybridge proxy list", "proxy.list", providerID); err != nil {
		return nil, err
	}
	records, err := s.repo.ListProxies(ctx, providerID)
	if err != nil {
		return nil, pberrors.NewGeneral("failed to list proxies", err)
	}
	out := make([]contracts.ProxySummary, 0, len(records))
	for _, r := range records {
		out = append(out, contracts.ProxySummary{
			ProxyID:        r.ID,
			ProviderID:     r.ProviderID,
			Track:          string(r.Track),
			ExternalID:     r.ExternalID,
			CorrelationTag: r.CorrelationTag,
			Protocol:       string(r.Protocol),
			LocationCode:   r.LocationCode,
			Label:          s.sanitizeLabel(r.Label),
			Status:         r.Status,
			CreatedAt:      r.CreatedAt,
			UpdatedAt:      r.UpdatedAt,
		})
	}
	return out, nil
}

// AuditAnchor returns the latest chained audit position so an operator can persist it
// outside the database (external anchoring against truncation and full re-chaining).
func (s *Service) AuditAnchor(ctx context.Context, actor string) (contracts.AuditAnchor, error) {
	if err := s.requireReadPolicy(ctx, defaultActor(actor), "proxybridge audit anchor", "audit.anchor", ""); err != nil {
		return contracts.AuditAnchor{}, err
	}
	rows, err := s.audit.Query(ctx, AuditFilter{})
	if err != nil {
		return contracts.AuditAnchor{}, pberrors.NewGeneral("failed to read audit log", err)
	}
	if len(rows) == 0 {
		return contracts.AuditAnchor{Seq: 0, CheckedCount: 0}, nil
	}
	last := rows[len(rows)-1]
	return contracts.AuditAnchor{
		Seq:          last.Seq,
		EntryHash:    last.EntryHash,
		Timestamp:    last.Timestamp,
		CheckedCount: int64(len(rows)),
	}, nil
}

// VerifyAuditChain verifies the SHA-256 hash chain across all audit_log entries.
func (s *Service) VerifyAuditChain(ctx context.Context) (contracts.AuditVerifyResult, error) {
	return s.VerifyAuditChainAs(ctx, "cli:local")
}

// VerifyAuditChainAs verifies the SHA-256 hash chain under explicit actor policy checks.
func (s *Service) VerifyAuditChainAs(ctx context.Context, actor string) (contracts.AuditVerifyResult, error) {
	if err := s.requireReadPolicy(ctx, defaultActor(actor), "proxybridge audit verify", "audit.verify", ""); err != nil {
		return contracts.AuditVerifyResult{}, err
	}
	res, err := s.audit.VerifyChain(ctx)
	if err != nil {
		return contracts.AuditVerifyResult{}, pberrors.NewGeneral("failed to verify audit log chain", err)
	}
	out := contracts.AuditVerifyResult{
		Valid:         res.Valid,
		CheckedCount:  res.CheckedCount,
		LastSeq:       res.LastSeq,
		LastEntryHash: res.LastEntryHash,
		BrokenAtSeq:   res.BrokenAtSeq,
		FailureReason: res.FailureReason,
	}
	if !res.Valid {
		return out, pberrors.NewAuditTampered("audit hash chain verification failed")
	}
	return out, nil
}

type CreateHostedProxyInput struct {
	Actor        string
	Interactive  bool
	ApprovalID   string
	ProviderID   string
	Protocol     provider.Protocol
	LocationCode string
	Label        string
	ClientID     string
	UniqueExit   bool
}

type AddProviderInput struct {
	Actor       string
	Interactive bool
	ApprovalID  string
	Kind        string
	DisplayName string
	Token       []byte
}

type ExecInput struct {
	Actor       string
	Interactive bool
	ApprovalID  string
	ProxyID     string
	CommandName string
	Args        []string
	Stdout      io.Writer
	Stderr      io.Writer
}

// AddProvider validates credentials with the provider adapter, stores the auth token
// strictly inside SecretVault (never SQLite), and registers the provider record.
func (s *Service) AddProvider(ctx context.Context, in AddProviderInput) (contracts.ProviderSummary, *contracts.PendingApproval, error) {
	defer func() {
		for i := range in.Token {
			in.Token[i] = 0
		}
	}()

	kind := strings.TrimSpace(strings.ToLower(in.Kind))
	if kind == "" {
		return contracts.ProviderSummary{}, nil, pberrors.NewValidation("provider kind is required", nil)
	}
	adapter, ok := s.providers[kind]
	if !ok {
		return contracts.ProviderSummary{}, nil, pberrors.NewUnsupported("unknown or unsupported provider kind", provider.ErrUnsupported)
	}
	displayName := s.sanitizeLabel(in.DisplayName)
	if displayName == "" {
		displayName = kind
	}
	caps := adapter.Capabilities()
	requiresAuth := caps.Has(provider.CapOperatorAuth)
	if requiresAuth && len(in.Token) == 0 {
		return contracts.ProviderSummary{}, nil, pberrors.NewValidation("provider token cannot be empty", nil)
	}

	paramsHash := ComputeParamsHash("provider.add", contracts.ScopeWrite, kind, map[string]string{
		"kind":         kind,
		"display_name": displayName,
	})
	if in.ApprovalID != "" && requiresAuth && (s.vault == nil || !s.vault.IsUnlocked()) {
		return contracts.ProviderSummary{}, nil, pberrors.NewVaultLocked("secret vault is locked")
	}
	pending, err := s.enforceWriteOrDestructivePolicy(ctx, PolicyRequest{
		Actor:       defaultActor(in.Actor),
		Command:     "proxybridge provider add",
		Action:      "provider.add",
		Scope:       contracts.ScopeWrite,
		TargetID:    kind,
		ParamsHash:  paramsHash,
		ApprovalID:  in.ApprovalID,
		Interactive: in.Interactive,
	})
	if err != nil {
		return contracts.ProviderSummary{}, pending, err
	}

	if requiresAuth && (s.vault == nil || !s.vault.IsUnlocked()) {
		return contracts.ProviderSummary{}, nil, pberrors.NewVaultLocked("secret vault is locked")
	}

	provID := newRandomID("prv")
	authRef := fmt.Sprintf("provider/%s/none", provID)

	var tokenCopy []byte
	var auth provider.AuthMaterial
	if requiresAuth {
		authRef = fmt.Sprintf("provider/%s/auth", provID)
		tokenCopy = append([]byte(nil), in.Token...)
		auth = provider.AuthMaterial{
			Track:  provider.TrackOperatorAPI,
			Secret: tokenCopy,
		}
		defer auth.Zero()
	}

	if _, err := adapter.ValidateCredentials(ctx, auth); err != nil {
		errCode, safeMsg := classifyProviderError(err)
		s.recordAudit(ctx, defaultActor(in.Actor), "proxybridge provider add", contracts.ScopeWrite, "provider.add", kind, in.ApprovalID, "error", map[string]string{
			"error_code": errCode,
		})
		return contracts.ProviderSummary{}, nil, pberrors.NewProviderNetwork(errCode, safeMsg, "", false, err)
	}

	if dc, ok := adapter.(provider.DynamicCapable); ok {
		if liveCaps, capErr := dc.ResolveCapabilities(ctx, auth); capErr == nil {
			caps = liveCaps
		}
	}

	if requiresAuth {
		if err := s.vault.Set(ctx, authRef, tokenCopy); err != nil {
			return contracts.ProviderSummary{}, nil, pberrors.NewGeneral("failed to store provider token in vault", err)
		}
	}

	now := s.now()
	rec := ProviderRecord{
		ID:           provID,
		Kind:         kind,
		DisplayName:  displayName,
		AuthRef:      authRef,
		Capabilities: caps,
		Status:       "active",
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := s.repo.SaveProvider(ctx, rec); err != nil {
		_ = s.vault.Delete(ctx, authRef)
		return contracts.ProviderSummary{}, nil, pberrors.NewGeneral("failed to persist provider record", err)
	}

	if auditErr := s.recordAuditStrict(ctx, defaultActor(in.Actor), "proxybridge provider add", contracts.ScopeWrite, "provider.add", provID, in.ApprovalID, "success", map[string]string{
		"kind": kind,
	}); auditErr != nil {
		return contracts.ProviderSummary{}, nil, auditErr
	}

	capMap := make(map[string]bool, len(caps.Supported))
	for k, v := range caps.Supported {
		capMap[string(k)] = v
	}
	return contracts.ProviderSummary{
		ID:           rec.ID,
		Kind:         rec.Kind,
		DisplayName:  rec.DisplayName,
		Status:       rec.Status,
		Capabilities: capMap,
		CreatedAt:    now,
		UpdatedAt:    now,
	}, nil, nil
}

// ProviderStatus checks live account/plan status and capabilities for providerID.
func (s *Service) ProviderStatus(ctx context.Context, providerID string) (contracts.ProviderStatusSummary, error) {
	return s.ProviderStatusAs(ctx, "cli:local", providerID)
}

// ProviderStatusAs checks live account/plan status under explicit actor attribution.
func (s *Service) ProviderStatusAs(ctx context.Context, actor, providerID string) (contracts.ProviderStatusSummary, error) {
	if strings.TrimSpace(providerID) == "" {
		return contracts.ProviderStatusSummary{}, pberrors.NewValidation("provider_id is required", nil)
	}
	if err := s.requireReadPolicy(ctx, actor, "proxybridge provider status", "provider.status", providerID); err != nil {
		return contracts.ProviderStatusSummary{}, err
	}
	provRec, err := s.repo.GetProvider(ctx, providerID)
	if err != nil {
		return contracts.ProviderStatusSummary{}, pberrors.NewGeneral("failed to load provider", err)
	}
	if provRec == nil {
		return contracts.ProviderStatusSummary{}, pberrors.NewNotFound("provider not found")
	}
	adapter, ok := s.providers[provRec.Kind]
	if !ok {
		return contracts.ProviderStatusSummary{}, pberrors.NewUnsupported("provider adapter not registered", provider.ErrUnsupported)
	}
	caps := adapter.Capabilities()
	var authSecret []byte
	if caps.Has(provider.CapOperatorAuth) {
		if s.vault == nil || !s.vault.IsUnlocked() {
			return contracts.ProviderStatusSummary{}, pberrors.NewVaultLocked("secret vault is locked")
		}
		var gErr error
		authSecret, gErr = s.vault.Get(ctx, provRec.AuthRef)
		if gErr != nil {
			return contracts.ProviderStatusSummary{}, pberrors.NewGeneral("failed to load provider credentials from vault", gErr)
		}
	}
	auth := provider.AuthMaterial{
		Track:  provider.TrackOperatorAPI,
		Secret: authSecret,
	}
	defer auth.Zero()

	accStatus, err := adapter.ValidateCredentials(ctx, auth)
	if err != nil {
		errCode, safeMsg := classifyProviderError(err)
		return contracts.ProviderStatusSummary{}, pberrors.NewProviderNetwork(errCode, safeMsg, "", false, err)
	}

	caps = adapter.Capabilities()
	provRec.Capabilities = caps
	provRec.UpdatedAt = s.now()
	_ = s.repo.SaveProvider(ctx, *provRec)

	capMap := make(map[string]bool, len(caps.Supported))
	for k, v := range caps.Supported {
		capMap[string(k)] = v
	}
	return contracts.ProviderStatusSummary{
		ID:                  provRec.ID,
		Kind:                provRec.Kind,
		DisplayName:         s.sanitizeLabel(provRec.DisplayName),
		Status:              provRec.Status,
		PlanLabel:           s.sanitizeLabel(accStatus.PlanLabel),
		Pro:                 accStatus.Pro,
		ProFeaturesEnforced: accStatus.ProFeaturesEnforced,
		Capabilities:        capMap,
		RemoteClientCount:   accStatus.RemoteClientCount,
		APIKeyCount:         accStatus.APIKeyCount,
		CheckedAt:           accStatus.VerifiedAt,
	}, nil
}

// CreateHostedProxy executes capability preflight -> policy/approval gate ->
// crash-recovery journal reconciliation -> intent->sent->confirmed journal -> reconciliation on ambiguous errors.
func (s *Service) CreateHostedProxy(ctx context.Context, in CreateHostedProxyInput) (contracts.ProxySummary, *contracts.PendingApproval, error) {
	if in.ProviderID == "" {
		return contracts.ProxySummary{}, nil, pberrors.NewValidation("provider_id is required", nil)
	}
	if !in.Protocol.Valid() {
		return contracts.ProxySummary{}, nil, pberrors.NewValidation("invalid protocol", nil)
	}
	cleanLocation, locErr := s.sanitizeLocation(in.LocationCode)
	if locErr != nil {
		return contracts.ProxySummary{}, nil, pberrors.NewValidation("invalid location_code format", locErr)
	}
	in.LocationCode = cleanLocation

	provRec, err := s.repo.GetProvider(ctx, in.ProviderID)
	if err != nil {
		return contracts.ProxySummary{}, nil, pberrors.NewGeneral("failed to load provider", err)
	}
	if provRec == nil {
		return contracts.ProxySummary{}, nil, pberrors.NewNotFound("provider not found")
	}

	adapter, ok := s.providers[provRec.Kind]
	if !ok {
		return contracts.ProxySummary{}, nil, pberrors.NewUnsupported("provider adapter not registered", provider.ErrUnsupported)
	}

	caps := adapter.Capabilities()
	if !caps.HasTrack(provider.TrackHostedProxy) || !caps.Has(provider.CapHostedProxyCreate) {
		return contracts.ProxySummary{}, nil, pberrors.NewUnsupported("provider does not support hosted proxy creation", provider.ErrUnsupported)
	}

	var authSecret []byte
	if caps.Has(provider.CapOperatorAuth) {
		if s.vault == nil || !s.vault.IsUnlocked() {
			return contracts.ProxySummary{}, nil, pberrors.NewVaultLocked("secret vault is locked")
		}
		var gErr error
		authSecret, gErr = s.vault.Get(ctx, provRec.AuthRef)
		if gErr != nil {
			return contracts.ProxySummary{}, nil, pberrors.NewGeneral("failed to load provider credentials from vault", gErr)
		}
	} else if in.ApprovalID != "" && (s.vault == nil || !s.vault.IsUnlocked()) {
		return contracts.ProxySummary{}, nil, pberrors.NewVaultLocked("secret vault is locked")
	}
	auth := provider.AuthMaterial{
		Track:  provider.TrackHostedProxy,
		Secret: authSecret,
	}
	defer auth.Zero()

	if dc, ok := adapter.(provider.DynamicCapable); ok {
		liveCaps, capErr := dc.ResolveCapabilities(ctx, auth)
		if capErr != nil {
			errCode, safeMsg := classifyProviderError(capErr)
			return contracts.ProxySummary{}, nil, pberrors.NewProviderNetwork(errCode, safeMsg, "", false, capErr)
		}
		caps = liveCaps
	}
	if !protocolSupported(caps, in.Protocol) {
		return contracts.ProxySummary{}, nil, pberrors.NewUnsupported("requested protocol is not supported by provider", provider.ErrUnsupported)
	}
	if in.UniqueExit && !caps.Has(provider.CapHostedProxyUniqueExit) {
		return contracts.ProxySummary{}, nil, pberrors.NewUnsupported("unique_exit feature is not supported by provider plan", provider.ErrUnsupported)
	}

	paramsHash := ComputeParamsHash("proxy.create", contracts.ScopeWrite, in.ProviderID, map[string]string{
		"provider_id":   in.ProviderID,
		"protocol":      string(in.Protocol),
		"location_code": in.LocationCode,
		"label":         in.Label,
		"client_id":     in.ClientID,
		"unique_exit":   fmt.Sprintf("%t", in.UniqueExit),
	})

	pending, err := s.enforceWriteOrDestructivePolicy(ctx, PolicyRequest{
		Actor:       defaultActor(in.Actor),
		Command:     "proxybridge proxy create",
		Action:      "proxy.create",
		Scope:       contracts.ScopeWrite,
		TargetID:    in.ProviderID,
		ParamsHash:  paramsHash,
		ApprovalID:  in.ApprovalID,
		Interactive: in.Interactive,
	})
	if err != nil {
		return contracts.ProxySummary{}, pending, err
	}

	// Reconcile any stuck intent/sent operations for this provider before issuing a new creation.
	if adopted, recErr := s.reconcileBeforeCreate(ctx, defaultActor(in.Actor), provRec, adapter, caps, auth, paramsHash); recErr != nil {
		return contracts.ProxySummary{}, nil, recErr
	} else if adopted != nil {
		return *adopted, nil, nil
	}

	now := s.now()
	proxyID := newRandomID("px")
	corrTag := newRandomID("pb")
	journalID := newRandomID("jr")

	if _, err := s.journal.BeginIntent(ctx, JournalIntentInput{
		ID:             journalID,
		CorrelationTag: corrTag,
		ProviderID:     provRec.ID,
		Operation:      "hosted_proxy.create",
		ResourceKind:   "hosted_proxy",
		ParamsHash:     paramsHash,
	}); err != nil {
		return contracts.ProxySummary{}, nil, pberrors.NewGeneral("failed to record operation intent", err)
	}

	if err := s.repo.SaveProxy(ctx, ProxyRecord{
		ID:             proxyID,
		ProviderID:     provRec.ID,
		Track:          provider.TrackHostedProxy,
		CorrelationTag: corrTag,
		Protocol:       in.Protocol,
		LocationCode:   in.LocationCode,
		Label:          s.sanitizeLabel(in.Label),
		Status:         "provisioning",
		MetadataJSON:   "{}",
		CreatedAt:      now,
		UpdatedAt:      now,
	}); err != nil {
		_ = s.journal.MarkFailed(ctx, journalID, pberrors.CodeGeneralError, "failed to save provisioning proxy")
		return contracts.ProxySummary{}, nil, pberrors.NewGeneral("failed to save provisioning proxy", err)
	}

	if err := s.journal.MarkSent(ctx, journalID); err != nil {
		return contracts.ProxySummary{}, nil, pberrors.NewGeneral("failed to mark journal sent", err)
	}

	remote, createErr := adapter.CreateHostedProxy(ctx, auth, provider.HostedProxySpec{
		CorrelationTag: corrTag,
		Protocol:       in.Protocol,
		LocationCode:   in.LocationCode,
		Label:          in.Label,
		ClientID:       in.ClientID,
		UniqueExit:     in.UniqueExit,
	})

	reconciled := false
	reconcileUncertain := false
	if createErr != nil {
		if errors.Is(createErr, provider.ErrUnsupported) {
			_ = s.journal.MarkFailed(ctx, journalID, pberrors.CodeUnsupported, "unsupported operation")
			_ = s.repo.UpdateProxyStatus(ctx, proxyID, "error", "", "")
			return contracts.ProxySummary{}, nil, pberrors.NewUnsupported("operation unsupported by provider", createErr)
		}

		// Never auto-retry creation on timeouts, network errors, or HTTP 200-with-error.
		// Reconcile via ListHostedProxies by correlation_tag first.
		if caps.Has(provider.CapCorrelationTagMatch) && caps.Has(provider.CapHostedProxyList) {
			found, recErr := s.reconcileHostedProxy(ctx, adapter, auth, corrTag)
			if recErr == nil && found != nil {
				remote = *found
				reconciled = true
				createErr = nil
			} else if recErr != nil {
				reconcileUncertain = true
			}
		} else {
			reconcileUncertain = true
		}
	}

	if createErr != nil {
		errCode, safeMsg := classifyProviderError(createErr)
		if reconcileUncertain {
			// Keep journal in 'sent' state and mark proxy 'drifted' so subsequent reconciliation
			// can adopt or abort cleanly without risking duplicate remote creation.
			_ = s.repo.UpdateProxyStatus(ctx, proxyID, "drifted", "", "")
		} else {
			_ = s.journal.MarkFailed(ctx, journalID, errCode, safeMsg)
			_ = s.repo.UpdateProxyStatus(ctx, proxyID, "error", "", "")
		}
		s.recordAudit(ctx, defaultActor(in.Actor), "proxybridge proxy create", contracts.ScopeWrite, "proxy.create", proxyID, in.ApprovalID, "error", map[string]string{
			"correlation_tag": corrTag,
			"error_code":      errCode,
			"uncertain":       fmt.Sprintf("%t", reconcileUncertain),
		})
		return contracts.ProxySummary{}, nil, pberrors.NewProviderNetwork(errCode, safeMsg, corrTag, false, createErr)
	}

	extID, idErr := s.sanitizeExtID(remote.ExternalID)
	if idErr != nil {
		_ = s.journal.MarkFailed(ctx, journalID, pberrors.CodeProviderAppError, "provider returned invalid external_id")
		_ = s.repo.UpdateProxyStatus(ctx, proxyID, "error", "", "")
		return contracts.ProxySummary{}, nil, pberrors.NewProviderNetwork(pberrors.CodeProviderAppError, "provider returned invalid resource identifier", corrTag, false, idErr)
	}

	locCode, locErr := s.sanitizeLocation(remote.LocationCode)
	if locErr != nil {
		locCode = in.LocationCode
	}
	cleanLabel := s.sanitizeLabel(remote.Label)

	var credRef string
	if resolved, resErr := adapter.ResolveProxyCredential(ctx, auth, extID, provider.TrackHostedProxy); resErr == nil {
		if s.vault == nil || !s.vault.IsUnlocked() {
			_ = s.repo.UpdateProxyStatus(ctx, proxyID, "drifted", extID, "")
			return contracts.ProxySummary{}, nil, pberrors.NewVaultLocked("secret vault is locked")
		}
		credRef = fmt.Sprintf("proxy/%s/cred", proxyID)
		credBytes, mErr := json.Marshal(resolved)
		resolved.Zero()
		if mErr == nil {
			err = s.vault.Set(ctx, credRef, credBytes)
			for i := range credBytes {
				credBytes[i] = 0
			}
			if err != nil {
				_ = s.repo.UpdateProxyStatus(ctx, proxyID, "drifted", extID, "")
				return contracts.ProxySummary{}, nil, pberrors.NewGeneral("failed to store proxy credential in vault", err)
			}
		}
	}

	if err := s.repo.UpdateProxyStatus(ctx, proxyID, "active", extID, credRef); err != nil {
		if credRef != "" && s.vault != nil {
			_ = s.vault.Delete(ctx, credRef)
		}
		return contracts.ProxySummary{}, nil, pberrors.NewGeneral("failed to update proxy status", err)
	}
	if err := s.journal.MarkConfirmed(ctx, journalID, extID, reconciled); err != nil {
		return contracts.ProxySummary{}, nil, pberrors.NewGeneral("failed to confirm operation journal", err)
	}

	if auditErr := s.recordAuditStrict(ctx, defaultActor(in.Actor), "proxybridge proxy create", contracts.ScopeWrite, "proxy.create", proxyID, in.ApprovalID, "success", map[string]string{
		"correlation_tag": corrTag,
		"reconciled":      fmt.Sprintf("%t", reconciled),
		"protocol":        string(in.Protocol),
	}); auditErr != nil {
		return contracts.ProxySummary{}, nil, auditErr
	}

	return contracts.ProxySummary{
		ProxyID:        proxyID,
		ProviderID:     provRec.ID,
		Track:          string(provider.TrackHostedProxy),
		ExternalID:     extID,
		CorrelationTag: corrTag,
		Protocol:       string(in.Protocol),
		LocationCode:   locCode,
		Label:          cleanLabel,
		Status:         "active",
		CreatedAt:      now,
		UpdatedAt:      s.now(),
	}, nil, nil
}

type DeleteHostedProxyInput struct {
	Actor       string
	Interactive bool
	ApprovalID  string
	ProxyID     string
}

// DeleteHostedProxy enforces ScopeDestructive out-of-band approval + params_hash validation.
func (s *Service) DeleteHostedProxy(ctx context.Context, in DeleteHostedProxyInput) (*contracts.PendingApproval, error) {
	if in.ProxyID == "" {
		return nil, pberrors.NewValidation("proxy_id is required", nil)
	}
	px, err := s.repo.GetProxy(ctx, in.ProxyID)
	if err != nil {
		return nil, pberrors.NewGeneral("failed to query proxy", err)
	}
	if px == nil {
		return nil, pberrors.NewNotFound("proxy not found")
	}
	if px.Status == "deleted" && in.ApprovalID == "" {
		return nil, pberrors.NewValidation("proxy is already deleted", nil)
	}

	provRec, err := s.repo.GetProvider(ctx, px.ProviderID)
	if err != nil || provRec == nil {
		return nil, pberrors.NewGeneral("failed to load proxy provider", err)
	}
	adapter, ok := s.providers[provRec.Kind]
	if !ok {
		return nil, pberrors.NewUnsupported("provider adapter not registered", provider.ErrUnsupported)
	}
	if !adapter.Capabilities().Has(provider.CapHostedProxyDelete) {
		return nil, pberrors.NewUnsupported("provider does not support hosted proxy deletion", provider.ErrUnsupported)
	}
	if in.ApprovalID != "" && adapter.Capabilities().Has(provider.CapOperatorAuth) && (s.vault == nil || !s.vault.IsUnlocked()) {
		return nil, pberrors.NewVaultLocked("secret vault is locked")
	}

	paramsHash := ComputeParamsHash("proxy.delete", contracts.ScopeDestructive, in.ProxyID, map[string]string{
		"proxy_id": in.ProxyID,
	})

	pending, err := s.enforceWriteOrDestructivePolicy(ctx, PolicyRequest{
		Actor:       defaultActor(in.Actor),
		Command:     "proxybridge proxy delete",
		Action:      "proxy.delete",
		Scope:       contracts.ScopeDestructive,
		TargetID:    in.ProxyID,
		ParamsHash:  paramsHash,
		ApprovalID:  in.ApprovalID,
		Interactive: in.Interactive,
	})
	if err != nil {
		return pending, err
	}
	if px.Status == "deleted" {
		return nil, pberrors.NewValidation("proxy is already deleted", nil)
	}

	var authSecret []byte
	if adapter.Capabilities().Has(provider.CapOperatorAuth) {
		if s.vault == nil || !s.vault.IsUnlocked() {
			return nil, pberrors.NewVaultLocked("secret vault is locked")
		}
		var gErr error
		authSecret, gErr = s.vault.Get(ctx, provRec.AuthRef)
		if gErr != nil {
			return nil, pberrors.NewGeneral("failed to load provider credentials from vault", gErr)
		}
	}
	auth := provider.AuthMaterial{
		Track:  px.Track,
		Secret: authSecret,
	}
	defer auth.Zero()

	if px.ExternalID != "" {
		if err := adapter.DeleteHostedProxy(ctx, auth, px.ExternalID); err != nil {
			if errors.Is(err, provider.ErrUnsupported) {
				return nil, pberrors.NewUnsupported("operation unsupported by provider", err)
			}
			errCode, safeMsg := classifyProviderError(err)
			s.recordAudit(ctx, defaultActor(in.Actor), "proxybridge proxy delete", contracts.ScopeDestructive, "proxy.delete", px.ID, in.ApprovalID, "error", map[string]string{
				"error_code": errCode,
			})
			return nil, pberrors.NewProviderNetwork(errCode, safeMsg, px.CorrelationTag, false, err)
		}
	}

	if px.CredRef != "" {
		_ = s.vault.Delete(ctx, px.CredRef)
	}
	if err := s.repo.UpdateProxyStatus(ctx, px.ID, "deleted", px.ExternalID, ""); err != nil {
		return nil, pberrors.NewGeneral("failed to update proxy deleted status", err)
	}

	if auditErr := s.recordAuditStrict(ctx, defaultActor(in.Actor), "proxybridge proxy delete", contracts.ScopeDestructive, "proxy.delete", px.ID, in.ApprovalID, "success", map[string]string{
		"status": "deleted",
	}); auditErr != nil {
		return nil, auditErr
	}
	return nil, nil
}

// TestProxy resolves upstream proxy credentials strictly in memory from SecretVault,
// verifies connectivity + exit IP through tester, records diagnostics_runs + audit_log,
// and returns allowlisted telemetry.
func (s *Service) TestProxy(ctx context.Context, proxyID, checkURL string, tester ProxyTester) (contracts.ProxyTestResult, error) {
	return s.TestProxyAs(ctx, "cli:local", proxyID, checkURL, tester)
}

// TestProxyAs runs TestProxy with explicit actor attribution in policy & audit_log.
func (s *Service) TestProxyAs(ctx context.Context, actor, proxyID, checkURL string, tester ProxyTester) (contracts.ProxyTestResult, error) {
	if strings.TrimSpace(proxyID) == "" {
		return contracts.ProxyTestResult{}, pberrors.NewValidation("proxy_id is required", nil)
	}
	if tester == nil {
		return contracts.ProxyTestResult{}, pberrors.NewGeneral("proxy tester not configured", nil)
	}
	actor = defaultActor(actor)
	if err := s.requireReadPolicy(ctx, actor, "proxybridge proxy test", "proxy.test", proxyID); err != nil {
		return contracts.ProxyTestResult{}, err
	}

	cred, px, err := s.loadProxyCredential(ctx, proxyID)
	if err != nil {
		return contracts.ProxyTestResult{}, err
	}
	defer cred.Zero()
	if err := s.ensureProxyBrokerSupported(ctx, px); err != nil {
		return contracts.ProxyTestResult{}, err
	}
	tester = s.applyProfileTesterCIDRs(ctx, tester)

	report, err := tester.TestConnectivity(ctx, cred, checkURL)
	checkedAt := report.CheckedAt
	if checkedAt.IsZero() {
		checkedAt = s.now()
	}
	if err != nil {
		errCode, safeMsg := classifyProviderError(err)
		_ = s.repo.SaveDiagnosticsRun(ctx, DiagnosticsRunRecord{
			ID:           newRandomID("diag"),
			ProxyID:      px.ID,
			Mode:         "proxy",
			Status:       "unreachable",
			LatencyAvgMS: report.LatencyMS,
			SuccessRate:  0.0,
			ErrorSummary: safeMsg,
			CreatedAt:    checkedAt,
		})
		s.recordAudit(ctx, actor, "proxybridge proxy test", contracts.ScopeRead, "proxy.test", proxyID, "", "error", map[string]string{
			"error_code": errCode,
		})
		return contracts.ProxyTestResult{
			ProxyID:   px.ID,
			Protocol:  string(px.Protocol),
			Reachable: false,
			LatencyMS: report.LatencyMS,
			CheckedAt: checkedAt,
		}, err
	}

	_ = s.repo.SaveDiagnosticsRun(ctx, DiagnosticsRunRecord{
		ID:           newRandomID("diag"),
		ProxyID:      px.ID,
		Mode:         "proxy",
		Status:       "healthy",
		LatencyAvgMS: report.LatencyMS,
		SuccessRate:  1.0,
		ExitIP:       report.ExitIP,
		CreatedAt:    checkedAt,
	})
	s.recordAudit(ctx, actor, "proxybridge proxy test", contracts.ScopeRead, "proxy.test", proxyID, "", "success", map[string]string{
		"reachable": "true",
		"exit_ip":   report.ExitIP,
	})
	return contracts.ProxyTestResult{
		ProxyID:   px.ID,
		Protocol:  string(px.Protocol),
		Reachable: report.Reachable,
		LatencyMS: report.LatencyMS,
		ExitIP:    report.ExitIP,
		CheckedAt: checkedAt,
	}, nil
}

type RunDiagnosticsInput struct {
	Actor   string
	Command string
	ProxyID string
	Config  DiagnosticsConfig
}

// RunDiagnostics runs direct or proxied network diagnostics, records history in
// diagnostics_runs + audit_log, and returns an error when status == "unreachable".
func (s *Service) RunDiagnostics(ctx context.Context, in RunDiagnosticsInput, runner DiagnosticsRunner) (contracts.DiagnosticsReport, error) {
	if runner == nil {
		return contracts.DiagnosticsReport{}, pberrors.NewGeneral("diagnostics runner not configured", nil)
	}
	actor := defaultActor(in.Actor)
	cmdName := in.Command
	if strings.TrimSpace(cmdName) == "" {
		cmdName = "proxybridge diag"
	}
	targetRef := in.ProxyID
	if targetRef == "" {
		targetRef = "direct"
	}

	if err := s.requireReadPolicy(ctx, actor, cmdName, "diag.run", targetRef); err != nil {
		return contracts.DiagnosticsReport{}, err
	}

	var credPtr *provider.ResolvedCredential
	if strings.TrimSpace(in.ProxyID) != "" {
		cred, px, err := s.loadProxyCredential(ctx, in.ProxyID)
		if err != nil {
			return contracts.DiagnosticsReport{}, err
		}
		defer cred.Zero()
		if err := s.ensureProxyBrokerSupported(ctx, px); err != nil {
			return contracts.DiagnosticsReport{}, err
		}
		credPtr = &cred
	}

	cfg := in.Config
	if strings.TrimSpace(cfg.RunID) == "" {
		cfg.RunID = newRandomID("diag")
	}
	cfg.ProxyID = in.ProxyID
	runner = s.applyProfileDiagCIDRs(ctx, runner)

	report, err := runner.Run(ctx, credPtr, cfg)
	if err != nil {
		errCode, _ := classifyProviderError(err)
		s.recordAudit(ctx, actor, cmdName, contracts.ScopeRead, "diag.run", targetRef, "", "error", map[string]string{
			"error_code": errCode,
		})
		return report, err
	}

	if s.sanitizer != nil && report.ErrorSummary != "" {
		report.ErrorSummary = s.sanitizer.SanitizeErrorMessage(report.ErrorSummary)
	}
	if err := s.repo.SaveDiagnosticsRun(ctx, DiagnosticsRunRecord{
		ID:           report.RunID,
		ProxyID:      in.ProxyID,
		Mode:         report.Mode,
		Status:       report.Status,
		LatencyAvgMS: report.AvgMS,
		SuccessRate:  report.SuccessRate,
		ExitIP:       report.ExitIP,
		ErrorSummary: report.ErrorSummary,
		CreatedAt:    report.CheckedAt,
	}); err != nil {
		return report, pberrors.NewGeneral("failed to save diagnostics history", err)
	}

	outcome := "success"
	if report.Status == "unreachable" {
		outcome = "error"
	}
	s.recordAudit(ctx, actor, cmdName, contracts.ScopeRead, "diag.run", targetRef, "", outcome, map[string]string{
		"mode":         report.Mode,
		"status":       report.Status,
		"success_rate": fmt.Sprintf("%.2f", report.SuccessRate),
		"exit_ip":      report.ExitIP,
	})

	if report.Status == "unreachable" {
		msg := report.ErrorSummary
		if msg == "" {
			msg = "diagnostic target unreachable"
		}
		return report, pberrors.NewProviderNetwork(pberrors.CodeProviderNetwork, msg, "", false, nil)
	}
	return report, nil
}

// DiagnosticsHistory retrieves allowlisted historical runs from diagnostics_runs.
func (s *Service) DiagnosticsHistory(ctx context.Context, actor, proxyID string, limit int) ([]contracts.DiagnosticsHistoryItem, error) {
	if err := s.requireReadPolicy(ctx, defaultActor(actor), "proxybridge diag history", "diag.history", proxyID); err != nil {
		return nil, err
	}
	records, err := s.repo.ListDiagnosticsRuns(ctx, proxyID, limit)
	if err != nil {
		return nil, pberrors.NewGeneral("failed to query diagnostics history", err)
	}
	out := make([]contracts.DiagnosticsHistoryItem, 0, len(records))
	for _, r := range records {
		out = append(out, contracts.DiagnosticsHistoryItem{
			ID:           r.ID,
			ProxyID:      r.ProxyID,
			Mode:         r.Mode,
			Status:       r.Status,
			LatencyAvgMS: r.LatencyAvgMS,
			SuccessRate:  r.SuccessRate,
			ExitIP:       r.ExitIP,
			ErrorSummary: s.sanitizeLabel(r.ErrorSummary),
			CreatedAt:    r.CreatedAt,
		})
	}
	return out, nil
}

// ExecWithProxy enforces policy/approval for proxy.exec and runs CommandName via
// an ephemeral authenticated 127.0.0.1 forwarder without leaking upstream credentials.
func (s *Service) ExecWithProxy(ctx context.Context, in ExecInput, broker ProxyBroker) (int, *contracts.PendingApproval, error) {
	if strings.TrimSpace(in.ProxyID) == "" {
		return int(contracts.ExitUsageValidation), nil, pberrors.NewValidation("proxy_id is required", nil)
	}
	if strings.TrimSpace(in.CommandName) == "" {
		return int(contracts.ExitUsageValidation), nil, pberrors.NewValidation("command to execute is required", nil)
	}
	if broker == nil {
		return int(contracts.ExitGeneralError), nil, pberrors.NewGeneral("proxy broker not configured", nil)
	}
	if in.ApprovalID != "" && (s.vault == nil || !s.vault.IsUnlocked()) {
		return int(contracts.ExitGeneralError), nil, pberrors.NewVaultLocked("secret vault is locked")
	}

	argsJSON, _ := json.Marshal(in.Args)
	paramsHash := ComputeParamsHash("proxy.exec", contracts.ScopeWrite, in.ProxyID, map[string]string{
		"proxy_id": in.ProxyID,
		"command":  in.CommandName,
		"args":     string(argsJSON),
	})

	pending, err := s.enforceWriteOrDestructivePolicy(ctx, PolicyRequest{
		Actor:       defaultActor(in.Actor),
		Command:     "proxybridge exec",
		Action:      "proxy.exec",
		Scope:       contracts.ScopeWrite,
		TargetID:    in.ProxyID,
		ParamsHash:  paramsHash,
		ApprovalID:  in.ApprovalID,
		Interactive: in.Interactive,
	})
	if err != nil {
		return int(pberrors.ExitCodeOf(err)), pending, err
	}

	cred, px, err := s.loadProxyCredential(ctx, in.ProxyID)
	if err != nil {
		return int(pberrors.ExitCodeOf(err)), nil, err
	}
	defer cred.Zero()
	if err := s.ensureProxyBrokerSupported(ctx, px); err != nil {
		return int(pberrors.ExitCodeOf(err)), nil, err
	}
	broker = s.applyProfileBrokerCIDRs(ctx, broker)

	childCode, runErr := broker.ExecWithProxy(ctx, cred, in.CommandName, in.Args, in.Stdout, in.Stderr)
	if runErr != nil {
		if auditErr := s.recordAuditStrict(ctx, defaultActor(in.Actor), "proxybridge exec", contracts.ScopeWrite, "proxy.exec", in.ProxyID, in.ApprovalID, "error", map[string]string{
			"command": in.CommandName,
		}); auditErr != nil {
			return int(pberrors.ExitCodeOf(auditErr)), nil, auditErr
		}
		return int(pberrors.ExitCodeOf(runErr)), nil, runErr
	}

	if auditErr := s.recordAuditStrict(ctx, defaultActor(in.Actor), "proxybridge exec", contracts.ScopeWrite, "proxy.exec", in.ProxyID, in.ApprovalID, "success", map[string]string{
		"command":         in.CommandName,
		"child_exit_code": fmt.Sprintf("%d", childCode),
	}); auditErr != nil {
		return childCode, nil, auditErr
	}
	return childCode, nil, nil
}

type OpenBrokerSessionInput struct {
	Actor       string
	Interactive bool
	ApprovalID  string
	ProxyID     string
	TTLSeconds  int
}

// OpenBrokerSession enforces ScopeWrite + out-of-band approval and starts an ephemeral
// authenticated 127.0.0.1 forwarder session returning ONLY local session details.
func (s *Service) OpenBrokerSession(ctx context.Context, in OpenBrokerSessionInput, mgr SessionBroker) (contracts.BrokerSessionInfo, *contracts.PendingApproval, error) {
	if strings.TrimSpace(in.ProxyID) == "" {
		return contracts.BrokerSessionInfo{}, nil, pberrors.NewValidation("proxy_id is required", nil)
	}
	if mgr == nil {
		return contracts.BrokerSessionInfo{}, nil, pberrors.NewGeneral("session broker not configured", nil)
	}
	if in.TTLSeconds < 0 || in.TTLSeconds > 1800 {
		return contracts.BrokerSessionInfo{}, nil, pberrors.NewValidation("ttl_seconds must be between 1 and 1800", nil)
	}
	if in.ApprovalID != "" && (s.vault == nil || !s.vault.IsUnlocked()) {
		return contracts.BrokerSessionInfo{}, nil, pberrors.NewVaultLocked("secret vault is locked")
	}

	px, err := s.repo.GetProxy(ctx, in.ProxyID)
	if err != nil {
		return contracts.BrokerSessionInfo{}, nil, pberrors.NewGeneral("failed to query proxy", err)
	}
	if px == nil {
		return contracts.BrokerSessionInfo{}, nil, pberrors.NewNotFound("proxy not found")
	}
	if px.Status == "deleted" {
		return contracts.BrokerSessionInfo{}, nil, pberrors.NewValidation("proxy is deleted", nil)
	}
	if err := s.ensureProxyBrokerSupported(ctx, px); err != nil {
		return contracts.BrokerSessionInfo{}, nil, err
	}

	ttlSec := in.TTLSeconds
	if ttlSec == 0 {
		ttlSec = 300
	}
	paramsHash := ComputeParamsHash("broker.session_open", contracts.ScopeWrite, in.ProxyID, map[string]string{
		"proxy_id":    in.ProxyID,
		"ttl_seconds": fmt.Sprintf("%d", ttlSec),
	})

	pending, err := s.enforceWriteOrDestructivePolicy(ctx, PolicyRequest{
		Actor:       defaultActor(in.Actor),
		Command:     "proxybridge mcp serve",
		Action:      "broker.session_open",
		Scope:       contracts.ScopeWrite,
		TargetID:    in.ProxyID,
		ParamsHash:  paramsHash,
		ApprovalID:  in.ApprovalID,
		Interactive: in.Interactive,
	})
	if err != nil {
		return contracts.BrokerSessionInfo{}, pending, err
	}

	cred, _, err := s.loadProxyCredential(ctx, in.ProxyID)
	if err != nil {
		return contracts.BrokerSessionInfo{}, nil, err
	}
	defer cred.Zero()
	s.applyProfileSessionCIDRs(ctx, mgr)

	info, err := mgr.OpenSession(ctx, in.ProxyID, defaultActor(in.Actor), cred, time.Duration(ttlSec)*time.Second)
	if err != nil {
		s.recordAudit(ctx, defaultActor(in.Actor), "proxybridge mcp serve", contracts.ScopeWrite, "broker.session_open", in.ProxyID, in.ApprovalID, "error", map[string]string{
			"reason": "failed starting session forwarder",
		})
		return contracts.BrokerSessionInfo{}, nil, err
	}

	if auditErr := s.recordAuditStrict(ctx, defaultActor(in.Actor), "proxybridge mcp serve", contracts.ScopeWrite, "broker.session_open", in.ProxyID, in.ApprovalID, "success", map[string]string{
		"session_id": info.SessionID,
		"expires_at": info.ExpiresAt.Format(contracts.TimestampLayout()),
	}); auditErr != nil {
		_, _ = mgr.CloseSession(info.SessionID)
		return contracts.BrokerSessionInfo{}, nil, auditErr
	}
	return info, nil, nil
}

type CloseBrokerSessionInput struct {
	Actor       string
	Interactive bool
	ApprovalID  string
	SessionID   string
}

// CloseBrokerSession closes an active ephemeral forwarder session. The owning actor
// may close its own session directly; other callers require ScopeWrite policy approval.
func (s *Service) CloseBrokerSession(ctx context.Context, in CloseBrokerSessionInput, mgr SessionBroker) (contracts.BrokerSessionInfo, *contracts.PendingApproval, error) {
	if strings.TrimSpace(in.SessionID) == "" {
		return contracts.BrokerSessionInfo{}, nil, pberrors.NewValidation("session_id is required", nil)
	}
	if mgr == nil {
		return contracts.BrokerSessionInfo{}, nil, pberrors.NewGeneral("session broker not configured", nil)
	}

	meta, ok := mgr.LookupOwner(in.SessionID)
	if !ok {
		return contracts.BrokerSessionInfo{}, nil, pberrors.NewNotFound("broker session not found or already closed")
	}

	actor := defaultActor(in.Actor)
	if actor != meta.OwnerActor {
		paramsHash := ComputeParamsHash("broker.session_close", contracts.ScopeWrite, in.SessionID, map[string]string{
			"session_id": in.SessionID,
		})
		pending, err := s.enforceWriteOrDestructivePolicy(ctx, PolicyRequest{
			Actor:       actor,
			Command:     "proxybridge mcp serve",
			Action:      "broker.session_close",
			Scope:       contracts.ScopeWrite,
			TargetID:    in.SessionID,
			ParamsHash:  paramsHash,
			ApprovalID:  in.ApprovalID,
			Interactive: in.Interactive,
		})
		if err != nil {
			return contracts.BrokerSessionInfo{}, pending, err
		}
	}

	info, err := mgr.CloseSession(in.SessionID)
	if err != nil {
		s.recordAudit(ctx, actor, "proxybridge mcp serve", contracts.ScopeWrite, "broker.session_close", in.SessionID, in.ApprovalID, "error", map[string]string{
			"reason": "session close failed",
		})
		return contracts.BrokerSessionInfo{}, nil, err
	}

	if auditErr := s.recordAuditStrict(ctx, actor, "proxybridge mcp serve", contracts.ScopeWrite, "broker.session_close", in.SessionID, in.ApprovalID, "success", map[string]string{
		"proxy_id": meta.ProxyID,
		"status":   "closed",
	}); auditErr != nil {
		return contracts.BrokerSessionInfo{}, nil, auditErr
	}
	return info, nil, nil
}

// RecordAuditEvent allows driving adapters (such as MCP server) to log read/refusal audit events.
func (s *Service) RecordAuditEvent(ctx context.Context, actor, cmd string, scope contracts.Scope, action, targetID, outcome string, details map[string]string) {
	s.recordAudit(ctx, defaultActor(actor), cmd, scope, action, targetID, "", outcome, details)
}

// ListApprovals returns allowlisted approval records.
func (s *Service) ListApprovals(ctx context.Context, status string) ([]contracts.ApprovalSummary, error) {
	return s.ListApprovalsAs(ctx, "cli:local", status)
}

// ListApprovalsAs returns allowlisted approval records enforcing policy under actor.
func (s *Service) ListApprovalsAs(ctx context.Context, actor, status string) ([]contracts.ApprovalSummary, error) {
	if err := s.requireReadPolicy(ctx, defaultActor(actor), "proxybridge approval list", "approval.list", status); err != nil {
		return nil, err
	}
	records, err := s.repo.ListApprovals(ctx, status)
	if err != nil {
		return nil, pberrors.NewGeneral("failed to list approvals", err)
	}
	out := make([]contracts.ApprovalSummary, 0, len(records))
	for _, r := range records {
		out = append(out, s.approvalToSummary(r))
	}
	return out, nil
}

// ApproveRequest approves an out-of-band pending request and records an audit event.
func (s *Service) ApproveRequest(ctx context.Context, approvalID, actor, note string) (contracts.ApprovalSummary, error) {
	return s.decideRequest(ctx, approvalID, actor, note, true)
}

// DenyRequest denies an out-of-band pending request and records an audit event.
func (s *Service) DenyRequest(ctx context.Context, approvalID, actor, note string) (contracts.ApprovalSummary, error) {
	return s.decideRequest(ctx, approvalID, actor, note, false)
}

func (s *Service) decideRequest(ctx context.Context, approvalID, actor, note string, approve bool) (contracts.ApprovalSummary, error) {
	if strings.TrimSpace(approvalID) == "" {
		return contracts.ApprovalSummary{}, pberrors.NewValidation("approval_id is required", nil)
	}
	if s.policy == nil {
		return contracts.ApprovalSummary{}, pberrors.NewGeneral("policy engine not configured", nil)
	}
	opActor := defaultActor(actor)
	cleanNote := s.sanitizeLabel(note)

	cmdName := "proxybridge approval deny"
	action := "approval.deny"
	targetStatus := "denied"
	var err error
	if approve {
		cmdName = "proxybridge approval approve"
		action = "approval.approve"
		targetStatus = "approved"
		err = s.policy.Approve(ctx, approvalID, opActor, cleanNote)
	} else {
		err = s.policy.Deny(ctx, approvalID, opActor, cleanNote)
	}
	if err != nil {
		s.recordAudit(ctx, opActor, cmdName, contracts.ScopeWrite, action, approvalID, approvalID, "denied", map[string]string{
			"reason": "approval decision failed",
		})
		return contracts.ApprovalSummary{}, err
	}

	if auditErr := s.recordAuditStrict(ctx, opActor, cmdName, contracts.ScopeWrite, action, approvalID, approvalID, "success", map[string]string{
		"status": targetStatus,
	}); auditErr != nil {
		return contracts.ApprovalSummary{}, auditErr
	}

	rec, err := s.repo.GetApproval(ctx, approvalID)
	if err != nil {
		return contracts.ApprovalSummary{}, pberrors.NewGeneral("failed to reload approval", err)
	}
	if rec != nil {
		return s.approvalToSummary(*rec), nil
	}
	return contracts.ApprovalSummary{ApprovalID: approvalID, Status: targetStatus}, nil
}

func (s *Service) approvalToSummary(r ApprovalRecord) contracts.ApprovalSummary {
	return contracts.ApprovalSummary{
		ApprovalID:   r.ApprovalID,
		Action:       r.Action,
		Scope:        r.Scope,
		TargetRef:    r.TargetRef,
		ParamsHash:   r.ParamsHash,
		RequestedBy:  r.RequestedBy,
		Status:       r.Status,
		CreatedAt:    r.CreatedAt,
		ExpiresAt:    r.ExpiresAt,
		DecidedAt:    r.DecidedAt,
		ConsumedAt:   r.ConsumedAt,
		DecisionNote: s.sanitizeLabel(r.DecisionNote),
	}
}

type ImportResourceInput struct {
	Actor       string
	Interactive bool
	ApprovalID  string
	Command     string
	Action      string
	ProviderID  string
	Protocol    provider.Protocol
	Label       string
	Payload     []byte
}

// ImportResource imports a local proxy or profile (e.g. standard proxy URL or WireGuard .conf)
// through provider.Importer without any provider-specific branching in Core.
func (s *Service) ImportResource(ctx context.Context, in ImportResourceInput) (contracts.ProxySummary, *contracts.PendingApproval, error) {
	defer func() {
		for i := range in.Payload {
			in.Payload[i] = 0
		}
	}()

	if strings.TrimSpace(in.ProviderID) == "" {
		return contracts.ProxySummary{}, nil, pberrors.NewValidation("provider_id is required", nil)
	}
	if len(in.Payload) == 0 {
		return contracts.ProxySummary{}, nil, pberrors.NewValidation("import payload cannot be empty", nil)
	}

	provRec, err := s.repo.GetProvider(ctx, in.ProviderID)
	if err != nil {
		return contracts.ProxySummary{}, nil, pberrors.NewGeneral("failed to load provider", err)
	}
	if provRec == nil {
		return contracts.ProxySummary{}, nil, pberrors.NewNotFound("provider not found")
	}
	adapter, ok := s.providers[provRec.Kind]
	if !ok {
		return contracts.ProxySummary{}, nil, pberrors.NewUnsupported("provider adapter not registered", provider.ErrUnsupported)
	}

	caps := adapter.Capabilities()
	imp, implementsImport := adapter.(provider.Importer)
	if !caps.Has(provider.CapProfileImport) || !implementsImport {
		return contracts.ProxySummary{}, nil, pberrors.NewUnsupported("provider does not support resource import", provider.ErrUnsupported)
	}
	if in.Protocol != "" && !importProtocolSupported(caps, in.Protocol) {
		return contracts.ProxySummary{}, nil, pberrors.NewUnsupported("requested protocol not supported by provider for import", provider.ErrUnsupported)
	}

	action := in.Action
	if action == "" {
		action = "proxy.import"
	}
	cmdName := in.Command
	if cmdName == "" {
		cmdName = "proxybridge proxy import"
	}

	corrTag := newRandomID("pb")
	imported, impErr := imp.ImportResource(ctx, provider.ImportSpec{
		CorrelationTag: corrTag,
		Protocol:       in.Protocol,
		Label:          in.Label,
		Payload:        in.Payload,
	})
	if impErr != nil {
		errCode, _ := classifyProviderError(impErr)
		s.recordAudit(ctx, defaultActor(in.Actor), cmdName, contracts.ScopeWrite, action, in.ProviderID, in.ApprovalID, "error", map[string]string{
			"error_code": errCode,
		})
		return contracts.ProxySummary{}, nil, impErr
	}
	defer imported.Credential.Zero()

	if !importProtocolSupported(caps, imported.Protocol) {
		return contracts.ProxySummary{}, nil, pberrors.NewUnsupported("imported protocol unsupported by provider", provider.ErrUnsupported)
	}

	payloadDigest := sha256.Sum256(in.Payload)
	paramsHash := ComputeParamsHash(action, contracts.ScopeWrite, in.ProviderID, map[string]string{
		"provider_id":    in.ProviderID,
		"protocol":       string(in.Protocol),
		"label":          in.Label,
		"payload_sha256": hex.EncodeToString(payloadDigest[:]),
	})
	if in.ApprovalID != "" && (s.vault == nil || !s.vault.IsUnlocked()) {
		return contracts.ProxySummary{}, nil, pberrors.NewVaultLocked("secret vault is locked")
	}
	pending, err := s.enforceWriteOrDestructivePolicy(ctx, PolicyRequest{
		Actor:       defaultActor(in.Actor),
		Command:     cmdName,
		Action:      action,
		Scope:       contracts.ScopeWrite,
		TargetID:    in.ProviderID,
		ParamsHash:  paramsHash,
		ApprovalID:  in.ApprovalID,
		Interactive: in.Interactive,
	})
	if err != nil {
		return contracts.ProxySummary{}, pending, err
	}

	if s.vault == nil || !s.vault.IsUnlocked() {
		return contracts.ProxySummary{}, nil, pberrors.NewVaultLocked("secret vault is locked")
	}

	now := s.now()
	proxyID := newRandomID("px")
	journalID := newRandomID("jr")

	initialProto := imported.Protocol
	if initialProto == "" {
		initialProto = provider.ProtocolHTTPS
	}

	if _, err := s.journal.BeginIntent(ctx, JournalIntentInput{
		ID:             journalID,
		CorrelationTag: corrTag,
		ProviderID:     provRec.ID,
		Operation:      action,
		ResourceKind:   "profile",
		ParamsHash:     paramsHash,
	}); err != nil {
		return contracts.ProxySummary{}, nil, pberrors.NewGeneral("failed to record operation intent", err)
	}
	if err := s.repo.SaveProxy(ctx, ProxyRecord{
		ID:             proxyID,
		ProviderID:     provRec.ID,
		Track:          provider.TrackHostedProxy,
		CorrelationTag: corrTag,
		Protocol:       initialProto,
		Label:          s.sanitizeLabel(in.Label),
		Status:         "provisioning",
		MetadataJSON:   "{}",
		CreatedAt:      now,
		UpdatedAt:      now,
	}); err != nil {
		_ = s.journal.MarkFailed(ctx, journalID, pberrors.CodeGeneralError, "failed to save provisioning record")
		return contracts.ProxySummary{}, nil, pberrors.NewGeneral("failed to save provisioning record", err)
	}
	if err := s.journal.MarkSent(ctx, journalID); err != nil {
		return contracts.ProxySummary{}, nil, pberrors.NewGeneral("failed to mark journal sent", err)
	}

	metaBytes, err := json.Marshal(imported.SafeMetadata)
	if err != nil {
		metaBytes = []byte("{}")
	}
	credRef := fmt.Sprintf("proxy/%s/cred", proxyID)
	credBytes, err := json.Marshal(imported.Credential)
	if err != nil {
		_ = s.journal.MarkFailed(ctx, journalID, pberrors.CodeGeneralError, "credential marshal error")
		_ = s.repo.UpdateProxyStatus(ctx, proxyID, "error", "", "")
		return contracts.ProxySummary{}, nil, pberrors.NewGeneral("failed to marshal credential", err)
	}
	err = s.vault.Set(ctx, credRef, credBytes)
	for i := range credBytes {
		credBytes[i] = 0
	}
	if err != nil {
		_ = s.journal.MarkFailed(ctx, journalID, pberrors.CodeGeneralError, "vault store error")
		_ = s.repo.UpdateProxyStatus(ctx, proxyID, "error", "", "")
		return contracts.ProxySummary{}, nil, pberrors.NewGeneral("failed to store imported credential in vault", err)
	}

	cleanLabel := s.sanitizeLabel(imported.Label)
	extID := imported.ExternalID
	if extID == "" {
		extID = corrTag
	}
	if err := s.repo.UpdateProxyImported(ctx, proxyID, "active", extID, credRef, imported.Protocol, cleanLabel, string(metaBytes)); err != nil {
		_ = s.vault.Delete(ctx, credRef)
		_ = s.journal.MarkFailed(ctx, journalID, pberrors.CodeGeneralError, "failed to finalize imported proxy")
		return contracts.ProxySummary{}, nil, pberrors.NewGeneral("failed to finalize imported proxy", err)
	}
	if err := s.journal.MarkConfirmed(ctx, journalID, extID, false); err != nil {
		return contracts.ProxySummary{}, nil, pberrors.NewGeneral("failed to confirm operation journal", err)
	}

	s.recordAudit(ctx, defaultActor(in.Actor), cmdName, contracts.ScopeWrite, action, proxyID, in.ApprovalID, "success", map[string]string{
		"protocol": string(imported.Protocol),
		"tag":      corrTag,
	})

	return contracts.ProxySummary{
		ProxyID:        proxyID,
		ProviderID:     provRec.ID,
		Track:          string(imported.Track),
		ExternalID:     extID,
		CorrelationTag: corrTag,
		Protocol:       string(imported.Protocol),
		LocationCode:   imported.LocationCode,
		Label:          cleanLabel,
		Status:         "active",
		CreatedAt:      now,
		UpdatedAt:      s.now(),
	}, nil, nil
}

// ListProfiles returns allowlisted imported profile summaries (never touches SecretVault).
func (s *Service) ListProfiles(ctx context.Context, actor, providerID, protocolFilter string) ([]contracts.ProfileSummary, error) {
	if err := s.requireReadPolicy(ctx, defaultActor(actor), "proxybridge profile list", "profile.list", providerID); err != nil {
		return nil, err
	}
	records, err := s.repo.ListProxies(ctx, providerID)
	if err != nil {
		return nil, pberrors.NewGeneral("failed to list profiles", err)
	}
	out := make([]contracts.ProfileSummary, 0, len(records))
	for _, r := range records {
		if r.Status == "deleted" {
			continue
		}
		if protocolFilter != "" && string(r.Protocol) != protocolFilter {
			continue
		}
		var meta map[string]any
		_ = json.Unmarshal([]byte(r.MetadataJSON), &meta)
		out = append(out, contracts.ProfileSummary{
			ID:           r.ID,
			ProviderID:   r.ProviderID,
			Protocol:     string(r.Protocol),
			Label:        s.sanitizeLabel(r.Label),
			Status:       r.Status,
			SafeMetadata: meta,
			CreatedAt:    r.CreatedAt,
			UpdatedAt:    r.UpdatedAt,
		})
	}
	return out, nil
}

// ExportProfile renders a redacted profile export strictly from SQLite safe metadata
// without ever reading SecretVault.
func (s *Service) ExportProfile(ctx context.Context, actor, profileID string) (contracts.ProfileExportResult, error) {
	if strings.TrimSpace(profileID) == "" {
		return contracts.ProfileExportResult{}, pberrors.NewValidation("profile id is required", nil)
	}
	if err := s.requireReadPolicy(ctx, defaultActor(actor), "proxybridge profile export", "profile.export", profileID); err != nil {
		return contracts.ProfileExportResult{}, err
	}

	px, err := s.repo.GetProxy(ctx, profileID)
	if err != nil {
		return contracts.ProfileExportResult{}, pberrors.NewGeneral("failed to query profile", err)
	}
	if px == nil || px.Status == "deleted" {
		return contracts.ProfileExportResult{}, pberrors.NewNotFound("profile not found")
	}

	provRec, err := s.repo.GetProvider(ctx, px.ProviderID)
	if err != nil || provRec == nil {
		return contracts.ProfileExportResult{}, pberrors.NewGeneral("failed to load profile provider", err)
	}
	adapter, ok := s.providers[provRec.Kind]
	if !ok {
		return contracts.ProfileExportResult{}, pberrors.NewUnsupported("provider adapter not registered", provider.ErrUnsupported)
	}

	caps := adapter.Capabilities()
	exporter, implementsExport := adapter.(provider.RedactedExporter)
	if !caps.Has(provider.CapProfileRedactedExport) || !implementsExport {
		return contracts.ProfileExportResult{}, pberrors.NewUnsupported("provider does not support redacted profile export", provider.ErrUnsupported)
	}

	var meta map[string]any
	if err := json.Unmarshal([]byte(px.MetadataJSON), &meta); err != nil {
		meta = map[string]any{}
	}
	redacted, err := exporter.FormatRedactedExport(px.Label, meta)
	if err != nil {
		return contracts.ProfileExportResult{}, err
	}

	s.recordAudit(ctx, defaultActor(actor), "proxybridge profile export", contracts.ScopeRead, "profile.export", px.ID, "", "success", map[string]string{
		"protocol": string(px.Protocol),
	})

	return contracts.ProfileExportResult{
		ID:             px.ID,
		ProviderID:     px.ProviderID,
		Protocol:       string(px.Protocol),
		Label:          s.sanitizeLabel(px.Label),
		SafeMetadata:   meta,
		RedactedConfig: redacted,
		ExportedAt:     s.now(),
	}, nil
}

func (s *Service) ensureProxyBrokerSupported(ctx context.Context, px *ProxyRecord) error {
	provRec, err := s.repo.GetProvider(ctx, px.ProviderID)
	if err != nil || provRec == nil {
		return pberrors.NewGeneral("failed to load proxy provider", err)
	}
	adapter, ok := s.providers[provRec.Kind]
	if !ok {
		return pberrors.NewUnsupported("provider adapter not registered", provider.ErrUnsupported)
	}
	if !protocolBrokerSupported(adapter.Capabilities(), px.Protocol) {
		return pberrors.NewUnsupported("proxy protocol is not supported for HTTP/SOCKS5 execution", provider.ErrUnsupported)
	}
	return nil
}

func (s *Service) loadProxyCredential(ctx context.Context, proxyID string) (provider.ResolvedCredential, *ProxyRecord, error) {
	px, err := s.repo.GetProxy(ctx, proxyID)
	if err != nil {
		return provider.ResolvedCredential{}, nil, pberrors.NewGeneral("failed to query proxy", err)
	}
	if px != nil {
		if px.Status == "deleted" {
			return provider.ResolvedCredential{}, nil, pberrors.NewValidation("proxy is deleted", nil)
		}
		if px.CredRef == "" {
			return provider.ResolvedCredential{}, nil, pberrors.NewNotFound("proxy has no stored credential reference")
		}
		if s.vault == nil || !s.vault.IsUnlocked() {
			return provider.ResolvedCredential{}, nil, pberrors.NewVaultLocked("secret vault is locked")
		}

		raw, err := s.vault.Get(ctx, px.CredRef)
		if err != nil {
			return provider.ResolvedCredential{}, nil, pberrors.NewGeneral("failed to load proxy credential from vault", err)
		}
		defer func() {
			for i := range raw {
				raw[i] = 0
			}
		}()

		var cred provider.ResolvedCredential
		if err := json.Unmarshal(raw, &cred); err != nil {
			return provider.ResolvedCredential{}, nil, pberrors.NewGeneral("stored proxy credential format invalid", err)
		}
		return cred, px, nil
	}

	// Proxy not found in registry returns NotFound; a nonexistent proxy must not
	// silently fall back to a default credential.
	return provider.ResolvedCredential{}, nil, pberrors.NewNotFound("proxy not found")
}

func (s *Service) reconcileHostedProxy(ctx context.Context, adapter provider.Provider, auth provider.AuthMaterial, corrTag string) (*provider.RemoteHostedProxy, error) {
	list, err := adapter.ListHostedProxies(ctx, auth)
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].CorrelationTag == corrTag {
			return &list[i], nil
		}
	}
	return nil, nil
}

// ReconcileSummary reports the outcome of crash-recovery journal reconciliation.
type ReconcileSummary struct {
	Checked    int
	Reconciled int
	Aborted    int
	Unresolved int
}

// ReconcilePending reconciles stuck 'intent' and 'sent' operation_journal entries against
// upstream provider state so crashes never silently lose or duplicate remote resources.
func (s *Service) ReconcilePending(ctx context.Context, actor, providerID string) (ReconcileSummary, error) {
	actor = defaultActor(actor)
	if err := s.requireReadPolicy(ctx, actor, "proxybridge reconcile", "status.read", providerID); err != nil {
		return ReconcileSummary{}, err
	}
	entries, err := s.journal.ListPendingReconciliation(ctx, providerID)
	if err != nil {
		return ReconcileSummary{}, pberrors.NewGeneral("failed to list pending journal entries", err)
	}
	var sum ReconcileSummary
	if len(entries) == 0 {
		return sum, nil
	}

	var firstErr error
	byProvider := make(map[string][]JournalEntry)
	for _, e := range entries {
		byProvider[e.ProviderID] = append(byProvider[e.ProviderID], e)
	}
	for provID, group := range byProvider {
		provRec, err := s.repo.GetProvider(ctx, provID)
		if err != nil || provRec == nil {
			sum.Unresolved += len(group)
			if firstErr == nil {
				firstErr = pberrors.NewGeneral("failed to load provider for reconciliation", err)
			}
			continue
		}
		adapter, ok := s.providers[provRec.Kind]
		if !ok {
			sum.Unresolved += len(group)
			if firstErr == nil {
				firstErr = pberrors.NewUnsupported("provider adapter not registered", provider.ErrUnsupported)
			}
			continue
		}
		caps := adapter.Capabilities()
		var authSecret []byte
		if caps.Has(provider.CapOperatorAuth) {
			if s.vault == nil || !s.vault.IsUnlocked() {
				sum.Unresolved += len(group)
				if firstErr == nil {
					firstErr = pberrors.NewVaultLocked("secret vault is locked")
				}
				continue
			}
			authSecret, err = s.vault.Get(ctx, provRec.AuthRef)
			if err != nil {
				sum.Unresolved += len(group)
				if firstErr == nil {
					firstErr = pberrors.NewGeneral("failed to load provider credentials from vault", err)
				}
				continue
			}
		}
		auth := provider.AuthMaterial{
			Track:  provider.TrackHostedProxy,
			Secret: authSecret,
		}
		partSum, _, recErr := s.reconcileProviderEntries(ctx, actor, provRec, adapter, caps, auth, group, "")
		auth.Zero()
		sum.Checked += partSum.Checked
		sum.Reconciled += partSum.Reconciled
		sum.Aborted += partSum.Aborted
		sum.Unresolved += partSum.Unresolved
		if recErr != nil && firstErr == nil {
			firstErr = recErr
		}
	}
	return sum, firstErr
}

func (s *Service) reconcileBeforeCreate(
	ctx context.Context,
	actor string,
	provRec *ProviderRecord,
	adapter provider.Provider,
	caps provider.CapabilitySet,
	auth provider.AuthMaterial,
	targetParamsHash string,
) (*contracts.ProxySummary, error) {
	entries, err := s.journal.ListPendingReconciliation(ctx, provRec.ID)
	if err != nil {
		return nil, pberrors.NewGeneral("failed to check pending operation journal", err)
	}
	if len(entries) == 0 {
		return nil, nil
	}
	_, adopted, recErr := s.reconcileProviderEntries(ctx, actor, provRec, adapter, caps, auth, entries, targetParamsHash)
	if recErr != nil {
		return nil, recErr
	}
	return adopted, nil
}

func (s *Service) reconcileProviderEntries(
	ctx context.Context,
	actor string,
	provRec *ProviderRecord,
	adapter provider.Provider,
	caps provider.CapabilitySet,
	auth provider.AuthMaterial,
	entries []JournalEntry,
	targetParamsHash string,
) (ReconcileSummary, *contracts.ProxySummary, error) {
	var sum ReconcileSummary
	var adoptedMatching *contracts.ProxySummary

	localProxies, err := s.repo.ListProxies(ctx, provRec.ID)
	if err != nil {
		return sum, nil, pberrors.NewGeneral("failed to list provider proxies during reconciliation", err)
	}
	byTag := make(map[string]ProxyRecord, len(localProxies))
	for _, px := range localProxies {
		byTag[px.CorrelationTag] = px
	}

	var remoteList []provider.RemoteHostedProxy
	remoteFetched := false
	var remoteErr error

	fetchRemote := func() ([]provider.RemoteHostedProxy, error) {
		if remoteFetched {
			return remoteList, remoteErr
		}
		remoteFetched = true
		if !caps.Has(provider.CapCorrelationTagMatch) || !caps.Has(provider.CapHostedProxyList) {
			remoteErr = pberrors.NewUnsupported("provider lacks correlation_tag reconciliation support", provider.ErrUnsupported)
			return nil, remoteErr
		}
		remoteList, remoteErr = adapter.ListHostedProxies(ctx, auth)
		return remoteList, remoteErr
	}

	for _, entry := range entries {
		sum.Checked++
		px, hasPX := byTag[entry.CorrelationTag]

		// Crash happened after local proxy became active, before MarkConfirmed ran.
		if hasPX && px.Status == "active" && px.ExternalID != "" {
			if err := s.journal.MarkConfirmed(ctx, entry.ID, px.ExternalID, true); err == nil {
				sum.Reconciled++
				s.recordAudit(ctx, actor, "proxybridge reconcile", contracts.ScopeWrite, "journal.reconcile", px.ID, "", "success", map[string]string{
					"correlation_tag": entry.CorrelationTag,
					"external_id":     px.ExternalID,
				})
				if targetParamsHash != "" && entry.ParamsHash == targetParamsHash && adoptedMatching == nil {
					adoptedMatching = proxyRecordToSummary(px, s.sanitizeLabel(px.Label))
				}
			}
			continue
		}

		if entry.State == JournalIntent {
			// Crash occurred before MarkSent. Check remote only if supported; otherwise safe to abort unsent intent.
			var found *provider.RemoteHostedProxy
			if caps.Has(provider.CapCorrelationTagMatch) && caps.Has(provider.CapHostedProxyList) {
				list, fErr := fetchRemote()
				if fErr == nil {
					for i := range list {
						if list[i].CorrelationTag == entry.CorrelationTag {
							found = &list[i]
							break
						}
					}
				}
			}
			if found == nil {
				_ = s.journal.MarkAborted(ctx, entry.ID, "aborted incomplete intent during crash recovery")
				if hasPX && (px.Status == "provisioning" || px.Status == "drifted") {
					_ = s.repo.UpdateProxyStatus(ctx, px.ID, "error", "", "")
				}
				sum.Aborted++
				continue
			}
			if adopted := s.adoptReconciledRemote(ctx, actor, provRec, adapter, auth, entry, px, hasPX, *found); adopted != nil {
				sum.Reconciled++
				if targetParamsHash != "" && entry.ParamsHash == targetParamsHash && adoptedMatching == nil {
					adoptedMatching = adopted
				}
			} else {
				sum.Unresolved++
			}
			continue
		}

		// JournalSent: request may have completed upstream.
		list, fErr := fetchRemote()
		if fErr != nil {
			if hasPX && px.Status == "provisioning" {
				_ = s.repo.UpdateProxyStatus(ctx, px.ID, "drifted", "", "")
			}
			sum.Unresolved++
			errCode, safeMsg := classifyProviderError(fErr)
			return sum, nil, pberrors.NewProviderNetwork(errCode, safeMsg, entry.CorrelationTag, true, fErr)
		}

		var found *provider.RemoteHostedProxy
		for i := range list {
			if list[i].CorrelationTag == entry.CorrelationTag {
				found = &list[i]
				break
			}
		}
		if found == nil {
			_ = s.journal.MarkAborted(ctx, entry.ID, "confirmed absent upstream during crash recovery")
			if hasPX && (px.Status == "provisioning" || px.Status == "drifted") {
				_ = s.repo.UpdateProxyStatus(ctx, px.ID, "error", "", "")
			}
			sum.Aborted++
			continue
		}

		adopted := s.adoptReconciledRemote(ctx, actor, provRec, adapter, auth, entry, px, hasPX, *found)
		if adopted == nil {
			sum.Unresolved++
			return sum, nil, pberrors.NewGeneral("failed to adopt reconciled proxy", nil)
		}
		sum.Reconciled++
		if targetParamsHash != "" && entry.ParamsHash == targetParamsHash && adoptedMatching == nil {
			adoptedMatching = adopted
		}
	}

	return sum, adoptedMatching, nil
}

func (s *Service) adoptReconciledRemote(
	ctx context.Context,
	actor string,
	provRec *ProviderRecord,
	adapter provider.Provider,
	auth provider.AuthMaterial,
	entry JournalEntry,
	px ProxyRecord,
	hasPX bool,
	found provider.RemoteHostedProxy,
) *contracts.ProxySummary {
	extID, err := s.sanitizeExtID(found.ExternalID)
	if err != nil {
		return nil
	}
	now := s.now()
	proxyID := px.ID
	if !hasPX {
		proxyID = newRandomID("px")
		proto := found.Protocol
		if !proto.Valid() {
			proto = provider.ProtocolHTTPS
		}
		loc, _ := s.sanitizeLocation(found.LocationCode)
		px = ProxyRecord{
			ID:             proxyID,
			ProviderID:     provRec.ID,
			Track:          provider.TrackHostedProxy,
			CorrelationTag: entry.CorrelationTag,
			Protocol:       proto,
			LocationCode:   loc,
			Label:          s.sanitizeLabel(found.Label),
			Status:         "provisioning",
			MetadataJSON:   "{}",
			CreatedAt:      now,
			UpdatedAt:      now,
		}
		if err := s.repo.SaveProxy(ctx, px); err != nil {
			return nil
		}
	}

	var credRef string
	if resolved, resErr := adapter.ResolveProxyCredential(ctx, auth, extID, provider.TrackHostedProxy); resErr == nil {
		if s.vault == nil || !s.vault.IsUnlocked() {
			return nil
		}
		credRef = fmt.Sprintf("proxy/%s/cred", proxyID)
		credBytes, mErr := json.Marshal(resolved)
		resolved.Zero()
		if mErr == nil {
			setErr := s.vault.Set(ctx, credRef, credBytes)
			for i := range credBytes {
				credBytes[i] = 0
			}
			if setErr != nil {
				return nil
			}
		}
	}

	if err := s.repo.UpdateProxyStatus(ctx, proxyID, "active", extID, credRef); err != nil {
		if credRef != "" && s.vault != nil {
			_ = s.vault.Delete(ctx, credRef)
		}
		return nil
	}
	if err := s.journal.MarkConfirmed(ctx, entry.ID, extID, true); err != nil {
		return nil
	}

	s.recordAudit(ctx, actor, "proxybridge reconcile", contracts.ScopeWrite, "journal.reconcile", proxyID, "", "success", map[string]string{
		"correlation_tag": entry.CorrelationTag,
		"external_id":     extID,
	})

	px.ExternalID = extID
	px.Status = "active"
	px.UpdatedAt = now
	return proxyRecordToSummary(px, s.sanitizeLabel(px.Label))
}

func proxyRecordToSummary(px ProxyRecord, cleanLabel string) *contracts.ProxySummary {
	return &contracts.ProxySummary{
		ProxyID:        px.ID,
		ProviderID:     px.ProviderID,
		Track:          string(px.Track),
		ExternalID:     px.ExternalID,
		CorrelationTag: px.CorrelationTag,
		Protocol:       string(px.Protocol),
		LocationCode:   px.LocationCode,
		Label:          cleanLabel,
		Status:         px.Status,
		CreatedAt:      px.CreatedAt,
		UpdatedAt:      px.UpdatedAt,
	}
}

// RotateVaultKey enforces ScopeDestructive policy and rotates the local encrypted vault master key.
func (s *Service) RotateVaultKey(ctx context.Context, actor, approvalID string, interactive bool, oldPass, newPass []byte) (*contracts.PendingApproval, error) {
	if s.vault == nil {
		return nil, pberrors.NewGeneral("secret vault not configured", nil)
	}
	if len(oldPass) == 0 || len(newPass) == 0 {
		return nil, pberrors.NewValidation("old and new passphrases are required", nil)
	}
	opActor := defaultActor(actor)
	paramsHash := ComputeParamsHash("vault.rotate", contracts.ScopeDestructive, "vault", map[string]string{
		"operation": "rotate_master_key",
	})
	pending, err := s.enforceWriteOrDestructivePolicy(ctx, PolicyRequest{
		Actor:       opActor,
		Command:     "proxybridge vault rotate",
		Action:      "vault.rotate",
		Scope:       contracts.ScopeDestructive,
		TargetID:    "vault",
		ParamsHash:  paramsHash,
		ApprovalID:  approvalID,
		Interactive: interactive,
	})
	if err != nil {
		return pending, err
	}
	if err := s.vault.RotateMasterKey(ctx, oldPass, newPass); err != nil {
		s.recordAudit(ctx, opActor, "proxybridge vault rotate", contracts.ScopeDestructive, "vault.rotate", "vault", approvalID, "error", map[string]string{
			"reason": "vault rotation failed",
		})
		return nil, pberrors.NewVaultLocked("vault key rotation failed (invalid old passphrase or corrupted vault)")
	}
	s.recordAudit(ctx, opActor, "proxybridge vault rotate", contracts.ScopeDestructive, "vault.rotate", "vault", approvalID, "success", map[string]string{
		"status": "rotated",
	})
	return nil, nil
}

func (s *Service) activeProfileAllowedCIDRs(ctx context.Context) []string {
	if s.repo == nil {
		return nil
	}
	prof, err := s.repo.GetActiveProfile(ctx)
	if err != nil || prof == nil || len(prof.AllowedEgressCIDRs) == 0 {
		return nil
	}
	return prof.AllowedEgressCIDRs
}

func (s *Service) applyProfileTesterCIDRs(ctx context.Context, tester ProxyTester) ProxyTester {
	if cfg, ok := tester.(EgressCIDRProxyTester); ok {
		if cidrs := s.activeProfileAllowedCIDRs(ctx); len(cidrs) > 0 {
			return cfg.WithTesterAllowedCIDRs(cidrs)
		}
	}
	return tester
}

func (s *Service) applyProfileBrokerCIDRs(ctx context.Context, broker ProxyBroker) ProxyBroker {
	if cfg, ok := broker.(EgressCIDRProxyBroker); ok {
		if cidrs := s.activeProfileAllowedCIDRs(ctx); len(cidrs) > 0 {
			return cfg.WithBrokerAllowedCIDRs(cidrs)
		}
	}
	return broker
}

func (s *Service) applyProfileDiagCIDRs(ctx context.Context, runner DiagnosticsRunner) DiagnosticsRunner {
	if cfg, ok := runner.(EgressCIDRDiagnosticsRunner); ok {
		if cidrs := s.activeProfileAllowedCIDRs(ctx); len(cidrs) > 0 {
			return cfg.WithRunnerAllowedCIDRs(cidrs)
		}
	}
	return runner
}

func (s *Service) applyProfileSessionCIDRs(ctx context.Context, mgr SessionBroker) {
	if cfg, ok := mgr.(EgressCIDRSessionBroker); ok {
		cfg.SetAllowedCIDRStrings(s.activeProfileAllowedCIDRs(ctx))
	}
}

func (s *Service) requireReadPolicy(ctx context.Context, actor, cmd, action, targetID string) error {
	if s.policy == nil {
		return pberrors.NewPolicyDenied("policy engine not configured")
	}
	dec, err := s.policy.Evaluate(ctx, PolicyRequest{
		Actor:    defaultActor(actor),
		Command:  cmd,
		Action:   action,
		Scope:    contracts.ScopeRead,
		TargetID: targetID,
	})
	if err != nil {
		return pberrors.NewGeneral("policy evaluation error", err)
	}
	if dec.Outcome != DecisionAllow {
		s.recordAudit(ctx, defaultActor(actor), cmd, contracts.ScopeRead, action, targetID, "", "denied", map[string]string{"reason": dec.Reason})
		return pberrors.NewPolicyDenied(dec.Reason)
	}
	return nil
}

func (s *Service) enforceWriteOrDestructivePolicy(ctx context.Context, req PolicyRequest) (*contracts.PendingApproval, error) {
	if s.policy == nil {
		return nil, pberrors.NewPolicyDenied("policy engine not configured")
	}
	dec, err := s.policy.Evaluate(ctx, req)
	if err != nil {
		return nil, pberrors.NewGeneral("policy evaluation failed", err)
	}
	switch dec.Outcome {
	case DecisionAllow:
		if req.ApprovalID != "" {
			if err := s.policy.ConsumeApproval(ctx, req.ApprovalID, req.ParamsHash); err != nil {
				s.recordAudit(ctx, req.Actor, req.Command, req.Scope, req.Action, req.TargetID, req.ApprovalID, "denied", map[string]string{"reason": "approval consumption failed"})
				return nil, pberrors.NewApprovalInvalid("approval invalid, expired, mismatched, or already consumed")
			}
		}
		return nil, nil
	case DecisionRequireApproval:
		var exp time.Time
		if dec.ExpiresAt != nil {
			exp = *dec.ExpiresAt
		}
		pending := &contracts.PendingApproval{
			Status:     "pending_approval",
			ApprovalID: dec.ApprovalID,
			Action:     req.Action,
			Scope:      req.Scope,
			ParamsHash: dec.ParamsHash,
			ExpiresAt:  exp,
		}
		if auditErr := s.recordAuditStrict(ctx, req.Actor, req.Command, req.Scope, req.Action, req.TargetID, dec.ApprovalID, "pending_approval", map[string]string{
			"params_hash": dec.ParamsHash,
		}); auditErr != nil {
			return nil, auditErr
		}
		return pending, pberrors.NewApprovalRequired("out-of-band approval required; approve and re-run with --approval-id")
	default:
		if auditErr := s.recordAuditStrict(ctx, req.Actor, req.Command, req.Scope, req.Action, req.TargetID, req.ApprovalID, "denied", map[string]string{"reason": dec.Reason}); auditErr != nil {
			return nil, auditErr
		}
		if req.ApprovalID != "" {
			return nil, pberrors.NewApprovalInvalid(dec.Reason)
		}
		return nil, pberrors.NewPolicyDenied(dec.Reason)
	}
}

// recordAudit writes a best-effort audit event (read-scope telemetry).
func (s *Service) recordAudit(ctx context.Context, actor, cmd string, scope contracts.Scope, action, targetID, approvalID, outcome string, details map[string]string) {
	_ = s.appendAudit(ctx, actor, cmd, scope, action, targetID, approvalID, outcome, details)
}

// recordAuditStrict writes the audit record for a privileged operation and returns the
// persistence error so the caller can fail closed instead of silently losing the trail.
func (s *Service) recordAuditStrict(ctx context.Context, actor, cmd string, scope contracts.Scope, action, targetID, approvalID, outcome string, details map[string]string) error {
	return s.appendAudit(ctx, actor, cmd, scope, action, targetID, approvalID, outcome, details)
}

func (s *Service) appendAudit(ctx context.Context, actor, cmd string, scope contracts.Scope, action, targetID, approvalID, outcome string, details map[string]string) error {
	if s.audit == nil {
		return nil
	}
	safeDetails := make(map[string]string, len(details))
	for k, v := range details {
		safeDetails[k] = s.sanitizeLabel(v)
	}
	encoded, err := json.Marshal(safeDetails)
	if err != nil {
		encoded = []byte("{}")
	}
	// Detach from request cancellation so a cancelled command still records its trail,
	// then surface persistence failures to the caller (fail closed on privileged ops).
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if _, err := s.audit.Append(auditCtx, AuditEvent{
		EventID:     newRandomID("evt"),
		Timestamp:   s.now(),
		Actor:       actor,
		Command:     cmd,
		Scope:       scope,
		Action:      action,
		TargetID:    targetID,
		ApprovalID:  approvalID,
		Outcome:     outcome,
		DetailsJSON: string(encoded),
	}); err != nil {
		return pberrors.NewGeneral("failed to write audit log entry", err)
	}
	return nil
}

func (s *Service) sanitizeLabel(raw string) string {
	if s.sanitizer != nil {
		return s.sanitizer.SanitizeLabel(raw)
	}
	return strings.TrimSpace(raw)
}

func (s *Service) sanitizeExtID(raw string) (string, error) {
	if s.sanitizer != nil {
		return s.sanitizer.SanitizeExternalID(raw)
	}
	if raw == "" {
		return "", errors.New("empty external_id")
	}
	return raw, nil
}

func (s *Service) sanitizeLocation(raw string) (string, error) {
	if s.sanitizer != nil {
		return s.sanitizer.SanitizeLocationCode(raw)
	}
	return raw, nil
}

func classifyProviderError(err error) (string, string) {
	if err == nil {
		return "", ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return pberrors.CodeProviderTimeout, "provider request timed out; run reconciliation before retrying"
	}
	if errors.Is(err, provider.ErrUnsupported) {
		return pberrors.CodeUnsupported, "operation is not supported by provider"
	}
	var ce *pberrors.CodedError
	if errors.As(err, &ce) && ce.Code != "" {
		// CodedError.Message is safe by contract, never echoing raw upstream payloads.
		return ce.Code, ce.Message
	}
	return pberrors.CodeProviderNetwork, "provider operation failed"
}

// ComputeParamsHash computes a deterministic length-prefixed SHA-256 hex digest binding action + target + parameters.
func ComputeParamsHash(action string, scope contracts.Scope, targetRef string, params map[string]string) string {
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	h := sha256.New()
	writeLP(h, "proxybridge-params-v2")
	writeLP(h, action)
	writeLP(h, string(scope))
	writeLP(h, targetRef)

	var countBuf [4]byte
	binary.BigEndian.PutUint32(countBuf[:], uint32(len(keys)))
	_, _ = h.Write(countBuf[:])
	for _, k := range keys {
		writeLP(h, k)
		writeLP(h, params[k])
	}
	return hex.EncodeToString(h.Sum(nil))
}

func writeLP(w io.Writer, s string) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
	_, _ = w.Write(lenBuf[:])
	_, _ = io.WriteString(w, s)
}

func protocolSupported(caps provider.CapabilitySet, proto provider.Protocol) bool {
	switch proto {
	case provider.ProtocolHTTP:
		return caps.Has(provider.CapHostedProxyHTTP)
	case provider.ProtocolHTTPS:
		return caps.Has(provider.CapHostedProxyHTTPS)
	case provider.ProtocolSOCKS5:
		return caps.Has(provider.CapHostedProxySOCKS5)
	case provider.ProtocolWireGuard:
		return caps.Has(provider.CapHostedProxyWireGuard)
	case provider.ProtocolSDK:
		return caps.Has(provider.CapSDKSession)
	default:
		return false
	}
}

func importProtocolSupported(caps provider.CapabilitySet, proto provider.Protocol) bool {
	if proto == provider.ProtocolWireGuard {
		return caps.Has(provider.CapWireGuardProfile) || caps.Has(provider.CapHostedProxyWireGuard)
	}
	return protocolSupported(caps, proto)
}

func protocolBrokerSupported(caps provider.CapabilitySet, proto provider.Protocol) bool {
	switch proto {
	case provider.ProtocolHTTP:
		return caps.Has(provider.CapHostedProxyHTTP)
	case provider.ProtocolHTTPS:
		return caps.Has(provider.CapHostedProxyHTTPS)
	case provider.ProtocolSOCKS5:
		return caps.Has(provider.CapHostedProxySOCKS5)
	default:
		return false
	}
}

func defaultActor(actor string) string {
	if strings.TrimSpace(actor) == "" {
		return "cli:local"
	}
	return actor
}

func newRandomID(prefix string) string {
	buf := make([]byte, 12)
	_, _ = io.ReadFull(rand.Reader, buf)
	return prefix + "_" + hex.EncodeToString(buf)
}

// WithProxyCredential runs fn with the resolved credential for proxyID
// under read policy, for session creation (RFC-004 §4). The credential
// is zeroed after fn returns; fn must copy what it keeps in memory.
func (s *Service) WithProxyCredential(ctx context.Context, actor, proxyID string, fn func(provider.ResolvedCredential) error) error {
	if strings.TrimSpace(proxyID) == "" {
		return pberrors.NewValidation("proxy_id is required", nil)
	}
	if fn == nil {
		return pberrors.NewGeneral("credential handler not configured", nil)
	}
	actor = defaultActor(actor)
	if err := s.requireReadPolicy(ctx, actor, "proxybridge proxy session", "proxy.session", proxyID); err != nil {
		return err
	}
	cred, px, err := s.loadProxyCredential(ctx, proxyID)
	if err != nil {
		return err
	}
	defer cred.Zero()
	if err := s.ensureProxyBrokerSupported(ctx, px); err != nil {
		return err
	}
	if err := fn(cred); err != nil {
		return err
	}
	s.recordAudit(ctx, actor, "proxybridge proxy session", contracts.ScopeRead, "proxy.session", proxyID, "", "ok", nil)
	return nil
}
