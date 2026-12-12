package policy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"strings"
	"time"

	"proxybridge/internal/core"
	"proxybridge/pkg/contracts"
	pberrors "proxybridge/pkg/errors"
)

type DecisionOutcome = core.DecisionOutcome
type PolicyRequest = core.PolicyRequest
type PolicyDecision = core.PolicyDecision

const (
	DecisionAllow           = core.DecisionAllow
	DecisionDeny            = core.DecisionDeny
	DecisionRequireApproval = core.DecisionRequireApproval
)

const DefaultApprovalTTL = 15 * time.Minute

// PolicyEngine enforces deny-by-default authorization across read/write/destructive scopes.
type PolicyEngine interface {
	Evaluate(ctx context.Context, req PolicyRequest) (PolicyDecision, error)
	Approve(ctx context.Context, approvalID string, actor string, note string) error
	Deny(ctx context.Context, approvalID string, actor string, note string) error
	ConsumeApproval(ctx context.Context, approvalID string, expectedParamsHash string) error
}

// ApprovalStore defines SQLite persistence hooks needed by Engine.
type ApprovalStore interface {
	CreateApproval(ctx context.Context, rec core.ApprovalRecord) error
	GetApproval(ctx context.Context, approvalID string) (*core.ApprovalRecord, error)
	UpdateApprovalDecision(ctx context.Context, approvalID, status, note string, decidedAt time.Time) error
	ConsumeApprovalAtomic(ctx context.Context, approvalID, expectedParamsHash string, now time.Time) (bool, error)
	ExpireApproval(ctx context.Context, approvalID string) error
	GetActiveProfile(ctx context.Context) (*core.ProfileRecord, error)
}

// Engine implements PolicyEngine with deny-by-default rules and out-of-band approvals.
type Engine struct {
	store       ApprovalStore
	ttl         time.Duration
	now         func() time.Time
	allowedActs map[string]contracts.Scope
}

// NewEngine creates a PolicyEngine with default action-to-scope registry.
func NewEngine(store ApprovalStore, ttl time.Duration) *Engine {
	if ttl <= 0 {
		ttl = DefaultApprovalTTL
	}
	return &Engine{
		store: store,
		ttl:   ttl,
		now:   func() time.Time { return time.Now().UTC() },
		allowedActs: map[string]contracts.Scope{
			"status.read":          contracts.ScopeRead,
			"provider.list":        contracts.ScopeRead,
			"provider.status":      contracts.ScopeRead,
			"proxy.list":           contracts.ScopeRead,
			"proxy.session":        contracts.ScopeRead,
			"proxy.test":           contracts.ScopeRead,
			"diag.run":             contracts.ScopeRead,
			"diag.history":         contracts.ScopeRead,
			"approval.list":        contracts.ScopeRead,
			"audit.verify":         contracts.ScopeRead,
			"audit.anchor":         contracts.ScopeRead,
			"usage.read":           contracts.ScopeRead,
			"provider.add":         contracts.ScopeWrite,
			"client.create":        contracts.ScopeWrite,
			"proxy.create":         contracts.ScopeWrite,
			"proxy.import":         contracts.ScopeWrite,
			"profile.import":       contracts.ScopeWrite,
			"profile.list":         contracts.ScopeRead,
			"profile.export":       contracts.ScopeRead,
			"proxy.exec":           contracts.ScopeWrite,
			"broker.session_open":  contracts.ScopeWrite,
			"broker.session_close": contracts.ScopeWrite,
			"profile.update":       contracts.ScopeWrite,
			"client.delete":        contracts.ScopeDestructive,
			"proxy.delete":         contracts.ScopeDestructive,
			"provider.remove":      contracts.ScopeDestructive,
			"vault.rotate":         contracts.ScopeDestructive,
		},
	}
}

// WithClock overrides the clock for deterministic TTL testing.
func (e *Engine) WithClock(now func() time.Time) {
	if now != nil {
		e.now = now
	}
}

// IsMCPActor reports whether actor represents an untrusted MCP client identity
// (case-insensitive and whitespace-trimmed to prevent bypasses like "MCP:foo").
func IsMCPActor(actor string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(actor)), "mcp:")
}

func (e *Engine) Evaluate(ctx context.Context, req PolicyRequest) (PolicyDecision, error) {
	if !req.Scope.Valid() {
		return PolicyDecision{Outcome: DecisionDeny, Reason: "invalid policy scope"}, nil
	}
	expectedScope, mapped := e.allowedActs[req.Action]
	if !mapped {
		return PolicyDecision{Outcome: DecisionDeny, Reason: "action denied by default"}, nil
	}
	if expectedScope != req.Scope {
		return PolicyDecision{Outcome: DecisionDeny, Reason: "action scope mismatch"}, nil
	}

	if req.Scope == contracts.ScopeRead {
		return PolicyDecision{Outcome: DecisionAllow, Reason: "read scope permitted"}, nil
	}

	reqActor := strings.TrimSpace(req.Actor)
	if reqActor == "" {
		reqActor = "cli:local"
	}
	interactive := req.Interactive && !IsMCPActor(reqActor)

	strictMode := false
	if e.store != nil {
		if prof, err := e.store.GetActiveProfile(ctx); err == nil && prof != nil && prof.PolicyMode == "strict" {
			strictMode = true
		}
	}

	// Write actions are allowed interactively unless strict mode or explicit approval is active.
	if req.Scope == contracts.ScopeWrite && interactive && !strictMode && req.ApprovalID == "" {
		return PolicyDecision{Outcome: DecisionAllow, Reason: "interactive write permitted"}, nil
	}

	// Non-interactive write, strict write, and ALL destructive actions require an approval.
	if req.ApprovalID == "" {
		return e.createPendingApproval(ctx, req, reqActor)
	}

	if e.store == nil {
		return PolicyDecision{Outcome: DecisionDeny, Reason: "approval store unavailable"}, nil
	}

	rec, err := e.store.GetApproval(ctx, req.ApprovalID)
	if err != nil {
		return PolicyDecision{}, err
	}
	if rec == nil {
		return PolicyDecision{Outcome: DecisionDeny, Reason: "approval not found"}, nil
	}

	now := e.now().UTC()
	if !now.Before(rec.ExpiresAt) {
		if rec.Status == "pending" || rec.Status == "approved" {
			_ = e.store.ExpireApproval(ctx, rec.ApprovalID)
		}
		return PolicyDecision{Outcome: DecisionDeny, Reason: "approval expired"}, nil
	}

	if rec.Status != "approved" {
		return PolicyDecision{Outcome: DecisionDeny, Reason: "approval is not in approved state"}, nil
	}
	if rec.Action != req.Action || rec.Scope != req.Scope || rec.TargetRef != req.TargetID {
		return PolicyDecision{Outcome: DecisionDeny, Reason: "approval target or action mismatch"}, nil
	}
	// Prevent MCP actors from hijacking approvals belonging to other actors or local operators.
	if IsMCPActor(reqActor) && reqActor != strings.TrimSpace(rec.RequestedBy) {
		return PolicyDecision{Outcome: DecisionDeny, Reason: "approval actor mismatch"}, nil
	}
	if IsMCPActor(rec.RequestedBy) && reqActor != strings.TrimSpace(rec.RequestedBy) {
		return PolicyDecision{Outcome: DecisionDeny, Reason: "approval actor mismatch"}, nil
	}
	if rec.ParamsHash != req.ParamsHash {
		return PolicyDecision{Outcome: DecisionDeny, Reason: "approval params_hash mismatch"}, nil
	}

	return PolicyDecision{
		Outcome:    DecisionAllow,
		Reason:     "approved out-of-band",
		ApprovalID: rec.ApprovalID,
		ParamsHash: rec.ParamsHash,
		ExpiresAt:  &rec.ExpiresAt,
	}, nil
}

func (e *Engine) Approve(ctx context.Context, approvalID string, actor string, note string) error {
	if e.store == nil {
		return pberrors.NewGeneral("approval store unavailable", nil)
	}
	if strings.TrimSpace(approvalID) == "" || strings.TrimSpace(actor) == "" {
		return pberrors.NewValidation("approval_id and actor are required", nil)
	}
	// Prevent non-human/MCP callers from ever approving any request.
	if IsMCPActor(actor) {
		return pberrors.NewPolicyDenied("out-of-band approval required; MCP caller cannot approve")
	}

	rec, err := e.store.GetApproval(ctx, approvalID)
	if err != nil {
		return pberrors.NewGeneral("failed to query approval", err)
	}
	if rec == nil {
		return pberrors.NewNotFound("approval not found")
	}
	now := e.now().UTC()
	if !now.Before(rec.ExpiresAt) {
		_ = e.store.ExpireApproval(ctx, approvalID)
		return pberrors.NewApprovalInvalid("approval expired")
	}
	if rec.Status != "pending" {
		return pberrors.NewApprovalInvalid("approval is not pending")
	}
	if IsMCPActor(rec.RequestedBy) && strings.EqualFold(strings.TrimSpace(actor), strings.TrimSpace(rec.RequestedBy)) {
		return pberrors.NewPolicyDenied("out-of-band approval required; MCP caller cannot approve")
	}
	return e.store.UpdateApprovalDecision(ctx, approvalID, "approved", note, now)
}

func (e *Engine) Deny(ctx context.Context, approvalID string, actor string, note string) error {
	if e.store == nil {
		return pberrors.NewGeneral("approval store unavailable", nil)
	}
	if strings.TrimSpace(approvalID) == "" || strings.TrimSpace(actor) == "" {
		return pberrors.NewValidation("approval_id and actor are required", nil)
	}
	if IsMCPActor(actor) {
		return pberrors.NewPolicyDenied("MCP caller cannot deny out-of-band approvals")
	}
	rec, err := e.store.GetApproval(ctx, approvalID)
	if err != nil {
		return pberrors.NewGeneral("failed to query approval", err)
	}
	if rec == nil {
		return pberrors.NewNotFound("approval not found")
	}
	now := e.now().UTC()
	if !now.Before(rec.ExpiresAt) {
		_ = e.store.ExpireApproval(ctx, approvalID)
		return pberrors.NewApprovalInvalid("approval expired")
	}
	if rec.Status != "pending" {
		return pberrors.NewApprovalInvalid("approval is not pending")
	}
	return e.store.UpdateApprovalDecision(ctx, approvalID, "denied", note, now)
}

func (e *Engine) ConsumeApproval(ctx context.Context, approvalID string, expectedParamsHash string) error {
	if e.store == nil {
		return pberrors.NewGeneral("approval store unavailable", nil)
	}
	ok, err := e.store.ConsumeApprovalAtomic(ctx, approvalID, expectedParamsHash, e.now().UTC())
	if err != nil {
		return pberrors.NewGeneral("failed to consume approval", err)
	}
	if !ok {
		return pberrors.NewApprovalInvalid("approval invalid, expired, params_hash mismatched, or already consumed")
	}
	return nil
}

func (e *Engine) createPendingApproval(ctx context.Context, req PolicyRequest, requestedBy string) (PolicyDecision, error) {
	if e.store == nil {
		return PolicyDecision{Outcome: DecisionDeny, Reason: "approval store unavailable"}, nil
	}
	if req.ParamsHash == "" {
		return PolicyDecision{}, pberrors.NewValidation("params_hash required for approval creation", nil)
	}

	now := e.now().UTC()
	exp := now.Add(e.ttl)
	id := randomApprovalID()

	rec := core.ApprovalRecord{
		ApprovalID:  id,
		Action:      req.Action,
		Scope:       req.Scope,
		TargetRef:   req.TargetID,
		ParamsHash:  req.ParamsHash,
		RequestedBy: requestedBy,
		Status:      "pending",
		CreatedAt:   now,
		ExpiresAt:   exp,
	}
	if err := e.store.CreateApproval(ctx, rec); err != nil {
		return PolicyDecision{}, err
	}
	return PolicyDecision{
		Outcome:    DecisionRequireApproval,
		Reason:     "out-of-band approval required",
		ApprovalID: id,
		ParamsHash: req.ParamsHash,
		ExpiresAt:  &exp,
	}, nil
}

func randomApprovalID() string {
	buf := make([]byte, 12)
	_, _ = io.ReadFull(rand.Reader, buf)
	return "apr_" + hex.EncodeToString(buf)
}
