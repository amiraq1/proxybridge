package core

import (
	"context"
	"io"
	"time"

	"proxybridge/pkg/contracts"
	"proxybridge/pkg/provider"
)

// JournalState tracks the lifecycle of a mutating operation in operation_journal.
type JournalState string

const (
	JournalIntent     JournalState = "intent"
	JournalSent       JournalState = "sent"
	JournalConfirmed  JournalState = "confirmed"
	JournalReconciled JournalState = "reconciled"
	JournalFailed     JournalState = "failed"
	JournalAborted    JournalState = "aborted"
)

type JournalIntentInput struct {
	ID             string
	CorrelationTag string
	ProviderID     string
	Operation      string
	ResourceKind   string
	ParamsHash     string
}

type JournalEntry struct {
	ID             string
	CorrelationTag string
	ProviderID     string
	Operation      string
	ResourceKind   string
	ExternalID     string
	ParamsHash     string
	State          JournalState
	LastErrorCode  string
	LastErrorMsg   string
	AttemptCount   int
	CreatedAt      time.Time
	SentAt         *time.Time
	ConfirmedAt    *time.Time
	UpdatedAt      time.Time
}

// OperationJournal records intent -> sent -> confirmed transitions for safe reconciliation.
type OperationJournal interface {
	BeginIntent(ctx context.Context, input JournalIntentInput) (JournalEntry, error)
	MarkSent(ctx context.Context, id string) error
	MarkConfirmed(ctx context.Context, id string, externalID string, reconciled bool) error
	MarkFailed(ctx context.Context, id string, errCode string, sanitizedMsg string) error
	MarkAborted(ctx context.Context, id string, reason string) error
	FindByCorrelationTag(ctx context.Context, providerID string, tag string) (*JournalEntry, error)
	ListPendingReconciliation(ctx context.Context, providerID string) ([]JournalEntry, error)
}

// DecisionOutcome is returned by PolicyEngine.Evaluate.
type DecisionOutcome string

const (
	DecisionAllow           DecisionOutcome = "allow"
	DecisionDeny            DecisionOutcome = "deny"
	DecisionRequireApproval DecisionOutcome = "require_approval"
)

type PolicyRequest struct {
	Actor       string
	Command     string
	Action      string
	Scope       contracts.Scope
	TargetID    string
	ParamsHash  string
	ApprovalID  string
	Interactive bool
}

type PolicyDecision struct {
	Outcome    DecisionOutcome
	Reason     string
	ApprovalID string
	ParamsHash string
	ExpiresAt  *time.Time
}

// PolicyEngine enforces deny-by-default authorization and out-of-band approvals.
type PolicyEngine interface {
	Evaluate(ctx context.Context, req PolicyRequest) (PolicyDecision, error)
	Approve(ctx context.Context, approvalID string, actor string, note string) error
	Deny(ctx context.Context, approvalID string, actor string, note string) error
	ConsumeApproval(ctx context.Context, approvalID string, expectedParamsHash string) error
}

type AuditEvent struct {
	EventID     string
	Timestamp   time.Time
	Actor       string
	Command     string
	Scope       contracts.Scope
	Action      string
	TargetID    string
	ApprovalID  string
	Outcome     string // "success" | "denied" | "pending_approval" | "error"
	DetailsJSON string
}

type AuditRecord struct {
	Seq int64
	AuditEvent
	PrevHash  string
	EntryHash string
}

type AuditFilter struct {
	SinceSeq int64
	Limit    int
	Action   string
	Outcome  string
}

type ChainVerification struct {
	Valid         bool
	CheckedCount  int64
	LastSeq       int64
	LastEntryHash string
	BrokenAtSeq   *int64
	FailureReason string
}

// AuditLogger writes and verifies the append-only SHA-256 hash-chained audit trail.
type AuditLogger interface {
	Append(ctx context.Context, event AuditEvent) (AuditRecord, error)
	VerifyChain(ctx context.Context) (ChainVerification, error)
	Query(ctx context.Context, filter AuditFilter) ([]AuditRecord, error)
}

// SecretVault is the core port implemented structurally by secrets.VaultStore.
type SecretVault interface {
	IsInitialized(ctx context.Context) (bool, error)
	IsUnlocked() bool
	Init(ctx context.Context, passphrase []byte) error
	Unlock(ctx context.Context, passphrase []byte) error
	Lock() error
	Set(ctx context.Context, key string, plaintext []byte) error
	Get(ctx context.Context, key string) ([]byte, error)
	Delete(ctx context.Context, key string) error
	RotateMasterKey(ctx context.Context, oldPassphrase, newPassphrase []byte) error
}

type ProviderRecord struct {
	ID           string
	Kind         string
	DisplayName  string
	AuthRef      string
	Capabilities provider.CapabilitySet
	Status       string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

type ProxyRecord struct {
	ID             string
	ProviderID     string
	Track          provider.Track
	ExternalID     string
	CorrelationTag string
	Protocol       provider.Protocol
	LocationCode   string
	Label          string
	CredRef        string
	Status         string
	MetadataJSON   string
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

type ApprovalRecord struct {
	ApprovalID   string
	Action       string
	Scope        contracts.Scope
	TargetRef    string
	ParamsHash   string
	RequestedBy  string
	Status       string
	CreatedAt    time.Time
	ExpiresAt    time.Time
	DecidedAt    *time.Time
	ConsumedAt   *time.Time
	DecisionNote string
}

type ProfileRecord struct {
	ID                 string
	Name               string
	DefaultProviderID  string
	DefaultProxyID     string
	PolicyMode         string
	BrokerMode         string
	AllowedEgressCIDRs []string
	IsActive           bool
	CreatedAt          time.Time
	UpdatedAt          time.Time
}

type Repository interface {
	SaveProvider(ctx context.Context, rec ProviderRecord) error
	GetProvider(ctx context.Context, id string) (*ProviderRecord, error)
	ListProviders(ctx context.Context) ([]ProviderRecord, error)

	SaveProxy(ctx context.Context, rec ProxyRecord) error
	UpdateProxyStatus(ctx context.Context, id, status, externalID, credRef string) error
	UpdateProxyImported(ctx context.Context, id, status, externalID, credRef string, protocol provider.Protocol, label, metadataJSON string) error
	GetProxy(ctx context.Context, id string) (*ProxyRecord, error)
	ListProxies(ctx context.Context, providerID string) ([]ProxyRecord, error)

	GetActiveProfile(ctx context.Context) (*ProfileRecord, error)
	SaveProfile(ctx context.Context, rec ProfileRecord) error

	GetApproval(ctx context.Context, approvalID string) (*ApprovalRecord, error)
	ListApprovals(ctx context.Context, status string) ([]ApprovalRecord, error)
	CountPendingApprovals(ctx context.Context, now time.Time) (int, error)

	SaveDiagnosticsRun(ctx context.Context, rec DiagnosticsRunRecord) error
	ListDiagnosticsRuns(ctx context.Context, proxyID string, limit int) ([]DiagnosticsRunRecord, error)
}

// DiagnosticsRunRecord persists sanitized diagnostics execution summaries in SQLite.
type DiagnosticsRunRecord struct {
	ID           string
	ProxyID      string
	Mode         string
	Status       string
	LatencyAvgMS int64
	SuccessRate  float64
	ExitIP       string
	ErrorSummary string
	CreatedAt    time.Time
}

// DiagnosticsConfig configures a modular network diagnostics execution.
type DiagnosticsConfig struct {
	RunID           string
	ProxyID         string
	TargetURL       string
	IPEndpoint      string
	DNSHost         string
	CheckDNSLeak    bool
	DNSLeakEndpoint string
	Samples         int
	Timeout         time.Duration
	CompareDirect   bool
}

// DiagnosticsRunner executes modular reachability, latency, IP, DNS, and stability checks.
type DiagnosticsRunner interface {
	Run(ctx context.Context, cred *provider.ResolvedCredential, cfg DiagnosticsConfig) (contracts.DiagnosticsReport, error)
}

// ConnectivityReport contains allowlisted connectivity & exit IP telemetry.
type ConnectivityReport struct {
	Reachable bool
	LatencyMS int64
	ExitIP    string
	CheckedAt time.Time
}

// ProxyTester tests upstream proxy reachability without returning raw credentials.
type ProxyTester interface {
	TestConnectivity(ctx context.Context, cred provider.ResolvedCredential, checkURL string) (ConnectivityReport, error)
}

// EgressCIDRProxyTester is optionally implemented by ProxyTester to apply profile allowed_egress_cidrs.
type EgressCIDRProxyTester interface {
	WithTesterAllowedCIDRs(cidrs []string) ProxyTester
}

// ProxyBroker executes a command through an authenticated local forwarder.
type ProxyBroker interface {
	ExecWithProxy(ctx context.Context, cred provider.ResolvedCredential, cmdName string, args []string, stdout, stderr io.Writer) (int, error)
}

// EgressCIDRProxyBroker is optionally implemented by ProxyBroker to apply profile allowed_egress_cidrs.
type EgressCIDRProxyBroker interface {
	WithBrokerAllowedCIDRs(cidrs []string) ProxyBroker
}

// EgressCIDRDiagnosticsRunner is optionally implemented by DiagnosticsRunner to apply profile allowed_egress_cidrs.
type EgressCIDRDiagnosticsRunner interface {
	WithRunnerAllowedCIDRs(cidrs []string) DiagnosticsRunner
}

// BrokerSessionMeta identifies an active ephemeral forwarder session and its owner.
type BrokerSessionMeta struct {
	SessionID  string
	ProxyID    string
	OwnerActor string
	ExpiresAt  time.Time
}

// SessionBroker manages short-lived, authenticated 127.0.0.1 forwarder sessions.
type SessionBroker interface {
	OpenSession(ctx context.Context, proxyID, ownerActor string, cred provider.ResolvedCredential, ttl time.Duration) (contracts.BrokerSessionInfo, error)
	LookupOwner(sessionID string) (BrokerSessionMeta, bool)
	CloseSession(sessionID string) (contracts.BrokerSessionInfo, error)
}

// EgressCIDRSessionBroker is optionally implemented by SessionBroker to apply profile allowed_egress_cidrs.
type EgressCIDRSessionBroker interface {
	SetAllowedCIDRStrings(cidrs []string)
}

// Sanitizer defines the port for scrubbing untrusted provider strings.
type Sanitizer interface {
	SanitizeExternalID(raw string) (string, error)
	SanitizeLocationCode(raw string) (string, error)
	SanitizeLabel(raw string) string
	SanitizeErrorMessage(raw string) string
}
