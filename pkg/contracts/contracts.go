package contracts

import "time"

// SchemaVersion identifies the structured CLI/control JSON envelope contract.
const SchemaVersion = "proxybridge/v1"

// TimestampFormat is fixed-width UTC RFC3339Nano so SQLite string comparisons
// and audit hash round-trips remain strictly deterministic.
const TimestampFormat = "2006-01-02T15:04:05.000000000Z"

// TimestampLayout returns the canonical UTC timestamp layout.
func TimestampLayout() string {
	return TimestampFormat
}

// ExitCode defines fixed, deterministic process exit codes.
type ExitCode int

const (
	ExitSuccess          ExitCode = 0
	ExitGeneralError     ExitCode = 1
	ExitUsageValidation  ExitCode = 2
	ExitPolicyOrApproval ExitCode = 3
	ExitProviderNetwork  ExitCode = 4
	ExitUnsupported      ExitCode = 5
)

// Scope defines the deny-by-default authorization classification for an action.
type Scope string

const (
	ScopeRead        Scope = "read"
	ScopeWrite       Scope = "write"
	ScopeDestructive Scope = "destructive"
)

// Valid reports whether s is a recognized policy scope.
func (s Scope) Valid() bool {
	switch s {
	case ScopeRead, ScopeWrite, ScopeDestructive:
		return true
	default:
		return false
	}
}

// ResponseEnvelope is the canonical JSON output wrapper emitted by ProxyBridge.
type ResponseEnvelope struct {
	SchemaVersion string           `json:"schema_version"`
	OK            bool             `json:"ok"`
	Command       string           `json:"command"`
	RequestID     string           `json:"request_id"`
	Timestamp     time.Time        `json:"timestamp"`
	Data          any              `json:"data,omitempty"`
	Approval      *PendingApproval `json:"approval,omitempty"`
	Error         *ErrorDetail     `json:"error,omitempty"`
}

// PendingApproval describes an out-of-band approval challenge returned with exit code 3.
type PendingApproval struct {
	Status     string    `json:"status"` // always "pending_approval"
	ApprovalID string    `json:"approval_id"`
	Action     string    `json:"action"`
	Scope      Scope     `json:"scope"`
	ParamsHash string    `json:"params_hash"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// ErrorDetail carries a sanitized, allowlisted error payload without secret leakage.
type ErrorDetail struct {
	Code           string `json:"code"`
	Message        string `json:"message"`
	Retryable      bool   `json:"retryable"`
	CorrelationTag string `json:"correlation_tag,omitempty"`
}

// VersionInfo is the allowlisted DTO for `proxybridge version`.
type VersionInfo struct {
	Version    string `json:"version"`
	Commit     string `json:"commit"`
	GoVersion  string `json:"go_version"`
	GOOS       string `json:"goos"`
	GOARCH     string `json:"goarch"`
	CGOEnabled bool   `json:"cgo_enabled"`
	Driver     string `json:"sqlite_driver"`
}

// StatusSummary is the allowlisted DTO for `proxybridge status`.
type StatusSummary struct {
	DBPath           string `json:"db_path"`
	VaultPath        string `json:"vault_path"`
	VaultInitialized bool   `json:"vault_initialized"`
	VaultUnlocked    bool   `json:"vault_unlocked"`
	ActiveProfile    string `json:"active_profile"`
	ProviderCount    int    `json:"provider_count"`
	ProxyCount       int    `json:"proxy_count"`
	PendingApprovals int    `json:"pending_approvals"`
	PendingJournal   int    `json:"pending_journal"`
}

// ProviderSummary is the strictly allowlisted DTO for provider output (no auth_ref/secrets).
type ProviderSummary struct {
	ID           string          `json:"id"`
	Kind         string          `json:"kind"`
	DisplayName  string          `json:"display_name"`
	Status       string          `json:"status"`
	Capabilities map[string]bool `json:"capabilities,omitempty"`
	CreatedAt    time.Time       `json:"created_at"`
	UpdatedAt    time.Time       `json:"updated_at"`
}

// ProxySummary is the strictly allowlisted DTO for proxy output (no cred_ref/credentials).
type ProxySummary struct {
	ProxyID        string    `json:"proxy_id"`
	ProviderID     string    `json:"provider_id"`
	Track          string    `json:"track"`
	ExternalID     string    `json:"external_id,omitempty"`
	CorrelationTag string    `json:"correlation_tag"`
	Protocol       string    `json:"protocol"`
	LocationCode   string    `json:"location_code,omitempty"`
	Label          string    `json:"label,omitempty"`
	Status         string    `json:"status"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// AuditVerifyResult is the allowlisted DTO for `proxybridge audit verify`.
type AuditVerifyResult struct {
	Valid         bool   `json:"valid"`
	CheckedCount  int64  `json:"checked_count"`
	LastSeq       int64  `json:"last_seq"`
	LastEntryHash string `json:"last_entry_hash,omitempty"`
	BrokenAtSeq   *int64 `json:"broken_at_seq,omitempty"`
	FailureReason string `json:"failure_reason,omitempty"`
}

// AuditAnchor is the allowlisted DTO for `proxybridge audit anchor`: it exposes the
// latest chain position so an operator can store it outside the database and later
// detect truncation or a full re-chain.
type AuditAnchor struct {
	Seq          int64     `json:"seq"`
	EntryHash    string    `json:"entry_hash"`
	Timestamp    time.Time `json:"timestamp,omitempty"`
	CheckedCount int64     `json:"checked_count"`
}

// ProviderStatusSummary is the strictly allowlisted DTO for `proxybridge provider status`.
type ProviderStatusSummary struct {
	ID                  string          `json:"id"`
	Kind                string          `json:"kind"`
	DisplayName         string          `json:"display_name"`
	Status              string          `json:"status"`
	PlanLabel           string          `json:"plan_label"`
	Pro                 bool            `json:"pro"`
	ProFeaturesEnforced bool            `json:"pro_features_enforced"`
	Capabilities        map[string]bool `json:"capabilities"`
	RemoteClientCount   int             `json:"remote_client_count"`
	APIKeyCount         int             `json:"api_key_count"`
	CheckedAt           time.Time       `json:"checked_at"`
}

// ProxyTestResult is the strictly allowlisted DTO for `proxybridge proxy test`.
type ProxyTestResult struct {
	ProxyID   string    `json:"proxy_id"`
	Protocol  string    `json:"protocol"`
	Reachable bool      `json:"reachable"`
	LatencyMS int64     `json:"latency_ms"`
	ExitIP    string    `json:"exit_ip,omitempty"`
	CheckedAt time.Time `json:"checked_at"`
}

// ApprovalSummary is the allowlisted DTO for `proxybridge approval list/approve`.
type ApprovalSummary struct {
	ApprovalID   string     `json:"approval_id"`
	Action       string     `json:"action"`
	Scope        Scope      `json:"scope"`
	TargetRef    string     `json:"target_ref"`
	ParamsHash   string     `json:"params_hash"`
	RequestedBy  string     `json:"requested_by"`
	Status       string     `json:"status"`
	CreatedAt    time.Time  `json:"created_at"`
	ExpiresAt    time.Time  `json:"expires_at"`
	DecidedAt    *time.Time `json:"decided_at,omitempty"`
	ConsumedAt   *time.Time `json:"consumed_at,omitempty"`
	DecisionNote string     `json:"decision_note,omitempty"`
}

// DiagnosticsSampleResult is a single probe attempt summary.
type DiagnosticsSampleResult struct {
	SampleIndex int    `json:"sample_index"`
	Success     bool   `json:"success"`
	HTTPStatus  int    `json:"http_status,omitempty"`
	LatencyMS   int64  `json:"latency_ms"`
	FailureKind string `json:"failure_kind,omitempty"`
}

// DNSCheckResult is the allowlisted DNS & optional DNS leak check summary.
type DNSCheckResult struct {
	Hostname         string   `json:"hostname"`
	ResolvedAddrs    []string `json:"resolved_addrs,omitempty"`
	Success          bool     `json:"success"`
	LatencyMS        int64    `json:"latency_ms"`
	LeakChecked      bool     `json:"leak_checked"`
	LeakEndpointUsed bool     `json:"leak_endpoint_used"`
	LeakDNSIP        string   `json:"leak_dns_ip,omitempty"`
	LeakRisk         string   `json:"leak_risk,omitempty"`
	ErrorSummary     string   `json:"error_summary,omitempty"`
}

// DiagnosticsReport is the strictly allowlisted DTO for `proxybridge diag check/direct`.
type DiagnosticsReport struct {
	RunID             string                    `json:"run_id"`
	Mode              string                    `json:"mode"` // "direct" | "proxy"
	ProxyID           string                    `json:"proxy_id,omitempty"`
	Status            string                    `json:"status"` // "healthy" | "degraded" | "unreachable"
	SamplesRequested  int                       `json:"samples_requested"`
	SamplesSucceeded  int                       `json:"samples_succeeded"`
	SuccessRate       float64                   `json:"success_rate"`
	MinMS             int64                     `json:"min_ms"`
	AvgMS             int64                     `json:"avg_ms"`
	MaxMS             int64                     `json:"max_ms"`
	JitterMS          int64                     `json:"jitter_ms"`
	HTTPStatus        int                       `json:"http_status,omitempty"`
	FailureKind       string                    `json:"failure_kind,omitempty"`
	Samples           []DiagnosticsSampleResult `json:"samples,omitempty"`
	ExitIP            string                    `json:"exit_ip,omitempty"`
	DirectExitIP      string                    `json:"direct_exit_ip,omitempty"`
	DirectVsProxyDiff *bool                     `json:"direct_vs_proxy_diff,omitempty"`
	DNS               *DNSCheckResult           `json:"dns,omitempty"`
	ErrorSummary      string                    `json:"error_summary,omitempty"`
	CheckedAt         time.Time                 `json:"checked_at"`
}

// DiagnosticsHistoryItem is the strictly allowlisted DTO for `proxybridge diag history`.
type DiagnosticsHistoryItem struct {
	ID           string    `json:"id"`
	ProxyID      string    `json:"proxy_id,omitempty"`
	Mode         string    `json:"mode"`
	Status       string    `json:"status"`
	LatencyAvgMS int64     `json:"latency_avg_ms"`
	SuccessRate  float64   `json:"success_rate"`
	ExitIP       string    `json:"exit_ip,omitempty"`
	ErrorSummary string    `json:"error_summary,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
}

// ProfileSummary is the allowlisted DTO for `proxybridge profile list` (never emits secrets).
type ProfileSummary struct {
	ID           string         `json:"id"`
	ProviderID   string         `json:"provider_id"`
	Protocol     string         `json:"protocol"`
	Label        string         `json:"label"`
	Status       string         `json:"status"`
	SafeMetadata map[string]any `json:"metadata,omitempty"`
	CreatedAt    time.Time      `json:"created_at"`
	UpdatedAt    time.Time      `json:"updated_at"`
}

// ProfileExportResult is the redacted output for `proxybridge profile export`.
type ProfileExportResult struct {
	ID             string         `json:"id"`
	ProviderID     string         `json:"provider_id"`
	Protocol       string         `json:"protocol"`
	Label          string         `json:"label"`
	SafeMetadata   map[string]any `json:"metadata,omitempty"`
	RedactedConfig string         `json:"redacted_config"`
	ExportedAt     time.Time      `json:"exported_at"`
}

// BrokerSessionInfo describes an active ephemeral 127.0.0.1 forwarder session.
// LocalProxyURL holds ONLY short-lived local session credentials, NEVER upstream secrets.
type BrokerSessionInfo struct {
	SessionID     string    `json:"session_id"`
	ProxyID       string    `json:"proxy_id"`
	LocalProxyURL string    `json:"local_proxy_url"`
	ListenAddr    string    `json:"listen_addr"`
	Status        string    `json:"status"`
	ExpiresAt     time.Time `json:"expires_at"`
}

// NewSuccessEnvelope builds a canonical success JSON envelope.
func NewSuccessEnvelope(command, requestID string, now time.Time, data any) ResponseEnvelope {
	return ResponseEnvelope{
		SchemaVersion: SchemaVersion,
		OK:            true,
		Command:       command,
		RequestID:     requestID,
		Timestamp:     now.UTC(),
		Data:          data,
	}
}

// NewErrorEnvelope builds a canonical error JSON envelope.
func NewErrorEnvelope(command, requestID string, now time.Time, errDetail *ErrorDetail, approval *PendingApproval) ResponseEnvelope {
	return ResponseEnvelope{
		SchemaVersion: SchemaVersion,
		OK:            false,
		Command:       command,
		RequestID:     requestID,
		Timestamp:     now.UTC(),
		Approval:      approval,
		Error:         errDetail,
	}
}
