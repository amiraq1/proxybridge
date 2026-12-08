# RFC-001: ProxyBridge Architecture Baseline

- **Status:** Implemented Baseline (evolving from original Phase M0 spec)
- **Target Module:** `proxybridge`
- **Go Version:** Go 1.26.0+ (`go.mod`; `CGO_ENABLED=0` pure-Go builds; CI verified on Go `1.27.x`)
- **CLI Framework:** `github.com/spf13/cobra`
- **Persistence Driver:** `modernc.org/sqlite` (pure Go; `mattn/go-sqlite3` is prohibited)

---

## 1. Goals & Non-Negotiable Architectural Decisions

ProxyBridge is a **Local-First, Zero-Trust, Modular Hexagonal** network and proxy management CLI written in Go.

1. **Single Binary Architecture:**
   - The sole deliverable binary is `proxybridge`.
   - Future server/protocol modes (e.g., `proxybridge mcp`, future `proxybridge serve` over Unix socket) MUST be implemented as Cobra subcommands inside `proxybridge`, never as separate binaries.
2. **No Background Daemon in v0.1:**
   - v0.1 CLI invocations open SQLite directly in WAL mode, execute the requested operation, write audit/journal entries, and exit.
   - When an ephemeral local proxy forwarder is required (`proxybridge exec` or explicit foreground forward session), its lifetime is bound strictly to that invocation.
   - Any future persistent local control channel MUST bind a **Unix domain socket with `0600` permissions** inside a `0700` directory and MUST NOT expose a default TCP port.
3. **Pure Go (`CGO_ENABLED=0`) Multi-Platform Build:**
   - Primary targets: Termux (`android/arm64`), Linux (`amd64`, `arm64`), macOS (`amd64`, `arm64`), Windows (`amd64`, `arm64`).
   - All dependencies (SQLite, Argon2id, XChaCha20-Poly1305, CLI, HTTP) must compile cleanly with `CGO_ENABLED=0`.
   - SQLite driver MUST be `modernc.org/sqlite`. `mattn/go-sqlite3` is explicitly forbidden.
4. **Zero-Trust Secret Isolation:**
   - Raw provider tokens, proxy credentials, and WireGuard private keys never leave `SecretStore` in plaintext except inside tightly scoped local execution/forwarder memory or outbound provider auth headers.
   - AI agents and MCP clients interact solely via opaque `proxy_id` identifiers.

---

## 2. Hexagonal Architecture & Repository Layout

ProxyBridge follows Ports & Adapters (Hexagonal Architecture). Dependencies point strictly **inward** toward `internal/core`, `pkg/provider`, and `pkg/contracts`.

```text
                +-------------------------------------+
                |          cmd/proxybridge            |
                |  Cobra CLI, Flag/JSON I/O, Wiring   |
                +------------------+------------------+
                                   |
          +------------------------+------------------------+
          |                        |                        |
          v                        v                        v
+-------------------+   +---------------------+   +--------------------+
| internal/policy   |   |    internal/core    |   |  internal/audit    |
| PolicyEngine      |-->| Use Cases, Broker,  |<--| Hash-Chained Audit |
| Allowlist/Sanit.  |   | Reconciler, Ports   |   +---------+----------+
+-------------------+   +----+-----+-----+----+             |
                             |     |     |                  |
           +-----------------+     |     +----------+       |
           v                       v                v       v
+--------------------+  +--------------------+  +--------------------+
| internal/secrets   |  |  pkg/provider      |  | internal/storage   |
| Argon2id+XChaCha20 |  |  Provider Port,    |  | modernc.org/sqlite |
| (+future Keychain/ |  |  Capabilities,     |  | DDL, Journal, Repo |
|  Android Keystore) |  |  ErrUnsupported    |  +--------------------+
+--------------------+  +---------+----------+
                                  ^
                                  | implements
                        +---------+----------+
                        | internal/providers |
                        |     /urnetwork     |
                        | 3-Track Adapter    |
                        +--------------------+
```

### Repository Directory Layout

| Path | Layer | Responsibility | Allowed Dependencies |
| --- | --- | --- | --- |
| `cmd/proxybridge` | Driving Adapter / Composition Root | Cobra command tree, CLI validation, JSON/text rendering, exit code mapping, dependency wiring. | `internal/*`, `pkg/*`, `github.com/spf13/cobra` |
| `internal/core` | Domain & Application Core | Use-case orchestration, state reconciliation (`intent -> sent -> confirmed`), credential broker coordination, port definitions. | Go stdlib, `pkg/provider`, `pkg/contracts` |
| `internal/providers/urnetwork` | Driven Adapter (Provider) | URnetwork integration implementing `pkg/provider.Provider` with strict 3-track separation (Operator API, Hosted Proxy, SDK). | Go stdlib, `pkg/provider`, `pkg/contracts` |
| `internal/secrets` | Driven Adapter (Secrets) | `SecretStore` backends: default local encrypted vault (`Argon2id` + `XChaCha20-Poly1305`), future desktop Keychain, future Android Keystore. | Go stdlib, `golang.org/x/crypto` |
| `internal/storage` | Driven Adapter (Persistence) | SQLite persistence via `modernc.org/sqlite`, migrations, `OperationJournal`, provider/proxy/approval/profile repositories. | Go stdlib, `modernc.org/sqlite`, `internal/core`, `pkg/contracts` |
| `internal/policy` | Security & Policy Adapter | `PolicyEngine` (`read`/`write`/`destructive`, deny-by-default), `params_hash` approval validation, allowlist redaction, untrusted string sanitization. | Go stdlib, `internal/core`, `pkg/contracts` |
| `internal/audit` | Audit Adapter | `AuditLogger` implementing append-only SHA-256 hash-chained `audit_log` writes and chain verification. | Go stdlib, `internal/core`, `pkg/contracts` |
| `pkg/provider` | Public Provider Port & Contracts | `Provider` interface, `Capabilities`, `ErrUnsupported`, track enums, normalized provider DTOs. | Go stdlib |
| `pkg/contracts` | Public CLI & Control Contracts | JSON response envelope (`schema_version`), fixed exit codes, approval payloads, error codes, redaction allowlist structs. | Go stdlib |

**Hard Dependency Rules:**
- `internal/core` MUST NOT import `internal/providers/*`, `internal/storage`, `internal/secrets`, `modernc.org/sqlite`, or `github.com/spf13/cobra`.
- `internal/providers/*` MUST NOT import `internal/storage`, `internal/secrets`, or `internal/audit`.
- `pkg/provider` and `pkg/contracts` MUST remain dependency-light (Go standard library only) so future MCP/UI callers can import contracts without pulling adapters.

---

## 3. Core Types & Exact Go Interface Signatures

> **Implementation Note:** Originally drafted in Phase M0 before implementation; `internal/*`, `pkg/*`, `cmd/proxybridge`, and `pkg/bridge` now implement these interfaces. Where an interface evolves (for example optional `EgressCIDR*` policy checks or streaming audit verification), additive contracts preserve hexagonal decoupling.

### 3.1 Supporting Contract Types (`pkg/contracts` & `pkg/provider`)

```go
package contracts

import "time"

const SchemaVersion = "proxybridge/v1"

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

type Scope string

const (
	ScopeRead        Scope = "read"
	ScopeWrite       Scope = "write"
	ScopeDestructive Scope = "destructive"
)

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

type PendingApproval struct {
	Status     string    `json:"status"` // always "pending_approval"
	ApprovalID string    `json:"approval_id"`
	Action     string    `json:"action"`
	Scope      Scope     `json:"scope"`
	ParamsHash string    `json:"params_hash"`
	ExpiresAt  time.Time `json:"expires_at"`
}

type ErrorDetail struct {
	Code           string `json:"code"`
	Message        string `json:"message"`
	Retryable      bool   `json:"retryable"`
	CorrelationTag string `json:"correlation_tag,omitempty"`
}
```

### 3.2 `Provider` Interface (`pkg/provider`)

```go
package provider

import (
	"context"
	"errors"
	"net"
	"time"
)

var (
	// ErrUnsupported indicates a capability, track, or protocol is not supported
	// by the provider or active plan/track. Maps to ExitUnsupported (5).
	ErrUnsupported = errors.New("provider: unsupported operation")
)

type Track string

const (
	TrackOperatorAPI Track = "operator_api"
	TrackHostedProxy Track = "hosted_proxy"
	TrackSDK         Track = "sdk"
)

type Protocol string

const (
	ProtocolHTTPS     Protocol = "https"
	ProtocolSOCKS5    Protocol = "socks5"
	ProtocolWireGuard Protocol = "wireguard"
	ProtocolSDK       Protocol = "sdk"
)

type Capability string

const (
	CapOperatorAuth          Capability = "operator.auth"
	CapClientList            Capability = "operator.client.list"
	CapClientCreate          Capability = "operator.client.create"
	CapClientDelete          Capability = "operator.client.delete"
	CapHostedProxyList       Capability = "hosted_proxy.list"
	CapHostedProxyCreate     Capability = "hosted_proxy.create"
	CapHostedProxyDelete     Capability = "hosted_proxy.delete"
	CapHostedProxyHTTPS      Capability = "hosted_proxy.protocol.https"
	CapHostedProxySOCKS5     Capability = "hosted_proxy.protocol.socks5"
	CapHostedProxyWireGuard  Capability = "hosted_proxy.protocol.wireguard"
	CapSDKSession            Capability = "sdk.session"
	CapUsageRead             Capability = "account.usage.read"
	CapCorrelationTagMatch   Capability = "reconcile.correlation_tag"
)

type CapabilitySet struct {
	Tracks      []Track             `json:"tracks"`
	Supported   map[Capability]bool `json:"supported"`
	Constraints map[string]string   `json:"constraints,omitempty"`
}

func (c CapabilitySet) Has(cap Capability) bool {
	return c.Supported != nil && c.Supported[cap]
}

type AuthMaterial struct {
	Track  Track
	Secret []byte // Caller-zeroized after use; never persisted in SQLite.
	Meta   map[string]string
}

type AccountStatus struct {
	ProviderKind string
	SubjectID    string
	PlanLabel    string
	VerifiedAt   time.Time
}

type ClientSpec struct {
	CorrelationTag string
	Label          string
	Meta           map[string]string
}

type RemoteClient struct {
	ExternalID     string
	CorrelationTag string
	Label          string
	CreatedAt      time.Time
	Status         string
}

type HostedProxySpec struct {
	CorrelationTag string
	Protocol       Protocol
	LocationCode   string
	Label          string
	ClientID       string
}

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
```

### 3.3 `SecretStore` Interface (`internal/secrets`)

```go
package secrets

import (
	"context"
	"time"
)

type BackendType string

const (
	BackendLocalVault      BackendType = "local_vault"      // Default: Argon2id + XChaCha20-Poly1305
	BackendOSKeychain      BackendType = "os_keychain"      // Future desktop adapter
	BackendAndroidKeystore BackendType = "android_keystore" // Future Android adapter
)

type SecretMeta struct {
	Key       string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// SecretStore isolates encrypted credential persistence from core domain logic.
// Keys are opaque logical references (e.g., "provider/<id>/operator", "proxy/<id>/cred").
type SecretStore interface {
	Backend() BackendType
	IsInitialized(ctx context.Context) (bool, error)
	IsUnlocked() bool

	// Init creates a new store protected by passphrase (ignored by OS-managed stores).
	Init(ctx context.Context, passphrase []byte) error
	Unlock(ctx context.Context, passphrase []byte) error
	Lock() error

	Set(ctx context.Context, key string, plaintext []byte) error
	Get(ctx context.Context, key string) ([]byte, error)
	Delete(ctx context.Context, key string) error
	ListKeys(ctx context.Context, prefix string) ([]SecretMeta, error)
	RotateMasterKey(ctx context.Context, oldPassphrase, newPassphrase []byte) error
}
```

### 3.4 `PolicyEngine` Interface (`internal/policy`)

```go
package policy

import (
	"context"
	"time"

	"proxybridge/pkg/contracts"
)

type DecisionOutcome string

const (
	DecisionAllow           DecisionOutcome = "allow"
	DecisionDeny            DecisionOutcome = "deny"
	DecisionRequireApproval DecisionOutcome = "require_approval"
)

type PolicyRequest struct {
	Actor       string          // e.g., "cli:local", "mcp:client"
	Command     string          // canonical command name, e.g., "proxy.create"
	Action      string          // canonical action identifier
	Scope       contracts.Scope // read | write | destructive
	TargetID    string          // e.g., proxy_id or provider_id
	ParamsHash  string          // SHA-256 hex of canonicalized normalized params
	ApprovalID  string          // optional approval ID supplied by caller
	Interactive bool            // true only when attached to human TTY
}

type PolicyDecision struct {
	Outcome    DecisionOutcome
	Reason     string
	ApprovalID string
	ParamsHash string
	ExpiresAt  *time.Time
}

// PolicyEngine enforces deny-by-default authorization across read/write/destructive
// scopes and validates single-use, TTL-bound, params_hash-locked approvals.
type PolicyEngine interface {
	Evaluate(ctx context.Context, req PolicyRequest) (PolicyDecision, error)
	Approve(ctx context.Context, approvalID string, actor string, note string) error
	Deny(ctx context.Context, approvalID string, actor string, note string) error
	ConsumeApproval(ctx context.Context, approvalID string, expectedParamsHash string) error
}
```

### 3.5 `OperationJournal` Interface (`internal/core`)

```go
package core

import (
	"context"
	"time"
)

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

// OperationJournal records intent -> sent -> confirmed state transitions so
// mutating provider requests can reconcile deterministically instead of blindly retrying.
type OperationJournal interface {
	BeginIntent(ctx context.Context, input JournalIntentInput) (JournalEntry, error)
	MarkSent(ctx context.Context, id string) error
	MarkConfirmed(ctx context.Context, id string, externalID string, reconciled bool) error
	MarkFailed(ctx context.Context, id string, errCode string, sanitizedMsg string) error
	MarkAborted(ctx context.Context, id string, reason string) error
	FindByCorrelationTag(ctx context.Context, providerID string, tag string) (*JournalEntry, error)
	ListPendingReconciliation(ctx context.Context, providerID string) ([]JournalEntry, error)
}
```

### 3.6 `AuditLogger` Interface (`internal/audit`)

```go
package audit

import (
	"context"
	"time"

	"proxybridge/pkg/contracts"
)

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
	DetailsJSON string // MUST pass allowlist redaction prior to persistence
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

// AuditLogger writes and verifies an append-only, SHA-256 hash-chained audit trail.
type AuditLogger interface {
	Append(ctx context.Context, event AuditEvent) (AuditRecord, error)
	VerifyChain(ctx context.Context) (ChainVerification, error)
	Query(ctx context.Context, filter AuditFilter) ([]AuditRecord, error)
}
```

---

## 4. Complete SQLite DDL Schema

All timestamps are UTC RFC3339 strings (`YYYY-MM-DDTHH:MM:SS.fffffffffZ`). SQLite opens with:
- `PRAGMA foreign_keys = ON;`
- `PRAGMA journal_mode = WAL;`
- `PRAGMA busy_timeout = 5000;`
- `PRAGMA synchronous = NORMAL;` (or `FULL` during security-critical transactions)

**Secret Invariant:** No table below stores raw provider passwords, JWTs, API keys, or WireGuard private keys. Only `SecretStore` reference keys (`auth_ref`, `cred_ref`) are persisted in SQLite.

```sql
PRAGMA foreign_keys = ON;

-- 1. Configured upstream provider accounts
CREATE TABLE IF NOT EXISTS providers (
    id                TEXT PRIMARY KEY,
    kind              TEXT NOT NULL,                     -- e.g., 'urnetwork'
    display_name      TEXT NOT NULL,
    auth_ref          TEXT NOT NULL UNIQUE,              -- SecretStore key reference
    capabilities_json TEXT NOT NULL DEFAULT '{}',        -- cached CapabilitySet snapshot
    status            TEXT NOT NULL CHECK (status IN ('active', 'disabled', 'error')),
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_providers_kind ON providers(kind);

-- 2. Local opaque proxy handles (proxy_id) mapped to provider resources
CREATE TABLE IF NOT EXISTS proxies (
    id                TEXT PRIMARY KEY,                  -- opaque local proxy_id
    provider_id       TEXT NOT NULL REFERENCES providers(id) ON DELETE RESTRICT,
    track             TEXT NOT NULL CHECK (track IN ('operator_api', 'hosted_proxy', 'sdk')),
    external_id       TEXT,                              -- provider-assigned ID (nullable until confirmed)
    correlation_tag   TEXT NOT NULL,                     -- unique correlation tag for reconciliation
    protocol          TEXT NOT NULL CHECK (protocol IN ('https', 'socks5', 'wireguard', 'sdk')),
    location_code     TEXT NOT NULL DEFAULT '',          -- sanitized provider location/region code
    label             TEXT NOT NULL DEFAULT '',          -- sanitized human label
    cred_ref          TEXT UNIQUE,                       -- SecretStore reference; NULL if none/pending
    status            TEXT NOT NULL CHECK (status IN ('provisioning', 'active', 'deleting', 'deleted', 'drifted', 'error')),
    metadata_json     TEXT NOT NULL DEFAULT '{}',        -- strict allowlisted metadata only
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL,
    UNIQUE (provider_id, correlation_tag)
);

CREATE INDEX IF NOT EXISTS idx_proxies_provider_status ON proxies(provider_id, status);
CREATE INDEX IF NOT EXISTS idx_proxies_external_id ON proxies(provider_id, external_id);

-- 3. Idempotency & state reconciliation journal
CREATE TABLE IF NOT EXISTS operation_journal (
    id                TEXT PRIMARY KEY,
    correlation_tag   TEXT NOT NULL UNIQUE,
    provider_id       TEXT NOT NULL REFERENCES providers(id) ON DELETE RESTRICT,
    operation         TEXT NOT NULL,                     -- e.g., 'client.create', 'hosted_proxy.create'
    resource_kind     TEXT NOT NULL,                     -- e.g., 'client', 'hosted_proxy'
    external_id       TEXT,                              -- filled upon confirmation/reconciliation
    params_hash       TEXT NOT NULL,                     -- SHA-256 hex of normalized request parameters
    state             TEXT NOT NULL CHECK (state IN ('intent', 'sent', 'confirmed', 'reconciled', 'failed', 'aborted')),
    last_error_code   TEXT NOT NULL DEFAULT '',
    last_error_msg    TEXT NOT NULL DEFAULT '',          -- sanitized, allowlisted error summary
    attempt_count     INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    created_at        TEXT NOT NULL,
    sent_at           TEXT,
    confirmed_at      TEXT,
    updated_at        TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_journal_provider_state ON operation_journal(provider_id, state);

-- 4. Out-of-Band single-use, TTL-bound, params_hash-locked approvals
CREATE TABLE IF NOT EXISTS approvals (
    approval_id       TEXT PRIMARY KEY,
    action            TEXT NOT NULL,                     -- canonical action identifier
    scope             TEXT NOT NULL CHECK (scope IN ('read', 'write', 'destructive')),
    target_ref        TEXT NOT NULL,                     -- opaque proxy_id / provider_id / profile
    params_hash       TEXT NOT NULL,                     -- SHA-256 hex binding exact parameters
    requested_by      TEXT NOT NULL,                     -- actor string (e.g., 'cli:local', 'mcp:client')
    status            TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'consumed', 'expired')),
    created_at        TEXT NOT NULL,
    expires_at        TEXT NOT NULL,
    decided_at        TEXT,
    consumed_at       TEXT,
    decision_note     TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_approvals_status_expires ON approvals(status, expires_at);

-- 5. Append-only SHA-256 hash-chained audit log
CREATE TABLE IF NOT EXISTS audit_log (
    seq               INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id          TEXT NOT NULL UNIQUE,
    timestamp         TEXT NOT NULL,
    actor             TEXT NOT NULL,
    command           TEXT NOT NULL,
    scope             TEXT NOT NULL CHECK (scope IN ('read', 'write', 'destructive')),
    action            TEXT NOT NULL,
    target_id         TEXT NOT NULL DEFAULT '',
    approval_id       TEXT NOT NULL DEFAULT '',
    outcome           TEXT NOT NULL CHECK (outcome IN ('success', 'denied', 'pending_approval', 'error')),
    details_json      TEXT NOT NULL DEFAULT '{}',        -- strictly allowlisted & redacted fields
    prev_hash         TEXT NOT NULL,                     -- 64-char hex SHA-256 ('0000...0' for seq=1)
    entry_hash        TEXT NOT NULL UNIQUE               -- SHA-256 over canonical fields + prev_hash
);

CREATE TRIGGER IF NOT EXISTS trg_audit_log_no_update
BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only: UPDATE prohibited');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_log_no_delete
BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only: DELETE prohibited');
END;

-- 6. Operator profiles (policy defaults, active provider/proxy bindings)
CREATE TABLE IF NOT EXISTS profiles (
    id                        TEXT PRIMARY KEY,
    name                      TEXT NOT NULL UNIQUE,
    default_provider_id       TEXT REFERENCES providers(id) ON DELETE SET NULL,
    default_proxy_id          TEXT REFERENCES proxies(id) ON DELETE SET NULL,
    policy_mode               TEXT NOT NULL CHECK (policy_mode IN ('strict', 'interactive')),
    broker_mode               TEXT NOT NULL CHECK (broker_mode IN ('exec', 'ephemeral_forwarder')),
    allowed_egress_cidrs_json TEXT NOT NULL DEFAULT '[]',
    is_active                 INTEGER NOT NULL DEFAULT 0 CHECK (is_active IN (0, 1)),
    created_at                TEXT NOT NULL,
    updated_at                TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_profiles_single_active
    ON profiles(is_active) WHERE is_active = 1;
```

---

## 5. CLI JSON Contract & Exit Code Specification

### 5.1 JSON Envelope (`--json` or machine output)

Every structured CLI response MUST emit a top-level JSON object matching `contracts.ResponseEnvelope`:

- `schema_version` (required string): `"proxybridge/v1"`
- `ok` (required boolean): `true` only for exit code `0`
- `command` (required string): canonical command path (e.g., `"proxybridge proxy list"`)
- `request_id` (required string): unique per-invocation UUID/ULID
- `timestamp` (required string): RFC3339 UTC timestamp
- `data` (optional object/array): allowlisted, sanitized domain payload when `ok == true`
- `approval` (optional object): present when exit code is `3` due to `pending_approval`
- `error` (optional object): present when `ok == false` (`code`, sanitized `message`, `retryable`, optional `correlation_tag`)

**Example (`pending_approval`, Exit Code 3):**
```json
{
  "schema_version": "proxybridge/v1",
  "ok": false,
  "command": "proxybridge proxy delete",
  "request_id": "req_01J...",
  "timestamp": "2026-12-08T08:10:00Z",
  "approval": {
    "status": "pending_approval",
    "approval_id": "apr_01J...",
    "action": "proxy.delete",
    "scope": "destructive",
    "params_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "expires_at": "2026-12-08T08:25:00Z"
  },
  "error": {
    "code": "APPROVAL_REQUIRED",
    "message": "Action requires out-of-band approval; re-run with --approval-id after approval.",
    "retryable": false
  }
}
```

### 5.2 Exit Code Table

| Exit Code | Constant | Meaning | Typical Triggers |
| --- | --- | --- | --- |
| `0` | `ExitSuccess` | Operation completed cleanly | Query succeeded, resource created/reconciled, `exec` child exited `0` (or command-specific exit semantics documented per subcommand) |
| `1` | `ExitGeneralError` | Internal / local runtime error | Vault locked/corrupted, SQLite I/O error, audit chain integrity failure, unexpected internal failure |
| `2` | `ExitUsageValidation` | Usage or input validation error | Invalid CLI flags, missing required arguments, invalid `proxy_id` format, malformed CIDR/URL |
| `3` | `ExitPolicyOrApproval` | Policy denial or approval gate | Deny-by-default block, `pending_approval` issued, approval expired/denied/consumed, `params_hash` mismatch |
| `4` | `ExitProviderNetwork` | Upstream provider or network failure | HTTP 4xx/5xx, HTTP 200 with upstream `error` field, rate limit (`429`), timeout, DNS/TLS error |
| `5` | `ExitUnsupported` | Unsupported capability or track | Provider returned `ErrUnsupported`, plan/track lacks requested protocol or operation |
