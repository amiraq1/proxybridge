# RFC-002: Provider Abstraction, 3-Track Isolation & State Reconciliation

- **Status:** Implemented Baseline (Operator & Hosted Proxy tracks live against mock/contract tests; SDK track returns `ErrUnsupported` in v0.1; WireGuard adapter performs offline config management only)
- **Related RFCs:** [RFC-001](file:///data/data/com.termux/files/home/proxybridge/docs/RFC-001-ARCHITECTURE.md), [RFC-003](file:///data/data/com.termux/files/home/proxybridge/docs/RFC-003-SECURITY-MODEL.md)
- **Verification Gate:** URnetwork-specific endpoints, payload schemas, and quotas remain `UNVERIFIED_NEEDS_SOURCE` in [LIMITS-AND-SOURCES.md](file:///data/data/com.termux/files/home/proxybridge/docs/LIMITS-AND-SOURCES.md) until live verification.

---

## 1. Core Provider Abstraction Rules

1. **Zero Core Coupling:**
   - `internal/core` interacts exclusively through `pkg/provider.Provider`.
   - Core logic MUST NOT branch on `provider.Kind() == "urnetwork"` or reference URnetwork HTTP paths, header names, track internals, or raw JSON structures.
2. **Boundary DTO Normalization:**
   - Every provider adapter translates upstream payloads into normalized `pkg/provider` structs (`RemoteClient`, `RemoteHostedProxy`, `ResolvedCredential`, `UsageSummary`).
   - Unknown or undocumented provider JSON fields are discarded at decode time and never propagated via generic maps to CLI/MCP output.

---

## 2. `Capabilities()` Model and `ErrUnsupported` Semantics

### 2.1 Deterministic Capability Advertisement

Every provider implements `Capabilities() provider.CapabilitySet`, reporting:
- Enabled tracks (`operator_api`, `hosted_proxy`, `sdk`)
- Fine-grained boolean flags per `Capability` (`operator.client.create`, `hosted_proxy.protocol.socks5`, `reconcile.correlation_tag`, etc.)
- Optional human-readable non-sensitive constraint annotations

### 2.2 Pre-Flight Gating & `ErrUnsupported` Contract

1. **Pre-Flight Check in Core:** Before requesting approvals or opening an `operation_journal` intent, `internal/core` inspects `Provider.Capabilities()`. If the requested capability or track is `false`, core immediately aborts without side effects and returns `provider.ErrUnsupported`.
2. **Runtime `ErrUnsupported`:** Even if advertised statically, a provider call may encounter a plan-level or runtime limitation (e.g., a protocol unavailable on the authenticated account tier). The adapter MUST return an error wrapping `provider.ErrUnsupported` (`fmt.Errorf("%w: ...", provider.ErrUnsupported)`).
3. **No Silent Cross-Track Fallback:** When an adapter returns `ErrUnsupported` for one track or protocol (e.g., `hosted_proxy` SOCKS5), neither core nor the adapter may silently substitute another track (`sdk`) or downgrade protocol security (`https` <-> `socks5`).
4. **Deterministic Mapping:** Any error matching `errors.Is(err, provider.ErrUnsupported)` maps to:
   - Process exit code `5` (`ExitUnsupported`)
   - JSON error code `"UNSUPPORTED_OPERATION"`
   - Audit outcome `"error"` (never `"success"`).

---

## 3. URnetwork 3-Track Strict Separation

ProxyBridge models URnetwork as **three strictly separated operational tracks** inside `internal/providers/urnetwork` (each in its own internal subpackage/module boundary: `operator/`, `hosted/`, `sdk/`):

| Track | Constant | Purpose | Credential Class | Boundary Rules |
| --- | --- | --- | --- | --- |
| **Track 1: Operator API** | `TrackOperatorAPI` | Control-plane operations (authentication, client listing/creation/deletion, account status/usage). | Operator auth token/session (`provider/<id>/operator`) | Never stores or exposes proxy data-plane traffic credentials as operator tokens. Endpoints/fields: `UNVERIFIED_NEEDS_SOURCE`. |
| **Track 2: Hosted Proxy** | `TrackHostedProxy` | Provider-hosted proxy gateways (HTTPS/SOCKS5/WireGuard endpoints provisioned for standard proxy clients). | Per-proxy credential (`proxy/<id>/cred`) | Managed strictly through `proxy_id` and local Credential Broker (`exec` / authenticated `127.0.0.1` forwarder). Tier limits/endpoints: `UNVERIFIED_NEEDS_SOURCE`. |
| **Track 3: SDK** | `TrackSDK` | Embedded native SDK routing path (Go library integration inside process). | SDK auth material (`provider/<id>/sdk`) | Isolated from HTTP Operator API and Hosted Proxy credentials; buildability under `CGO_ENABLED=0` and exact SDK surface are `UNVERIFIED_NEEDS_SOURCE`. |

**Mandatory Track Invariants:**
- Every `proxies` record binds immutably to a single `track` at creation time.
- A credential stored for one track MUST NOT be passed to another track's client/constructor.
- Each track enforces its own capability flags, rate limiter, and adapter implementation.

---

## 4. Idempotent Creation & State Reconciliation (`intent -> sent -> confirmed`)

Creating clients or hosted proxies over unreliable networks (including Termux mobile connections and process kills) risks orphaned remote resources or duplicate provisioning if naive retries are used.

### 4.1 Critical Failure Mode: HTTP 200 with Application `error` Field

Some control-plane APIs return **HTTP 200 OK** with a JSON body containing an `"error"` object/field or partial state. Additionally, network timeouts and dropped connections leave ambiguity about whether the server actually committed the creation.

**Mandatory Rule:**
> On a timeout, connection reset, HTTP 5xx after transmission, OR an **HTTP 200 response containing an `error` field**, ProxyBridge MUST **NEVER** automatically retry `CreateClient` or `CreateHostedProxy`. It MUST list existing resources on the provider and reconcile by `correlation_tag` first.

### 4.2 Correlation Tag Embedding

- Before sending a creation request, `internal/core` generates a globally unique `correlation_tag` (e.g., `pb-<ulid_or_hex16>`), normalized to match provider-allowed label characters.
- The adapter embeds `correlation_tag` into the upstream resource name/label/tag field (exact URnetwork request/response field mapping: `UNVERIFIED_NEEDS_SOURCE` — must be verified from captured fixtures before M2).
- `params_hash` (SHA-256 of canonical creation parameters) is recorded alongside `correlation_tag`.

### 4.3 State Machine Flow

```mermaid
flowchart TD
    A["1. BeginIntent: Write operation_journal(state='intent') and proxies(status='provisioning')"] --> B["2. MarkSent: Transition journal(state='sent', attempt_count+=1)"]
    B --> C["3. Send Provider Create Request with correlation_tag"]
    C --> D{"Valid HTTP 2xx AND no error field AND valid resource ID?"}
    D -- "Yes" --> E["Persist cred_ref in SecretStore, proxies='active', journal='confirmed'"]
    D -- "No: Timeout / Net Error / HTTP 5xx / HTTP 200 with error field" --> F["4. NEVER Auto-Retry Create -> Call Reconcile (List Remote Resources)"]
    F --> G{"Resource with matching correlation_tag exists remotely?"}
    G -- "Yes" --> H["Adopt remote external_id, store cred_ref, proxies='active', journal='reconciled'"]
    G -- "No (Confirmed absent)" --> I["Mark journal='failed', proxies='error' (Require new intent/correlation_tag or operator action)"]
    D -- "Definitive Client Rejection (e.g., HTTP 400/403, no ambiguous state)" --> I
```

### 4.4 Reconciliation Guarantees

1. **Crash Recovery:** On subsequent `proxybridge` commands (or `proxybridge reconcile`), core queries `operation_journal` for rows in `'intent'` or `'sent'` state and runs reconciliation before allowing duplicate creations.
2. **Auditability:** Reconciled adoptions record `journal.state = 'reconciled'` (treated as confirmed in `proxies`) and append an `audit_log` entry documenting the adopted `external_id`.
3. **Fallback When Upstream Does Not Echo Tag:** If a verified provider endpoint proves incapable of persisting/echoing `correlation_tag` (`reconcile.correlation_tag == false`), core MUST treat ambiguous timeouts as `drifted`/`unreconciled` and fail closed (`ExitProviderNetwork`) rather than risking duplicate resource creation.

---

## 5. Rate Limiting, Exponential Backoff & Retry Policy

| Operation Class | Auto-Retry Permitted? | Backoff Strategy | Bounds |
| --- | --- | --- | --- |
| Idempotent Reads (`ListClients`, `ListHostedProxies`, `Usage`, Reconcile `List*`) | **Yes**, on `429`, `502`/`503`/`504`, or transient TCP/TLS errors | Exponential backoff with full jitter; honor `Retry-After` header when present | Max attempts: e.g. `3`–`5`; bounded by caller `context.Context` deadline |
| Mutating Creates (`CreateClient`, `CreateHostedProxy`) | **NO** — reconcile by `correlation_tag` first | None without reconciliation | Single transmission per `intent` |
| Mutating Deletes (`DeleteClient`, `DeleteHostedProxy`) | **Conditional** — only if delete is confirmed idempotent (`404` treated as already absent after verification) | Backoff only on confirmed transient transport/429 before response, or verify via `List*` | Bounded attempts; audit every state change |

- **Local Rate Limiter:** Each provider adapter wraps outbound HTTP transport with a per-track token-bucket limiter configured conservatively until exact URnetwork limits are verified (`UNVERIFIED_NEEDS_SOURCE`).

---

## 6. Untrusted Provider Text Sanitization Rules (Prompt-Injection Defense)

All strings returned by upstream providers (`label`, `external_id`, `location_code`, `plan_name`, `error.message`, status strings) are **untrusted external input** and potential prompt-injection or terminal-escape vectors.

### 6.1 Mandatory Sanitization Pipeline

Every provider adapter MUST pass all upstream strings through `policy.SanitizeProviderString` before returning DTOs to `internal/core`:

1. **Control & Terminal Escape Stripping:**
   - Strip all ANSI/VT CSI/OSC escape sequences (`\x1b[...`, `\x1b]...`).
   - Strip ASCII C0/C1 control characters (`0x00–0x1F`, `0x7F`, `0x80–0x9F`), converting `\r`/`\n`/`\t` to single spaces where multi-word text is allowed, or rejecting them in identifier fields.
2. **Unicode Bidirectional & Invisible Character Defense:**
   - Strip Unicode bidi override/isolate controls (`U+202A–U+202E`, `U+2066–U+2069`, `U+200E`, `U+200F`, `U+061C`) and zero-width characters (`U+200B–U+200D`, `U+FEFF`).
3. **Strict Per-Field Character Allowlists & Length Caps:**
   - `ExternalID`: `^[A-Za-z0-9._:-]{1,128}$` (reject if invalid).
   - `LocationCode`: `^[A-Za-z0-9_.-]{0,64}$` (reject if invalid).
   - `Label` / `PlanName`: printable UTF-8 (no control/bidi chars), collapsed whitespace, max `128` runes.
   - `ErrorMessage`: sanitized printable UTF-8, max `256` runes, stripped of any detected URL userinfo (`scheme://user:pass@`), bearer tokens, or JWT shapes.
4. **Structural Network Validation:**
   - Hostnames validated strictly via DNS hostname or IP literal parser (never `user@host` or query/path fragments).
   - Ports strictly `1..65535`.
5. **Untrusted Data Framing for Agents:**
   - Provider-supplied descriptive fields MUST never be interpolated into shell commands, SQL strings, or system prompt instructions.
   - Downstream JSON/MCP contracts carry sanitized strings strictly inside structured data fields (never concatenated into command templates).
