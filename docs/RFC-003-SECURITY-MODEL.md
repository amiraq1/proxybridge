# RFC-003: Zero-Trust Security Model, Credential Broker & Audit Architecture

- **Status:** Implemented & Hardened Baseline (originally drafted in Phase M0)
- **Related RFCs:** [RFC-001](file:///data/data/com.termux/files/home/proxybridge/docs/RFC-001-ARCHITECTURE.md), [RFC-002](file:///data/data/com.termux/files/home/proxybridge/docs/RFC-002-PROVIDER-ABSTRACTION.md)

---

## 1. Threat Model

ProxyBridge assumes a hostile local/agent boundary where neither upstream provider outputs nor AI/MCP callers can be implicitly trusted.

| Threat Vector | Description & Impact | Mandatory Mitigations |
| --- | --- | --- |
| **Local Multi-Process Snooping** | Co-resident processes reading `ps` command-line `argv`, `/proc/<pid>/environ`, shell history, or world-readable config/socket files. | Never accept `--passphrase` or raw secrets via CLI flags; store secrets only in `0600` encrypted vault (`0700` dir); broker proxy access via short-lived `127.0.0.1` session tokens; future local control socket uses Unix domain socket `0600` (no default TCP port). |
| **Termux (`android/arm64`) Environment** | No desktop OS keychain daemon (`libsecret`/Keychain/DPAPI); no CGO/JNI access to Android Keystore in pure-Go CLI; Android `PhantomProcessKiller`/LMK can terminate mid-flight. | Default `SecretStore` is pure-Go local encrypted vault (`Argon2id` + `XChaCha20-Poly1305`); atomic write+`fsync`+rename; `operation_journal` (`intent -> sent -> confirmed`) prevents orphaned/duplicated provider resources across kills. |
| **AI Agent / MCP Client Prompt Injection & Over-Reach** | Poisoned provider text, web pages, or untrusted prompts trick an AI agent into reading raw proxy credentials, mutating/deleting infrastructure, or SSRF probing local/cloud metadata networks. | AI agents/MCP clients NEVER receive raw proxy URLs/passwords/keys—only opaque `proxy_id`; deny-by-default `read`/`write`/`destructive` policy; out-of-band `approval_id` + `params_hash` + TTL + single-use gate; strict provider string sanitization ([RFC-002 Section 6](file:///data/data/com.termux/files/home/proxybridge/docs/RFC-002-PROVIDER-ABSTRACTION.md#L112-L133)). |
| **Secret Leakage in Logs, Errors & Fixtures** | Upstream auth headers, proxy `user:pass@host`, WireGuard keys, or vault secrets printed in JSON errors, SQLite `audit_log`, debug traces, or committed test fixtures. | Strict field **Allowlist** (never blocklist) for all CLI/MCP/log serialization; mandatory **Canary Secret Test Suite**; strict fixture redaction gate ([REDACTION_RULES.md](file:///data/data/com.termux/files/home/proxybridge/tests/fixtures/REDACTION_RULES.md)). |
| **Local Privilege / Database Tampering** | Silent alteration or deletion of local SQLite audit history after sensitive actions. | Append-only `audit_log` protected by SQLite `BEFORE UPDATE`/`BEFORE DELETE` triggers and verifiable SHA-256 hash chain (`proxybridge audit verify`). |

---

## 2. Secret Storage (`SecretStore`)

### 2.1 Default Local Encrypted Vault (Mandatory for Termux & CLI)

- **Key Derivation:** `Argon2id` (`golang.org/x/crypto/argon2`)
  - Minimum recommended parameters: `Time = 3`, `Memory = 65536` KiB (64 MiB), `Threads = 1` (calibrated safely for Termux ARM64 memory constraints), `KeyLen = 32` bytes, `SaltLen = 16` bytes CSPRNG per vault initialization/rotation.
- **Authenticated Encryption:** `XChaCha20-Poly1305` (`golang.org/x/crypto/chacha20poly1305`)
  - Unique 24-byte (192-bit) CSPRNG nonce per encryption operation.
  - Additional Authenticated Data (AAD) binds vault magic/format version + entry key name so ciphertext records cannot be swapped across keys.
- **Vault File Hygiene:**
  - Parent config/vault directory created with `0700`; vault file written via temporary sibling file (`0600`), `fsync`, and atomic `os.Rename`.
  - Passphrase acquired via interactive TTY prompt or `--passphrase-fd <fd>` (never CLI flag value).
  - Decrypted `[]byte` buffers are explicitly zeroed via `ZeroBytes` when released (best-effort within Go GC/immutable-string semantics; see [SECURITY.md](SECURITY.md#2-encrypted-secret-storage-vaultenc)).

### 2.2 Future Optional Backends

Both future adapters MUST implement the identical `secrets.SecretStore` interface ([RFC-001 Section 3.3](file:///data/data/com.termux/files/home/proxybridge/docs/RFC-001-ARCHITECTURE.md#L305-L347)):
- **Desktop OS Keychain (`BackendOSKeychain`):** macOS Keychain, Windows Credential Manager, Linux Secret Service.
- **Android Keystore (`BackendAndroidKeystore`):** Hardware-backed Android Keystore via a future Android app/JNI bridge.

---

## 3. Credential Broker Design

**Core Invariant:** AI agents, MCP clients, and unprivileged callers **NEVER** obtain raw upstream proxy credentials (`http://user:pass@host:port`, `socks5://...`, WireGuard private keys, or provider JWTs). Every external interface operates exclusively on opaque `proxy_id` identifiers.

```text
+-------------------+     proxy_id only      +-----------------------------------+
| AI Agent / Client | ---------------------> |        ProxyBridge Broker         |
|  (Untrusted Env)  |                        |  1. PolicyEngine + Approval Check |
+-------------------+                        |  2. Unlock & fetch cred_ref       |
         |                                   |  3. Mint 256-bit session_token    |
         | HTTP_PROXY / SOCKS5               |  4. Bind 127.0.0.1:0 (auth req'd) |
         | http://pb:<session_token>@        +-----------------+-----------------+
         |   127.0.0.1:<port>                                  |
         +---------------------------------------------------->| upstream tunnel
                                                               | (real creds held
                                                               |  in-memory only)
                                                               v
                                                     [ URnetwork Gateway ]
```

### 3.1 Mode A: `proxybridge exec --proxy <proxy_id> -- <cmd> [args...]`

1. Evaluates `PolicyEngine` for scope `write` (action `proxy.exec`) and verifies active profile/egress constraints.
2. Resolves `proxy_id` -> `cred_ref` -> in-memory `provider.ResolvedCredential` (never written to disk or stdout).
3. Spawns an in-process **authenticated ephemeral local forwarder** bound to `127.0.0.1:0` with a per-invocation 256-bit CSPRNG `session_token`.
4. Launches `<cmd>` with sanitized environment variables pointing strictly to the local loopback forwarder (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` = `http://pb:<session_token>@127.0.0.1:<ephemeral_port>` or `socks5h://...`).
5. **Why Local Loopback Mediation Matters:** Even if `<cmd>` dumps its own `os.Environ()` back to an AI agent, the agent observes ONLY a dead/short-lived `127.0.0.1` session token—never the real upstream URnetwork username, password, or account token.
6. Upon `<cmd>` termination (or signal/timeout), ProxyBridge immediately closes the listener, revokes `session_token`, zeros upstream credential memory, and records the execution summary in `audit_log`.

### 3.2 Mode B: Authenticated Ephemeral Local Forwarder (`127.0.0.1`)

When a foreground local proxy listener is explicitly requested:
- **Loopback-Only Bind:** MUST bind `127.0.0.1:0` (or caller-verified loopback port). Binding `0.0.0.0` or LAN interfaces is forbidden.
- **No Unauthenticated Local Port:** Every connection MUST authenticate using the session-scoped `session_token`:
  - HTTP/HTTPS CONNECT: require `Proxy-Authorization: Basic ...`; unauthenticated requests receive `407 Proxy Authentication Required`.
  - SOCKS5: reject RFC 1928 method `0x00` (`NO AUTH`); require RFC 1929 Username/Password (`0x02`) validated via `subtle.ConstantTimeCompare`.
- **SSRF / Egress Guardrails:** Deny connections to loopback (`127.0.0.0/8`, `::1`), link-local/cloud metadata (`169.254.0.0/16`, `fe80::/10`), and RFC1918 private ranges by default unless explicitly permitted by the active profile's `allowed_egress_cidrs_json`.
- **TTL & Lifecycle:** Enforces an explicit session TTL and graceful shutdown on signal/EOF.

### 3.3 Future Local Control Channel

- If a future `proxybridge serve` or background broker control channel is introduced post-v0.1, it MUST bind a **Unix domain socket with `0600` permissions** inside a `0700` runtime directory, verify peer identity/token, and expose **no default TCP port**.

---

## 4. Policy Engine & Out-of-Band Approval Flow

### 4.1 Deny-by-Default Scopes

Every command and future MCP tool maps explicitly to one scope; anything unmapped is **denied by default** (`ExitPolicyOrApproval = 3`).

| Scope | Example Actions | Default CLI Interactive Behavior | Default Non-Interactive / AI Agent (`mcp`) Behavior |
| --- | --- | --- | --- |
| `read` | `provider.list`, `proxy.list`, `proxy.status`, `usage.read`, `audit.verify` | Allow (allowlisted output only) | Allow (allowlisted output only) |
| `write` | `client.create`, `proxy.create`, `proxy.exec`, `profile.update` | Allow (or require approval under `strict` profile) | **Require Out-of-Band Approval** (except explicitly profile-allowlisted `proxy.exec` on approved `proxy_id`) |
| `destructive` | `client.delete`, `proxy.delete`, `provider.remove`, `vault.rotate` | **Require Out-of-Band Approval** | **Require Out-of-Band Approval** (never auto-approved by agent) |

### 4.2 Out-of-Band Approval Lifecycle (`pending_approval`)

```mermaid
sequenceDiagram
    participant Caller as Caller (CLI / MCP Agent)
    participant Policy as PolicyEngine + SQLite
    participant Operator as Human Operator (Out-of-Band)

    Caller->>Policy: Request sensitive action (params)
    Policy->>Policy: Compute canonical params_hash = SHA256(action, target, params)
    Policy->>Policy: Insert approvals(status='pending', params_hash, expires_at=now+TTL)
    Policy-->>Caller: Exit 3 + JSON {approval_id, status: "pending_approval", params_hash, expires_at}
    Note over Caller,Operator: Caller CANNOT approve its own request
    Operator->>Policy: proxybridge approval approve --id <approval_id> (out-of-band TTY)
    Policy->>Policy: Update status='approved' (if pending & unexpired)
    Caller->>Policy: Re-run command with --approval-id <approval_id>
    Policy->>Policy: Verify params_hash matches AND now <= expires_at
    Policy->>Policy: Atomic UPDATE status='consumed' WHERE status='approved' AND expires_at > now
    Policy-->>Caller: Proceed once (single-use consumed)
```

**Mandatory Approval Invariants:**
1. **`params_hash` Binding:** Canonical length-prefixed SHA-256 over `{action, scope, target_ref, normalized_params}`. Changing a proxy location, protocol, or target ID after approval invalidates the approval (`ExitPolicyOrApproval`).
2. **Strict TTL:** Default TTL e.g. `15m` (configurable downward). Expired approvals transition to `expired` and cannot be consumed.
3. **Single-Use Atomicity:** Consumption uses a single atomic SQLite `UPDATE ... WHERE approval_id = ? AND status = 'approved' AND expires_at > ?` checking `RowsAffected() == 1`. Replay of a consumed `approval_id` fails closed with exit code `3`.
4. **Out-of-Band Separation:** In `proxybridge mcp serve` mode, the MCP server MUST NOT expose any `approve` tool; approvals can only be granted out-of-band by the local operator.

---

## 5. Strict Allowlist Output Redaction & Canary Secret Test

### 5.1 Allowlist-Only Output & Logging (Never Blocklist)

Blocklist regex scrubbing is brittle and misses new token shapes. ProxyBridge enforces a **strict structural allowlist**:
- Every CLI response (`ResponseEnvelope.Data`), error detail (`ErrorDetail`), and `audit_log.details_json` MUST serialize from dedicated allowlisted Go DTO structs containing **only explicitly approved safe fields** (e.g., `proxy_id`, `track`, `protocol`, `location_code`, sanitized `label`, `status`, `created_at`).
- Raw `ResolvedCredential`, `AuthMaterial.Secret`, HTTP `Authorization`/`Cookie` headers, upstream proxy URLs, and arbitrary `map[string]any` provider blobs MUST NEVER cross into output encoders or loggers.
- Errors returned from HTTP/provider adapters are normalized into fixed error codes plus sanitized short messages; raw HTTP response bodies and request headers are never logged to stdout/stderr or `audit_log`.

### 5.2 Canary Secret Test Specification (Mandatory M1/M2+ Gate)

Before any release or provider adapter merge in M1+, automated tests MUST execute a **Canary Secret Leakage Suite**:
1. Generate unique high-entropy synthetic canary tokens per run:
   - `CANARY_OPERATOR_JWT_<rand>`
   - `CANARY_PROXY_USER_<rand>` and `CANARY_PROXY_PASS_<rand>`
   - `CANARY_WG_PRIVKEY_<rand>`
   - `CANARY_VAULT_PASSPHRASE_<rand>`
2. Inject these canaries into:
   - `SecretStore` vault entries
   - Simulated provider HTTP responses (including HTTP 200 error bodies, 4xx/5xx error messages, and unexpected extra JSON fields)
   - Simulated `proxybridge exec` child environment tests (verifying upstream creds are absent from child env!)
3. Capture all stdout, stderr, JSON responses, structured logs, child process environment dumps, and non-vault SQLite tables (`providers`, `proxies`, `operation_journal`, `approvals`, `audit_log`).
4. Assert **zero matches** for every canary in raw form, URL-encoded form, Base64-encoded form, and any substring >= 8 characters derived from the canary.

---

## 6. Append-Only Hash-Chained Audit Log

Every security-relevant action (vault unlock/lock, provider mutations, `proxy.exec`, approval requests/decisions/consumptions, policy denials, reconciliation adoptions) appends a record to `audit_log`:

1. **Canonical Hash Computation:**
   - `prev_hash`: `entry_hash` of `seq - 1` (or 64 `'0'` hex chars when `seq == 1`).
   - `entry_hash = hex(SHA256(canonical_v1(seq, event_id, timestamp, actor, command, scope, action, target_id, approval_id, outcome, details_json, prev_hash)))` using length-prefixed or unambiguous delimiter encoding so adjacent fields cannot collide.
2. **Database Immutability Enforcement:**
   - SQLite triggers (`trg_audit_log_no_update`, `trg_audit_log_no_delete` in [RFC-001 Section 4](file:///data/data/com.termux/files/home/proxybridge/docs/RFC-001-ARCHITECTURE.md#L621-L631)) abort any `UPDATE` or `DELETE` attempt on `audit_log`.
3. **Verification Command (`proxybridge audit verify`):**
   - Walks rows ordered by `seq ASC`, verifying contiguous `seq`, `prev_hash` linkage, and exact recomputed `entry_hash`. Any mismatch returns exit code `1` (`ExitGeneralError`) with the first broken `seq`.
4. **Trust Boundary & External Anchoring Limitations:**
   - SQLite triggers + local hash chaining detect accidental corruption or naive row edits, not an adversary holding filesystem write access to `proxybridge.db` (who could drop triggers and recompute downstream hashes from `seq=1`). External anchoring of `(last_seq, last_entry_hash)` checkpoints is documented in [SECURITY.md](SECURITY.md#5-hash-chained-audit-verification).
