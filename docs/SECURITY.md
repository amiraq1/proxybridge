# ProxyBridge Security Architecture & Threat Model

ProxyBridge is designed around a **Local-First, Zero-Trust** boundary between untrusted AI/MCP callers, external provider APIs, and local upstream credentials. See [RFC-003: Zero-Trust Security Model](RFC-003-SECURITY-MODEL.md) for the underlying design specification.

---

## 1. Threat Model Summary

| Threat Vector | Risk | Control & Mitigation |
| --- | --- | --- |
| **Local Multi-Process & Environment Snooping** | Other local processes inspect CLI `argv`, `/proc/<pid>/environ`, shell history, or world-readable state files. | No secret CLI flags (`--passphrase-fd`, `--token-stdin`, `--url-stdin`, `--conf-stdin`, or hidden TTY prompt only); `0700` config dir and `0600` atomic files (`vault.enc`, `proxybridge.db`). |
| **AI / MCP Client Over-Reach & Credential Theft** | An MCP agent or prompt-injected tool attempts to exfiltrate raw `http://user:pass@...`, WireGuard `PrivateKey`, or provider JWTs, or perform unapproved destructive mutations. | Callers receive only opaque `proxy_id` handles; `SecretStore` internals never enter CLI/MCP DTOs; deny-by-default scopes (`read`/`write`/`destructive`); `mcp:*` actors require out-of-band human `approval_id` for writes/deletes and are blocked from calling `Approve` (`approval.approve`, `vault.*`, and `profile.export` are absent from MCP). |
| **Prompt Injection & Secret Reflection** | Upstream APIs return ANSI terminal escapes, Unicode bidi overrides, or embedded secrets inside labels and HTTP 200 error objects. | [`internal/policy/sanitize.go`](../internal/policy/sanitize.go) strips control/ANSI/bidi runes, enforces UTF-8 and bounded lengths, and redacts Bearer/Basic headers, JWTs, `urn_` keys, URL userinfo, and `key=value` secrets before serialization or logging. |
| **SSRF & Open Local Forwarder Abuse** | Malicious processes on localhost connect without auth or abuse local proxy forwarders to reach `127.0.0.1`, RFC1918, obfuscated IP forms, or cloud metadata (`169.254.169.254`). | Ephemeral broker forwarders bind exclusively `127.0.0.1:0`, enforce per-session 256-bit credentials (`407 Proxy Authentication Required` / SOCKS5 RFC 1929 `0x02`, rejecting `0x00` NO AUTH), check resolved DNS and socket IPs (`net.Dialer.Control`) plus HTTP redirects, and block loopback, link-local, IPv4-mapped IPv6, NAT64/CGNAT (`100.64.0.0/10`), and RFC1918 egress by default (`--allow-loopback` is strictly opt-in for local tests). |
| **Mobile (`android/arm64`) Process Kills & Vault Corruption** | Android LMK / Termux terminates writes mid-flight or malformed vault headers trigger OOM (`memory_kib`) / CPU exhaustion. | Pure-Go `CGO_ENABLED=0` static binary; SQLite WAL + `operation_journal` (`intent -> sent -> confirmed`); advisory `flock`/file lock + atomic temp-file write+`fsync`+rename; bounded vault size (`16 MiB`) and Argon2id KDF limits (`time <= 16`, `memory_kib <= 262144`, `threads <= 16`, `salt <= 128B`). |
| **Audit Log Tampering** | Local modification or deletion of forensic records. | Append-only SQLite `audit_log` protected by `BEFORE UPDATE` / `BEFORE DELETE` triggers (`trg_audit_log_no_update`, `trg_audit_log_no_delete`) and SHA-256 chain verified via `proxybridge audit verify`. |

---

## 2. Encrypted Secret Storage (`vault.enc`)

Implemented in [`internal/secrets/vault.go`](../internal/secrets/vault.go):

- **KDF:** Argon2id (`Time = 3`, `MemoryKiB = 65536` / 64 MiB, `Threads = 1`, 16-byte CSPRNG salt, 32-byte master key).
- **Cipher:** XChaCha20-Poly1305 with a fresh 24-byte random nonce per write and per-key AAD (`proxybridge-vault-v1:<entry_key>`), preventing ciphertext transplantation between keys (e.g., swapping `__keycheck__` and `provider/...`).
- **Key Check & Locking:** Passphrase verification opens the `__keycheck__` sealed record. `VaultStore.Lock()` and helper scopes call `ZeroBytes` (`runtime.KeepAlive` guarded) to overwrite key and secret byte slices in memory when released. Cross-process updates serialize under a sidecar advisory lock (`flock` / `LockFileEx`) and reload disk state before mutation.
- **Go Runtime Memory-Zeroization Limitation:** Because Go is garbage-collected and `string` values are immutable (for example in `net/url` headers or `http.Request` Authorization strings), compiler optimizations, stack copies, or GC heap relocation can leave transient copies of decrypted secrets or passphrases in process memory until reclaimed. `ZeroBytes` is a best-effort defense-in-depth reduction of plaintext lifetime, not a cryptographic memory-erasure guarantee.
- **Malformed Input Resilience:** `readVaultFile` bounds max file size (`16 MiB`), rejects unknown JSON fields (`DisallowUnknownFields`), and validates Argon2id parameters (`Time` in `1..16`, `MemoryKiB` in `8192..262144`, `Threads` in `1..16`, `KeyLen == 32`, `SaltLen` in `16..128`) before running KDF, covered continuously by `FuzzVaultDecrypt`.

---

## 3. Credential Broker & Zero-Trust Boundaries

### 3.1 Ephemeral Process Wrapper (`proxybridge exec`)

```text
Caller (proxybridge exec --proxy px_123 -- curl ...)
  └─> Unlocks vault temporarily -> resolves cred_ref in memory -> zeros vault key
  └─> Spawns local forwarder on 127.0.0.1:0 with 256-bit session_token
  └─> Launches child process with HTTP_PROXY/HTTPS_PROXY/ALL_PROXY = http://pb:<session_token>@127.0.0.1:<port>
  └─> On child exit: closes listener, revokes session_token, zeroes upstream credentials
```

Even if the child command leaks its own environment, only a short-lived, terminated loopback credential is exposed—never the upstream URnetwork API key, upstream proxy password, or WireGuard private key.

### 3.1a Upstream target resolution limitation

When a request uses an upstream proxy, the final target hostname and IP are resolved by that upstream proxy. ProxyBridge validates the target hostname locally before sending it and validates the upstream proxy host, but it cannot inspect or pin the upstream-resolved socket IP. DNS rebinding of an upstream target is therefore limited by upstream proxy behavior; both the direct and the upstream socket paths use `net.Dialer.Control` to inspect the actual socket IP.

An upstream proxy on a loopback or private address needs the user flag `--allow-local-upstream`. This flag only relaxes the upstream socket check. It never relaxes target checks, and an MCP caller cannot set it.

### 3.1b WireGuard private key lifetime (limitation)

`provider.ResolvedCredential.PrivateKey` and `provider.ImportedResource.Credential` are Go `string` values. A string cannot be overwritten, so the imported WireGuard private key cannot be zeroed in place. The parsed key and its copies live until the garbage collector reclaims them. Changing this needs a `[]byte` credential field and changes to the provider interface, the store and the Android bridge. This release keeps the `string` interface and accepts this limit. Other sensitive byte slices (vault keys, passphrases, import payloads) are still zeroed.

### 3.2 MCP Server (`proxybridge mcp serve`)

- **Transport Isolation:** Reads newline-delimited JSON-RPC 2.0 on `stdin` and writes **only** JSON-RPC 2.0 frames to `stdout`; operational messages go strictly to `stderr`. Unknown JSON fields are rejected (`DisallowUnknownFields`), and frames above `2 MiB` terminate cleanly.
- **Tool Allowlist:** Only read probes (`provider.list`, `provider.status`, `proxy.list`, `proxy.test`, `diag.check`, `diag.history`), gated lifecycle actions (`proxy.create`, `proxy.delete`), and bounded broker session controls (`broker.session_open`, `broker.session_close`) are registered.
- **Session TTL Caps:** Ephemeral MCP forwarder sessions opened by `broker.session_open` default to `5m` (`300s`) and are hard-capped at `30m` (`1800s`), auto-closing on expiry (`broker.session_expire` audit event) or MCP shutdown (`CloseAll`).
- **Out-of-Band Approval Gate:** Non-interactive writes/deletes return `status: "pending_approval"` with `approval_id` and `params_hash`. The MCP actor (`mcp:<client>`) cannot approve its own or any approval (`policy.Engine.Approve` denies `actor` starting with `mcp:`). An operator must inspect and approve out-of-band on the host terminal:
  ```sh
  proxybridge approval list --status pending
  proxybridge approval approve --id <approval_id>
  ```
  Consumption binds cryptographically to `params_hash` and consumes atomically via a single `UPDATE ... WHERE status = 'approved' AND expires_at > ?` transaction.

---

## 4. Allowlist Serialization & Canary Testing

- **Structural Allowlist:** Public outputs serialize from explicit allowlisted structs in [`pkg/contracts/contracts.go`](../pkg/contracts/contracts.go) (`ProviderSummary`, `ProxySummary`, `BrokerSessionInfo`, `ProfileExportResult`, `ErrorDetail`). Internal structs such as `provider.ResolvedCredential` and raw HTTP response bodies never cross serialization boundaries.
- **Profile Exports:** `proxybridge profile export --id <id>` reconstructs WireGuard INI output exclusively from sanitized SQLite metadata (`peers`, `interface_addresses`, `dns`, `mtu`) and substitutes `PrivateKey = [REDACTED]` and `PresharedKey = [REDACTED]`.
- **Automated Security Gates:**
  - Canary test suites (`TestCanarySecretLeakageProtection`, `TestEndToEndCanaryAndUntrustedSanitization`, `TestM2EndToEndCredentialBrokerAndCLICanary`, `TestM3DiagnosticsHistoryAndCanaryProtection`, `TestM4StandardSOCKS5AndWireGuardProfileCanary`, `TestM5MCPServerApprovalsBrokerSessionsAndCanary`) assert zero occurrences of high-entropy canary tokens across CLI output, MCP frames, stderr, child env, and non-vault SQLite tables.
  - Eight Go fuzz targets (`FuzzSanitizeProviderText`, `FuzzParseWireGuardConfig`, `FuzzMCPServerInput`, `FuzzVaultDecrypt`, `FuzzHTTPConnectParsing`, `FuzzSOCKS5ProtocolParsing`, `FuzzParamsHashCanonicalization`, `FuzzURnetworkResponseParsing`) continuously verify zero-panic and zero-secret-leak invariants.

---

## 5. Hash-Chained Audit Verification

Every privileged operation writes an entry to `audit_log` chained over canonical SHA-256 digests (`prev_hash` -> `entry_hash`). Verify full integrity at any time:

```sh
proxybridge --json audit verify
```

A tampered sequence, missing row, corrupt timestamp, or altered JSON field fails immediately with exit code `1` (`AUDIT_INTEGRITY_ERROR`) and reports `broken_at_seq`.

**Trust Boundary & External Anchoring Limitations:** Local SQLite hash-chaining + `BEFORE UPDATE`/`BEFORE DELETE` triggers defend against casual edits and accidental truncation, **not** an attacker who already holds read-write filesystem access to `proxybridge.db`. Such an attacker can `DROP TRIGGER`, alter historical rows, and recompute every downstream `entry_hash` from `seq=1` onward. For stronger non-repudiation in high-assurance deployments, periodically export `proxybridge --json audit verify` checkpoints (`last_seq` + `last_entry_hash`) to an external append-only sink (write-once object lock storage, remote syslog, signed git tag, or RFC 3161/Rekor timestamping service).

---

## 6. Secret & Key Rotation Guidance

1. **Provider API Keys (URnetwork / Upstream Proxy Credentials):**
   - Generate a replacement API key in the URnetwork portal (`ur.io`), add it via `proxybridge provider add urnetwork --name <label> --token-stdin`, migrate active workloads to newly created `proxy_id` handles, delete old proxies with `proxybridge proxy delete --id <old_px>`, and revoke the old API key upstream.
   - See [Recovery Runbook #4](RECOVERY.md#4-revoking-a-compromised-urnetwork-api-key-and-rotating-credentials) for incident response steps.
2. **Vault Master Key (`proxybridge vault rotate` / `SecretStore.RotateMasterKey`):**
   - `proxybridge vault rotate --passphrase-fd 3 --new-passphrase-fd 4` (guarded by `ScopeDestructive` out-of-band approval) invokes `VaultStore.RotateMasterKey` to derive a fresh salt and Argon2id key, re-seal `__keycheck__` and every entry with fresh 24-byte nonces under the vault advisory lock, write atomically to `vault.enc` (`0600`), and invalidate the old passphrase immediately.
3. **Host Passphrase Hygiene:**
   - Use `--passphrase-fd <fd>` when launching non-interactive automation or `proxybridge mcp serve` rather than shell-exported plaintext variables. Zero temporary pipes/descriptors immediately after process start.
