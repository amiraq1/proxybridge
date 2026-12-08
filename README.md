# ProxyBridge

**ProxyBridge** is a local-first, zero-trust, modular hexagonal network and proxy management CLI (and client-agnostic MCP `stdio` server) written in **100% pure Go (`CGO_ENABLED=0`)**.

It is engineered to run identically on **Termux (`android/arm64`)**, **Linux (`amd64`/`arm64`)**, **macOS (`arm64`/`amd64`)**, and **Windows (`amd64`/`arm64`)** as a single static binary with pure-Go SQLite (`modernc.org/sqlite`) and local authenticated credential storage (`Argon2id` + `XChaCha20-Poly1305`).

---

## Core Guarantees

- **Zero-Trust Credential Broker:** CLI callers and AI/MCP agents interact strictly with opaque `proxy_id` handles—never raw `http://user:pass@host:port` URLs, URnetwork JWTs/API keys, or WireGuard private keys.
- **Encrypted Local Vault (`0600`):** Secrets stay isolated inside `~/.config/proxybridge/vault.enc` (`Argon2id` + `XChaCha20-Poly1305` with per-key AAD and memory zeroing).
- **Deny-by-Default Policy & Out-of-Band Approvals:** Read, write, and destructive actions are explicitly mapped. Agent/non-interactive writes and deletes pause with exit code `3` (`pending_approval`) + `params_hash` until a human operator approves out-of-band (`proxybridge approval approve --id ...`).
- **Modular Multi-Provider Core:**
  - `urnetwork`: URnetwork Operator & Hosted Proxy tracks (`https://api.bringyour.com`) with plan/entitlement detection, HTTP-200 error inspection, and crash-safe `operation_journal` reconciliation (`TrackSDK` explicitly returns `ErrUnsupported` in v0.1).
  - `standard`: Manual `http`, `https`, and `socks5` proxy endpoints imported via hidden prompt or `--url-stdin`.
  - `wireguard`: Offline INI `.conf` configuration validation, isolated `PrivateKey`/`PresharedKey` storage, and `[REDACTED]` profile export (configuration management only; no native WireGuard tunnel execution in v0.1).
  - `mock`: Deterministic offline provider for testing and contracts.
- **Tamper-Evident Audit Log:** Append-only SQLite `audit_log` protected by `UPDATE`/`DELETE` triggers and verifiable SHA-256 hash chaining (`proxybridge audit verify`).

---

## Architecture Overview

```text
cmd/proxybridge         Cobra CLI + MCP stdio entrypoint (single static binary)
internal/core           Provider-agnostic orchestration, operation journal, diagnostics & broker flows
internal/policy         Deny-by-default scope evaluator, out-of-band approvals, sanitizer
internal/secrets        Argon2id + XChaCha20-Poly1305 encrypted SecretStore vault (0600)
internal/storage        Pure-Go SQLite (modernc.org/sqlite, WAL, triggers, migrations)
internal/audit          Canonical SHA-256 hash-chained audit logger & chain verifier
internal/proxy          Authenticated 127.0.0.1 ephemeral forwarder (HTTP + SOCKS5) & session TTL manager
internal/diagnostics    Multi-sample reachability/latency, direct-vs-proxy exit IP, and DNS leak probes
internal/mcp            Client-agnostic JSON-RPC 2.0 stdio MCP server
internal/providers/     Independent hexagonal adapters: urnetwork, standard, wireguard, mock
pkg/                    Public contracts, DTOs, coded errors/exit codes, and provider interfaces
```

---

## Installation & Pure-Go Build (`CGO_ENABLED=0`)

Requires Go matching `go.mod` (`go 1.26.0+`; CI tested on Go `1.27.x`). No C compiler, Android NDK, or system SQLite library is needed for the CLI binary (`pkg/bridge` Android `.aar` binds via `gomobile` with NDK in Android CI).

### Build From Source

```sh
git clone <repo-url> proxybridge
cd proxybridge
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ./bin/proxybridge ./cmd/proxybridge
```

### Cross-Compile Examples

```sh
# Termux / Android ARM64
CGO_ENABLED=0 GOOS=android GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o proxybridge_android_arm64 ./cmd/proxybridge

# Linux (x86_64 / ARM64)
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o proxybridge_linux_amd64 ./cmd/proxybridge
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o proxybridge_linux_arm64 ./cmd/proxybridge

# macOS (Apple Silicon / Intel)
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o proxybridge_darwin_arm64 ./cmd/proxybridge
CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o proxybridge_darwin_amd64 ./cmd/proxybridge

# Windows (x86_64 / ARM64)
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o proxybridge_windows_amd64.exe ./cmd/proxybridge
CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o proxybridge_windows_arm64.exe ./cmd/proxybridge
```

### Verifying Signed GitHub Releases

Release artifacts publish `SHA256SUMS.txt` alongside a keyless Sigstore Cosign signature (`.sig`, `.pem`, `.bundle`):

```sh
cosign verify-blob \
  --certificate SHA256SUMS.txt.pem \
  --signature SHA256SUMS.txt.sig \
  --certificate-identity-regexp "https://github.com/.+/.github/workflows/release.yml@refs/tags/v.*" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  SHA256SUMS.txt

sha256sum -c SHA256SUMS.txt --ignore-missing
```

---

## CLI Quickstart

```sh
# Inspect build, local SQLite DB, and vault state
proxybridge version
proxybridge --json status

# 1. Register a URnetwork provider (initializes vault if absent; reads token via stdin or TTY)
printf '%s\n' "$URNETWORK_API_KEY" | proxybridge provider add urnetwork --name primary --token-stdin
proxybridge provider status --id <provider_id>

# 2. Provision a hosted proxy (never emits credentials)
proxybridge proxy create --provider <provider_id> --type https --name work-exit
proxybridge proxy list

# 3. Or import a standard HTTP/HTTPS/SOCKS5 proxy / WireGuard profile
printf '%s\n' "socks5://user:pass@203.0.113.10:1080" | proxybridge proxy import --provider <std_provider_id> --name socks-edge --url-stdin
proxybridge profile import-wg --provider <wg_provider_id> --name wg0 --conf-file ./wg0.conf
proxybridge profile export --id <wg_profile_id>   # PrivateKey/PresharedKey replaced with [REDACTED]

# 4. Run commands through the ephemeral authenticated Credential Broker
proxybridge exec --proxy <proxy_id> -- curl -fsS https://api.ipify.org

# 5. Run diagnostics (latency, reachability, direct vs proxy exit IP, DNS checks)
proxybridge diag direct --samples 3
proxybridge diag check --proxy <proxy_id> --samples 5
proxybridge diag history --proxy <proxy_id> --limit 10

# 6. Verify tamper-evident audit chain integrity & reconcile pending journal entries
proxybridge audit verify
proxybridge reconcile

# 7. Rotate vault master passphrase (requires out-of-band approval)
proxybridge vault rotate --passphrase-fd 3 --new-passphrase-fd 4
```

Use `--passphrase-fd <fd>` for non-interactive vault decryption without placing passphrases on the command line:

```sh
exec 3<<<"$VAULT_PASSPHRASE"
proxybridge --passphrase-fd 3 proxy test --id <proxy_id>
exec 3<&-
```

---

## Standard MCP `stdio` Server Configuration

`proxybridge mcp serve` exposes a client-agnostic JSON-RPC 2.0 MCP server over `stdio` (compatible with Claude Code, Codex, Cursor, or custom hosts).

- **`stdout`** carries **only** JSON-RPC 2.0 frames.
- **`stderr`** carries redacted operational logs (`[proxybridge-mcp] ...`).
- **`--passphrase-fd <fd>`** unlocks the vault cleanly without reading JSON-RPC `stdin` (`mcp serve` never prompts interactively on `stdin`).

Example client MCP launcher wrapper (`mcp-proxybridge.sh`):

```sh
#!/usr/bin/env bash
set -euo pipefail
exec 3< /path/to/secure-0600-passphrase-file
exec proxybridge --passphrase-fd 3 mcp serve --client-name my-agent
```

Example MCP client JSON config:

```json
{
  "mcpServers": {
    "proxybridge": {
      "command": "/path/to/mcp-proxybridge.sh",
      "args": []
    }
  }
}
```

### Exposed MCP Tools

- **Read:** `provider.list`, `provider.status`, `proxy.list`, `proxy.test`, `diag.check`, `diag.history`
- **Gated Write / Destructive (requires out-of-band `approval_id`):** `proxy.create`, `proxy.delete`, `broker.session_open`
- **Owner Session Close:** `broker.session_close`
- **Explicitly Excluded:** `approval.approve`, `vault.*`, and `profile.export` are **never** exposed over MCP.

When an agent invokes a write/destructive tool without approval, ProxyBridge returns `isError: true` with `pending_approval`, `approval_id`, and `params_hash`. Approve out-of-band on the host shell:

```sh
proxybridge approval list --status pending
proxybridge approval approve --id <approval_id>
proxybridge approval deny --id <approval_id> --note "reason"
```

---

## Deterministic Exit Codes

| Exit Code | Constant | Meaning |
| --- | --- | --- |
| `0` | `ExitSuccess` | Operation completed cleanly |
| `1` | `ExitGeneralError` | Internal/vault/SQLite failure or `audit verify` hash mismatch |
| `2` | `ExitUsageValidation` | Invalid CLI flags, arguments, or malformed profile/config input |
| `3` | `ExitPolicyOrApproval` | Policy denial or pending/invalid/expired out-of-band approval |
| `4` | `ExitProviderNetwork` | Upstream provider API error, timeout, HTTP-200 error, or unreachable diagnostics |
| `5` | `ExitUnsupported` | Operation or capability unsupported (`ErrUnsupported`, e.g., plan tier gate or WG HTTP exec) |

---

## Documentation & Specifications

- [Architecture RFC (RFC-001)](docs/RFC-001-ARCHITECTURE.md)
- [Provider Abstraction RFC (RFC-002)](docs/RFC-002-PROVIDER-ABSTRACTION.md)
- [Zero-Trust Security Model RFC (RFC-003)](docs/RFC-003-SECURITY-MODEL.md)
- [Security Architecture & Threat Model](docs/SECURITY.md)
- [Operator Recovery Runbooks](docs/RECOVERY.md)
- [URnetwork Verified Limits & Sources](docs/LIMITS-AND-SOURCES.md)
