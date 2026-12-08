# ProxyBridge Operator Recovery Runbooks

This document provides step-by-step recovery procedures for local state, vault encryption, SQLite integrity, crashed journal operations, and compromised upstream credentials.

Default state paths (`os.UserConfigDir()` fallback `~/.config/proxybridge`):
- SQLite database: `~/.config/proxybridge/proxybridge.db` (plus `-wal` / `-shm` while active)
- Encrypted secret vault: `~/.config/proxybridge/vault.enc`

Override state paths explicitly with `--db <path>` and `--vault <path>` on any command.

---

## 1. Forgotten Vault Passphrase vs Corrupted `vault.enc`

ProxyBridge has **no master-key escrow or recovery backdoor**. Passphrases never touch disk, and decryption uses `Argon2id` + authenticated `XChaCha20-Poly1305`.

### 1.1 Triage: Wrong Passphrase vs Corrupted File

Run a vault-backed read (`proxybridge provider status --id <provider_id>`) and inspect the error:

- **`[VAULT_LOCKED] invalid vault passphrase`** (`secrets: invalid passphrase`):
  - The vault JSON structure and KDF header are intact, but the `__keycheck__` record failed AEAD authentication for the passphrase provided.
  - Check for accidental trailing whitespace/newlines when using `--passphrase-fd`, keyboard layout mismatches, or whether a passphrase was rotated.
- **`[GENERAL_ERROR] failed to unlock encrypted vault`** (`secrets: vault format corrupted`):
  - `vault.enc` is truncated, non-JSON, larger than `16 MiB`, has out-of-range Argon2id KDF parameters, or failed JSON parsing.
- **`status` / file permissions check:**
  ```sh
  ls -la ~/.config/proxybridge
  proxybridge --json status
  ```
  Ensure the directory is `0700` and `vault.enc` is `0600`.

### 1.2 Recovery When a Valid Backup Exists

1. Stop all active `proxybridge` / `proxybridge mcp serve` processes so nothing holds stale file handles.
2. Preserve the damaged file for forensics before overwriting:
   ```sh
   mv ~/.config/proxybridge/vault.enc ~/.config/proxybridge/vault.enc.corrupt.$(date -u +%Y%m%dT%H%M%SZ)
   ```
3. Restore `vault.enc` from your offline encrypted backup with strict `0600` permissions:
   ```sh
   install -m 0600 /secure/backup/vault.enc ~/.config/proxybridge/vault.enc
   ```
4. Verify unlock and provider status:
   ```sh
   proxybridge --json provider status --id <provider_id>
   ```

### 1.3 Cold Recovery (Forgotten Passphrase or Unrecoverable `vault.enc`)

If the passphrase is lost or `vault.enc` has no valid backup, stored ciphertexts cannot be recovered mathematically. Re-provision secrets cleanly:

1. Back up the current state directory (`proxybridge.db*` and broken `vault.enc`).
2. Move `vault.enc` out of the active path (note: existing `providers.auth_ref` and `proxies.cred_ref` rows in SQLite still point to keys that existed in the old vault):
   ```sh
   mkdir -p ~/.config/proxybridge/backup-$(date -u +%Y%m%dT%H%M%SZ)
   mv ~/.config/proxybridge/vault.enc ~/.config/proxybridge/backup-*/
   ```
   - If you also want a clean state DB preserving old forensics in archive, move `proxybridge.db*` into the backup folder too (recommended when rebuilding cleanly), then re-register providers and re-import profiles:
   ```sh
   # Re-initialize vault and add URnetwork provider via stdin (never CLI flags)
   printf '%s\n' "$NEW_URNETWORK_API_KEY" | proxybridge provider add urnetwork --name primary --token-stdin

   # Re-import manual HTTP/HTTPS/SOCKS5 proxies
   printf '%s\n' "$PROXY_URL" | proxybridge proxy import --provider <standard_provider_id> --name backup-http --url-stdin

   # Re-import WireGuard profiles
   proxybridge profile import-wg --provider <wg_provider_id> --name wg-exit --conf-file /path/to/wg0.conf
   ```
3. Verify the rebuilt state:
   ```sh
   proxybridge --json status
   proxybridge --json audit verify
   ```

---

## 2. SQLite WAL Backup, `PRAGMA integrity_check`, & `audit verify`

ProxyBridge opens SQLite with `WAL` mode (`PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;`). Copying `proxybridge.db` alone while active `-wal` frames exist can miss recent commits or create a torn snapshot.

### 2.1 Creating Consistent Backups

**Option A — Quiesced cold copy (no `sqlite3` CLI required):**
1. Stop all running `proxybridge` and `proxybridge mcp serve` processes.
2. Checkpoint WAL if `sqlite3` is installed (or rely on clean close of all DB handles), then copy both `proxybridge.db` and `vault.enc` together with `0600` permissions:
   ```sh
   install -d -m 0700 ~/proxybridge-backups/$(date -u +%Y%m%dT%H%M%SZ)
   cp ~/.config/proxybridge/proxybridge.db* ~/.config/proxybridge/vault.enc ~/proxybridge-backups/$(date -u +%Y%m%dT%H%M%SZ)/
   chmod 0600 ~/proxybridge-backups/*/*
   ```

**Option B — Online atomic snapshot with `sqlite3` CLI:**
```sh
sqlite3 ~/.config/proxybridge/proxybridge.db ".backup '/tmp/pb-snapshot.db'"
chmod 0600 /tmp/pb-snapshot.db
```

### 2.2 Checking SQLite Structural Integrity

Run SQLite integrity and foreign-key verification against a snapshot (or quiesced DB):

```sh
sqlite3 ~/.config/proxybridge/proxybridge.db "PRAGMA integrity_check;"
sqlite3 ~/.config/proxybridge/proxybridge.db "PRAGMA foreign_key_check;"
```

- `PRAGMA integrity_check;` must return `ok`.
- `PRAGMA foreign_key_check;` must return zero rows.
- If corruption occurred (for example after sudden power loss on bad storage), restore both `proxybridge.db` and `vault.enc` from the matching snapshot timestamp so `auth_ref`/`cred_ref` mappings remain synchronized.

### 2.3 Verifying the Tamper-Evident Audit Chain

```sh
proxybridge --json audit verify
```

Expected output (`exit_code = 0`):
```json
{
  "schema_version": "proxybridge/v1",
  "ok": true,
  "command": "proxybridge audit verify",
  "data": {
    "valid": true,
    "checked_count": 12,
    "last_seq": 12
  }
}
```

If `audit verify` returns exit code `1` (`AUDIT_INTEGRITY_ERROR`) reporting `broken_at_seq`:
1. Halt automated MCP/agent access immediately (`stop proxybridge mcp serve`).
2. Compare the local DB against the latest verified off-host backup starting from `broken_at_seq`.
3. Treat every credential stored in `vault.enc` or active since the timestamp before `broken_at_seq` as potentially tampered/exposed and rotate keys per Runbook #4.

---

## 3. Reconciling Stuck `operation_journal` Entries (`intent` / `sent`)

Mutating cloud operations (such as `hosted_proxy.create`) follow a crash-safe write-ahead journal:

`intent` -> `sent` -> `confirmed` | `reconciled` | `failed` | `aborted`

If Android LMK or a hard crash interrupts `proxybridge` while an API request is in flight, a row may remain in `intent` or `sent` (and its local proxy row may remain in `provisioning`). **Never blindly issue a second `proxy create` until reconciled.**

### 3.1 Inspect Pending Journal Rows

1. Check journal pending count via CLI:
   ```sh
   proxybridge --json status
   ```
   Look at `data.pending_journal` (`COUNT(*)` of rows in `intent` or `sent`).
2. Inspect exact stuck journal rows (requires read-only SQLite query):
   ```sh
   sqlite3 -header -column ~/.config/proxybridge/proxybridge.db \
     "SELECT id, correlation_tag, provider_id, operation, external_id, state, attempt_count, last_error_code, updated_at
      FROM operation_journal
      WHERE state IN ('intent', 'sent')
      ORDER BY created_at;"
   ```
   And inspect any local `provisioning` proxy rows:
   ```sh
   sqlite3 -header -column ~/.config/proxybridge/proxybridge.db \
     "SELECT id, provider_id, correlation_tag, external_id, status, updated_at
      FROM proxies
      WHERE status = 'provisioning';"
   ```

### 3.2 Reconcile Against Upstream Provider Truth

1. **If `state = 'intent'`** (crash occurred *before* HTTP transmission):
   - No remote API request was sent. Mark the orphaned journal row `aborted` and mark its `provisioning` proxy row `error` (or delete the unprovisioned stub), then re-run creation cleanly if still needed.
2. **If `state = 'sent'`** (crash occurred *during or after* upstream `POST /network/auth-client`):
   - Note the `correlation_tag` (`pb_...`). ProxyBridge sends this tag in URnetwork's `description` / `device_name` fields.
   - Verify whether the remote client was actually created upstream using `proxybridge provider status --id <provider_id>` (checks `remote_client_count`) or inspecting clients in the URnetwork account dashboard for matching `<correlation_tag>`.
   - **If the remote resource DOES exist upstream:** adopt or remove the orphaned upstream client via the URnetwork dashboard/API so you do not leak billed/quota slots, then finalize the local DB rows (`reconciled`/`active` if adopting `external_id`, or `aborted`/`deleted` if removed upstream).
   - **If the remote resource DOES NOT exist upstream:** transition the local journal row to `aborted` and proxy row to `error` before attempting a new `proxybridge proxy create`.

3. **Always run final health checks after manual DB recovery:**
   ```sh
   proxybridge --json status
   proxybridge --json audit verify
   ```

---

## 4. Revoking a Compromised URnetwork API Key & Rotating Credentials

Follow this playbook immediately if a URnetwork `urn_...` API key, JWT, host backup, or active terminal session may have been exposed.

### 4.1 Immediate Containment

1. **Revoke upstream first:** Log in to URnetwork (`ur.io`) and **delete/revoke the compromised API key** in Account Settings -> API Keys. This invalidates the bearer token on `https://api.bringyour.com` immediately, regardless of local state.
2. **Kill running local brokers & MCP servers:** Terminate any active `proxybridge mcp serve` or `proxybridge exec` processes so all ephemeral `127.0.0.1` session listeners close and in-memory upstream credentials are purged.

### 4.2 Audit Impact Window

Inspect recent actions and proxy usage:

```sh
proxybridge --json audit verify
sqlite3 -header -column ~/.config/proxybridge/proxybridge.db \
  "SELECT seq, timestamp, actor, action, target_id, outcome
   FROM audit_log
   ORDER BY seq DESC
   LIMIT 50;"
```

Look for unexpected `proxy.create`, `proxy.delete`, `proxy.exec`, or `broker.session_open` events, as well as active proxies under `proxybridge proxy list`.

### 4.3 Provision Replacement Key & Clean Up Old Proxies

1. Generate a **new** URnetwork API key in the URnetwork portal.
2. Register a replacement provider cleanly via stdin (do **not** put keys in command arguments or env vars visible to untrusted tools):
   ```sh
   printf '%s\n' "$NEW_URNETWORK_API_KEY" | proxybridge provider add urnetwork --name urn-rotated --token-stdin
   unset NEW_URNETWORK_API_KEY
   ```
3. Verify the new provider works and inspect remote state:
   ```sh
   proxybridge --json provider status --id <new_provider_id>
   ```
4. If hosted proxies provisioned under the old credential might have leaked credentials (`user:pass@proxy`), delete them and re-create replacements on the new provider:
   ```sh
   proxybridge proxy delete --id <compromised_proxy_id>
   proxybridge proxy create --provider <new_provider_id> --type https --name rotated-exit
   ```
5. Disable/remove the old `providers` entry or purge its old `vault.enc` record, and rotate the vault passphrase if host access was compromised (see [Security Architecture: Secret & Key Rotation Guidance](SECURITY.md#6-secret--key-rotation-guidance)).
6. Confirm zero pending anomalies:
   ```sh
   proxybridge --json status
   proxybridge --json audit verify
   ```
