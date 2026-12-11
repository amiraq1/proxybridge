# F-003: Android Keystore key-wrapping hardening (design only)

**Status:** design proposal. No code is implemented. A vault-blob format change and a
Keystore migration need explicit approval before implementation.

**Scope:** `apps/android/.../security/VaultKeyManager.kt` and its callers.
The Go vault (`internal/secrets`) stays unchanged.

## 1. Current behavior

- `AndroidKeyStoreCipher` creates one AES-256-GCM key with alias
  `proxybridge_vault_aes256_wrap_v1` in `AndroidKeyStore`
  (`VaultKeyManager.kt:58-79`).
- The wrapped passphrase (IV + ciphertext, Base64) is stored in
  `SharedPreferences` (`VaultKeyManager.kt:85-107`).
- `VaultKeyManager.getOrCreatePassphrase()` loads and decrypts the blob, or
  generates a 32-byte passphrase, wraps it, saves it synchronously
  (`commit()`), and throws if the save fails (`VaultKeyManager.kt:122-148`).
- The app manifest disables backup (`AndroidManifest.xml:8-10`).

## 2. Gaps found in the audit

| ID | Gap | Evidence |
|----|-----|----------|
| F-003-a | The decrypt path calls `getOrCreateSecretKey()`, so a missing or invalidated key is silently re-created. The old ciphertext then cannot be decrypted, and the user sees a generic unlock failure. | `VaultKeyManager.kt:52-53`, `:70-78` |
| F-003-b | The key is not bound to device unlock or user authentication. Any code in the app process can unwrap the passphrase while the device is unlocked. | `KeyGenParameterSpec` lacks `setUserAuthenticationRequired` / `setUnlockedDeviceRequired` |
| F-003-c | StrongBox is not requested, and a TEE fallback is not recorded. The security level cannot be verified after the fact. | `KeyGenParameterSpec.Builder` at `VaultKeyManager.kt:63-72` |
| F-003-d | The blob has no version or key-alias field, so keys cannot be rotated or migrated safely. | `EncryptedSecretBlob` is only `iv` + `ciphertext` (`:15-18`) |
| F-003-e | Key loss has no recovery path. A factory reset or key invalidation destroys the only wrapped copy of the passphrase. | no recovery API |
| F-003-f | A save failure throws, which blocks vault creation, but the caller only shows "Failed to unlock vault". | `VaultKeyManager.kt:140-143` |

## 3. Proposed design

### 3.1 Key hierarchy

1. Generate a random 32-byte vault passphrase (unchanged).
2. Create a KEK in `AndroidKeyStore`: AES-256-GCM, `setRandomizedEncryptionRequired(true)`,
   `setUnlockedDeviceRequired(true)`.
3. Prefer StrongBox (`setIsStrongBoxBacked(true)`). If StrongBox is unavailable,
   fall back to TEE **once**, at creation time only, and store `strongbox=false` in the blob.
4. Wrap the passphrase with the KEK. Never store plaintext.

Optional profile (needs product decision): `setUserAuthenticationRequired(true)` with a
short validity window. This blocks silent unlock in the background. Default: off, so
`exec` style flows keep working.

### 3.2 Blob format v2 (needs approval)

```json
{ "v": 2, "alias": "proxybridge_vault_wrap_v2", "iv_b64": "...", "ct_b64": "..." }
```

Keep the v1 reader. Write v2 only after a successful decrypt and a successful `commit()`.

### 3.3 Separate create and load paths

- `load()` decrypts only. It never creates a key.
- `create()` creates the key and wraps a new passphrase.
- If `load()` finds ciphertext but the alias is gone, return
  `KeyUnavailableException` (a typed error). Do not generate a new key and do not
  overwrite the blob. The caller shows a recovery message.

### 3.4 Migration

1. Read v1 blob.
2. Decrypt under the v1 alias.
3. Create the v2 alias (StrongBox if available).
4. Wrap the same passphrase, write v2 atomically with `commit()` off the main thread.
5. Delete the v1 blob only after `commit()` returns true.
6. Keep v1 readable for one release.

Migration runs once and is idempotent. On any failure, keep v1 and stay on the current path.

### 3.5 Recovery

Document that a lost KEK means a lost passphrase. Offer an explicit recovery-code export at
setup (separate finding). Never auto-delete `vault.enc` and never silently re-init.

### 3.6 Why `setUserAuthenticationRequired` is not adopted

`setUserAuthenticationRequired(true)` ties every unwrap to a recent device or biometric
authentication. ProxyBridge needs the passphrase when a background session starts, for
example `proxybridge exec` and an `broker.session_open` request from MCP. There is no
human present at that moment. Requiring authentication would break those flows, or the
app would have to cache the passphrase in memory for the whole session, which removes
the benefit. Key invalidation after a lock-screen change would also lock users out.

Decision: do not require user authentication on the KEK in this release. The activity
already gates unlock behind `BiometricGate`, but that is an app-level check, not a
Keystore binding.

**Residual risk:** while the device is unlocked, code that runs in the app process, or an
attacker with root or a compromised app sandbox, can ask AndroidKeyStore to unwrap the
passphrase without a new biometric prompt. The KEK still cannot leave the TEE/StrongBox,
but it is not bound to the user. If the product accepts an interactive-only unlock later,
this option should be turned on.

## 4. Test plan

Unit tests with fake cipher and blob store:

- v1 blob decrypts and migrates to v2 exactly once.
- Save failure during migration keeps v1 and throws.
- Missing key returns `KeyUnavailableException` and does not write.
- StrongBox unavailable falls back to TEE and records `strongbox=false`.
- No plaintext passphrase appears in stored bytes.

Instrumentation tests (device required):

- StrongBox key creation when the device supports it.
- Key invalidation after lock-screen change returns the typed error.

## 5. Risks and approval gates

- Blob format change: needs approval.
- Keystore key migration: needs approval; a failed migration can lock users out.
- StrongBox availability varies by device.
- `setUserAuthenticationRequired` changes UX and background behavior.

No part of this design is implemented on `security/remediation`.
