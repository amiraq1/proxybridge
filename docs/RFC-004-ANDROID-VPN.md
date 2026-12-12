# RFC-004: Android VPN Foundation — VpnService, TUN-to-SOCKS5, and Bridge Session Contracts

- **Status:** Draft for design approval (PR-01). No VPN functionality exists yet; this RFC defines contracts and gates before implementation.
- **Baseline:** `v0.3.1` at commit `3681ae4`. Verified 2026-12-12: `gofmt` clean, `go vet` clean, CLI builds, `go test -count=1 ./...` passes in all 16 test packages.
- **Related:** [RFC-001](RFC-001-ARCHITECTURE.md), [RFC-002](RFC-002-PROVIDER-ABSTRACTION.md), [RFC-003](RFC-003-SECURITY-MODEL.md), [F-003 Android Keystore migration](F-003-ANDROID-KEYSTORE-MIGRATION.md)

---

## 1. Goal and non-goals

Turn ProxyBridge on Android into a product that can establish a real device-level VPN connection, while keeping the standalone Termux CLI unchanged.

**In scope (v1):**

- Native Kotlin + Jetpack Compose UI (existing app), full-device VPN routing.
- `VpnService` + TUN interface + a TUN-to-SOCKS5 engine.
- Reuse of the Go core through explicit bridge contracts; no core rewrite.
- Signed APK distribution; separate Termux ARM64 CLI artifact.

**Non-goals (v1):**

- WireGuard tunnel execution. WireGuard remains profile management only and becomes an independent backend later; it must not be mixed into the HTTP/SOCKS5 path.
- Claiming full-device coverage for sources that cannot carry UDP (see §5).

## 2. Current state (verified against baseline)

| Part | State |
| --- | --- |
| Go core + CLI | Exists |
| Android + Compose app | Exists (`compileSdk`/`targetSdk` 35, `arm64-v8a` only) |
| Go bridge via gomobile (`pkg/bridge`) | Exists, JSON-envelope methods |
| Proxy/provider management, diagnostics | Exists |
| Local authenticated HTTP/SOCKS5 forwarder (`internal/proxy`) | Exists (`StartForwarder`, session credentials, TTL sessions) |
| Android `VpnService` / TUN packet handling | **Not present** |
| VPN sessions over the bridge | **Not present** |
| WireGuard runtime | **Not present** (config management only) |
| Signed Android release | Needs setup in release workflow |

### 2.1 Critical technical note: forwarder ≠ VPN

- The current forwarder accepts HTTP, CONNECT, and SOCKS5.
- The SOCKS5 implementation accepts `CONNECT` only; it does **not** implement `UDP ASSOCIATE` (`internal/proxy/socks5.go`).
- A traditional HTTP/HTTPS proxy carries TCP via CONNECT and does not provide general UDP forwarding.
- Therefore no source type may be advertised as "Full Device VPN" until its UDP path is built and tested. This is the largest architectural risk in the project.

## 3. Target architecture

```text
Android Application (Kotlin · Jetpack Compose · ViewModel)
  └─ VPN Control Layer (VpnController · Session Manager · State Machine)
       └─ ProxyBridgeVpnService (VpnService · TUN · DNS · Routes · Lifecycle)
            └─ TUN-to-SOCKS5 Engine (native; candidate: Hev Socks5 Tunnel)
                 └─ Local Authenticated Proxy Session (Go forwarder · session auth · socket protection)
                      ├─ HTTP / HTTPS upstream (TCP)
                      ├─ SOCKS5 upstream (TCP + UDP where supported)
                      └─ WireGuard backend (later, independent)
```

Responsibility split is mandatory:

- **Go core** owns accounts, secrets, providers, policy, audit.
- **TUN engine** owns packets only.
- **Kotlin layer** owns Android lifecycle, consent, notification, UI state.

Candidate engine: [Hev Socks5 Tunnel](https://github.com/heiher/hev-socks5-tunnel) (native, Android, IPv4/IPv6, TCP+UDP). Adoption requires, before any merge: license review, version pinning, NDK build reproducibility, and a compatibility proof against the local SOCKS5 session this project exposes — not merely adding it to Gradle.

### 3.1 Socket protection (loop prevention)

Every upstream socket opened on behalf of the tunnel MUST be passed through `VpnService.protect()` before connecting, so tunnel egress does not loop back into the TUN interface. The bridge session contract (§4) must therefore include a protection hook: either the Go side receives protected sockets, or dialing is delegated to a Kotlin-provided dialer. This decision is part of PR-01 approval and blocks PR-03.

### 3.2 TUN lifecycle

Follow the official Android order: `VpnService.prepare()` consent → start service → `Builder.establish()` → packet processing → deterministic cleanup on stop/revoke. `onRevoke()` must close the engine, the bridge session, and all resources, and surface `REVOKED` state to the UI. Foreground-service type must match target API requirements (Android 14+); a Play Store target also requires `targetSdk` 36 (Android 16) for submissions after 2026-08-31.

## 4. Contracts (PR-01 deliverable)

### 4.1 Go bridge session API (proposed, follows existing JSON-envelope style)

```text
StartProxySessionJSON(proxyID, optionsJSON)   -> { session_id, socks5_addr, session_user, session_pass, expires_at, capabilities }
ProxySessionStatusJSON(sessionID)             -> { state, bytes_in, bytes_out, started_at, expires_at }
StopProxySessionJSON(sessionID)               -> { stopped: true }   // idempotent
ProxyCapabilitiesJSON(proxyID)                -> { tcp, udp, dns, ipv6, coverage: "full" | "tcp_only" }
```

Rules:

- Provider credentials NEVER cross into Kotlin. Only short-lived local session credentials (as the forwarder already issues via `SessionCredentials()`) are returned.
- Session creation is deny-by-default under existing policy; duplicate sessions for the same proxy are refused unless explicitly requested.
- `StopProxySessionJSON` is idempotent and safe to call during revoke/cleanup races.
- Sessions carry a TTL and are reaped on expiry, vault lock, and bridge close.
- All new methods get unit + race tests before merge (PR-04 gate).

### 4.2 Kotlin interfaces (proposed)

| Interface | Responsibility |
| --- | --- |
| `VpnController` | Connect / disconnect commands |
| `VpnSessionManager` | Session ownership and state |
| `TunnelEngine` | Start/stop the TUN-to-SOCKS5 engine with a TUN fd |
| `BridgeSessionAPI` | Open/close proxy sessions over the Go bridge |
| `TunnelCapabilities` | TCP/UDP/DNS/IPv6 actually available for the chosen source |
| `VpnState` | Single source of truth for connection state |

Connection states: `DISCONNECTED → REQUESTING_PERMISSION → CONNECTING → CONNECTED → STOPPING → DISCONNECTED`, plus independent `FAILED`, `REVOKED`, `RECONNECTING`. Failure reasons must be specific (consent denied, upstream unreachable, DNS failure, auth failure, UDP unsupported). TUN configuration stays out of Compose UI code; UI observes `StateFlow`.

## 5. Capability matrix (product honesty rule)

| Source | TCP | UDP | Decision |
| --- | --- | --- | --- |
| HTTP proxy | Yes (CONNECT) | No (general) | Limited mode, labelled as such |
| HTTPS proxy | Yes (CONNECT) | No (general) | Limited mode, labelled as such |
| SOCKS5 | Yes | Only with `UDP ASSOCIATE` on both ends | Test, then certify per source |
| WireGuard | Yes | Yes | Independent backend, later |

The UI must never label an HTTP/HTTPS-only connection "Full VPN". Sources without UDP are either presented as limited coverage or refused when the user selects a mode requiring full coverage. Silent fallback to direct connection on tunnel failure is prohibited in full-coverage mode.

## 6. UDP, DNS, and leak prevention (PR-05 gate)

Required before the product may be called Full Device VPN:

- `UDP ASSOCIATE` in the local SOCKS5 forwarder; verify upstream SOCKS5 UDP support per source.
- DNS strategy that prevents direct queries outside the tunnel.
- IPv4 and IPv6 handling within the declared support scope.
- QUIC/UDP application tests.
- `protect()` on all upstream sockets (§3.1).
- Network-change handling (Wi-Fi ↔ mobile data).
- No silent direct-egress fallback when the tunnel fails.

## 7. Security gates (PR-06)

- **Issue #2 (Android Keystore):** key loss/invalidation must produce clear errors; never silently generate a new key over data encrypted with a previous one; define migration strategy; user-auth-bound keys are a separate product decision.
- **Issue #4 (local upstream):** decide how a local/LAN proxy address may be allowed from the Android bridge — explicit, narrow, opt-in setting; SSRF policy on connection targets stays as-is (metadata addresses remain blocked, per PR #5).
- No passwords/tokens in Logcat; strong temporary local-session authentication; cleanup of sessions/connections on stop/revoke; vault/Keystore failure tests; no secrets in plaintext config files.

## 8. Testing strategy

| Level | Coverage |
| --- | --- |
| Go unit | Sessions, credentials, protocols, cleanup |
| Go security | SSRF, DNS, auth, secrets (canary suite) |
| Go race | Concurrency, session close races |
| Kotlin unit | Service state, control operations |
| Android instrumentation | TUN, VpnService, permissions |
| Network | TCP, UDP, DNS, IPv4/IPv6 |
| Device | Wi-Fi, mobile data, app kill, revoke from Settings |
| Leak | Direct IP, DNS leak, traffic escape on failure |

Final acceptance is not the VPN icon in the status bar; it is proof that traffic takes the intended path and that traffic the product claims to protect does not leak directly.

## 9. Release and distribution (PR-08)

- Signed, installable APK with version info and integrity data; AAB if Play Store is targeted (requires `targetSdk` 36).
- Termux CLI as an independent Android ARM64 artifact, unaffected by Android app changes.
- `SHA256SUMS`, release signing, changelog.
- Release workflow must actually build APK/AAB, not only CLI artifacts.

## 10. PR sequence

| PR | Change | Merge gate |
| --- | --- | --- |
| PR-01 | This RFC + Go/Kotlin session contracts | Design approval |
| PR-02 | VpnService + service lifecycle | Android tests |
| PR-03 | TUN-to-SOCKS5 build + integration (PoC first) | Working PoC on a real device |
| PR-04 | Go bridge session management | Unit + race tests |
| PR-05 | UDP + DNS + socket protection | Network tests |
| PR-06 | Security hardening + Keystore | Security tests |
| PR-07 | VPN UI + statistics | UI + instrumentation |
| PR-08 | Release APK/AAB + Termux artifacts | Release verification |

Each PR carries: description, affected files, tests run with results, remaining risks, rollback instructions.

## 11. Release readiness gates (all required)

1. VpnService works and receives system consent correctly.
2. TUN-to-SOCKS5 passes TCP end-to-end (external IP as expected).
3. Every upstream connection is protected from looping into the tunnel.
4. DNS does not leak outside the approved protection path.
5. UDP is genuinely supported, or explicitly declared unsupported for that source.
6. IPv4/IPv6 tested within the declared scope.
7. Stop/revoke restores the network and cleans up resources.
8. No sensitive secrets in Logcat or exposed files.
9. Go tests, race tests, and Android tests pass.
10. Signed APK installs and its fingerprint verifies.
11. Termux CLI still works unaffected.
12. Per-provider/per-protocol capability and coverage limits are documented.

## 12. Open decisions for PR-01 approval

1. Socket-protection mechanism across the bridge (§3.1): protected sockets into Go vs Kotlin-delegated dialer.
2. TUN engine selection and license acceptance (Hev candidate).
3. DNS strategy (tunnel resolver vs upstream-provided).
4. Play Store targeting (drives `targetSdk` 36 timing) vs direct APK only.
5. Keystore user-auth binding policy (Issue #2) and local-upstream opt-in shape (Issue #4).

Priority order: baseline → session contracts → TUN-to-SOCKS5 PoC on a real Android device → UDP and provider integration. This avoids building a polished VPN UI on top of an incomplete network path.
