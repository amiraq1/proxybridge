# PR-03: Hev TUN-to-SOCKS5 PoC — Plan and Proof Obligations

Status: Stage A (Go UDP ASSOCIATE) implemented. Stage B (Hev on device) pending CI/device.
Baseline: `main` at `86ff002` (PR #6 merged). Branch: `feature/hev-tun-poc`.
Candidate pinned for evaluation: hev-socks5-tunnel `74a76b9` (v2.21.0), MIT;
submodules hev-task-system/yaml/hev-socks5-core MIT, lwIP BSD-3-Clause.
License notices must ship in the final release; versions pinned, never floating.

## Proof obligation 1 — native socket protection (ADR-2)

Hev's JNI surface (`TProxyStartService(config_path, fd)`, `TProxyStopService`,
`TProxyIsRunning`, `TProxyGetStats`) has no `VpnService.protect()` callback,
and `socks5.mark` (Linux socket marks) is not equivalent to Android protect().

Resolution by architecture, to be proven on device:

- Hev only ever connects to the configured SOCKS5 server address
  (`socks5.address`/`port` in its config; session code dials `srv->addr` only).
- ProxyBridge pins that address to the literal loopback `127.0.0.1` and the
  ephemeral port of the local Go forwarder session. Loopback traffic is not
  captured by the TUN routes, so Hev sockets cannot loop into the tunnel.
- All real egress sockets are opened by Go (forwarder upstream dials) and are
  protected synchronously via the ADR-1 `SocketProtector` callback (PR-04),
  hooked into the existing `net.Dialer.Control` in `newUpstreamDialer`.
- Config generation must refuse any non-loopback SOCKS5 address. This is a
  hard invariant, enforced in code and tests, not a convention.

Device proof required: with full-device routes active, external IP equals the
proxy exit, no traffic loop, and killing the Go session stops egress
(no silent direct fallback).

## Proof obligation 2 — UDP end to end

- Stage A done: local forwarder implements RFC 1928 UDP ASSOCIATE, relaying
  only via SOCKS5 upstreams; HTTP/HTTPS upstreams are refused honestly.
- Remaining: Hev UDP mode (`socks5.udp: udp`) against the local relay,
  upstream UDP support per provider, QUIC/DNS behaviour, fragmentation
  (FRAG != 0 is dropped by the forwarder; Hev must not emit fragments).
- DNS: `mapdns` initial path per ADR-3, proven by a DNS-leak test.

## Build integration (Stage B)

- Vendor Hev as a pinned git submodule under `apps/android/third-party/`
  (with its submodules), build `libhev-socks5-tunnel.so` for `arm64-v8a`
  via Android NDK in CI; no prebuilt binaries committed.
- Kotlin `HevTunnelEngine : TunnelEngine` wraps `TProxyService` JNI,
  writes the generated config to app-private storage, passes the TUN fd,
  and maps start/stop/stats. The service stays engine-agnostic.
- Config is generated from the bridge session (loopback addr/port +
  session credentials), never hand-edited, never containing upstream
  provider credentials.

## Gates before production adoption

1. TCP end-to-end through TUN -> Hev -> local forwarder -> upstream, exit IP correct.
2. UDP end-to-end (DNS + a UDP echo/QUIC check) via SOCKS5 upstream.
3. No loop, no leak, no direct fallback on session/engine failure.
4. Stop/revoke cleans native resources; repeated cycles leak no fds.
5. RAM/CPU measured on a real device; stats surface verified.
6. License notices packaged; submodule pins recorded.

If any gate fails, re-evaluate the engine instead of working around it.
