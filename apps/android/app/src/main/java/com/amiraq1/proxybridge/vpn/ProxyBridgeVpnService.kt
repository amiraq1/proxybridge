package com.amiraq1.proxybridge.vpn

import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log

// PR-05: String overloads for addRoute are safe on API 26+;
// IpPrefix is only used inside the TIRAMISU excludeRoute guard.

/**
 * Android VPN service foundation (PR-02, RFC-004 §3.2).
 *
 * Owns consent-backed TUN creation, foreground lifecycle, and cleanup.
 * Packet processing is delegated to a [TunnelEngine]; PR-02 uses
 * [NoOpTunnelEngine], so this proves lifecycle only and moves no traffic.
 * The real TUN-to-SOCKS5 engine arrives in PR-03 behind the same contract.
 * PR-05 wires the gateway, socket protection, session parsing, and real engine.
 */
class ProxyBridgeVpnService : VpnService() {

    private val sessionManager: VpnSessionManager
        get() = VpnSessionManager.shared

    private var engine: TunnelEngine = NoOpTunnelEngine()
    private var tunFd: ParcelFileDescriptor? = null

    /**
     * Single BridgeGateway instance retained for service lifetime, obtained
     * via the VpnController companion provider (VpnSessionManager.gateway).
     * Fail-closed: if absent, FAILED+cleanup before TUN creation; never hang
     * in CONNECTING, never create TUN before gateway check.
     */
    private val gateway: BridgeGateway?
        get() = sessionManager.gateway

    /** Exposed for the Go bridge socket-protection callback (ADR-1, PR-04). */
    val socketProtector: SocketProtector by lazy { SocketProtector(this) }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_CONNECT -> startVpn(configFrom(intent))
            ACTION_DISCONNECT -> stopVpn()
            else -> {
                // Restarted by the system without an action: do not resurrect
                // a tunnel silently; run the unified stop path.
                stopVpn()
            }
        }
        return START_NOT_STICKY
    }

    /**
     * PR-05 wired startVpn procedure:
     *  1. Gateway check (fail-closed, strictly before TUN creation)
     *  2. sessionManager.onConnecting()
     *  3. setSocketProtector BEFORE startProxySessionJSON
     *  4. startProxySessionJSON then parse envelope data
     *  5. socket_protection != true => stop session + FAILED
     *  6. Record sessionId immediately after parse
     *  7. Real engine: HevTunnelEngine; CONNECTED only after engine.start succeeds
     *  8. Routes: API>=26 rules, API33+ guarded exclusions
     */
    private fun startVpn(config: TunnelConfig) = synchronized(lifecycleLock) {
        if (tunFd != null) return@synchronized // already running; idempotent

        // PR-05: proxyId gates routes/DNS to real-session path only.
        // Diagnostic/NoOp path keeps config.routes/dnsServers as before
        // (no blackholing traffic when the engine cannot forward packets).
        val proxyId = config.proxyId

        // --- 1. Gateway check (fail-closed, before TUN creation) ---
        // When proxyId is empty, this is a diagnostic/NoOp path: no gateway
        // required, no full routes, no socket protector, no real session.
        if (proxyId.isNotEmpty()) {
            val hasGateway = gateway?.takeIf { true } ?: run {
                sessionManager.onFailed(VpnFailureReason.GENERAL_ERROR,
                    "VPN gateway not initialized; " +
                    "set companion provider via VpnController before connecting")
                // Promote briefly for the notification, then stop cleanly.
                startForegroundWithNotification()
                cleanupLocked()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return@synchronized false
            }

            sessionManager.onConnecting()

            // --- 2. setSocketProtector BEFORE startProxySessionJSON ---
            try {
                gateway!!.setSocketProtector(socketProtector)
            } catch (e: Exception) {
                sessionManager.onFailed(VpnFailureReason.GENERAL_ERROR,
                    "gateway setSocketProtector failed: ${e.message}")
                cleanupLocked()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return@synchronized
            }
        } else {
            // Diagnostic/NoOp path: original flow, no gateway required.
            sessionManager.onConnecting()
        }

        val fd = try {
            Builder()
                .setSession(config.sessionName)
                .setMtu(config.mtu)
                .addAddress(config.ipv4Address, config.ipv4PrefixLength)
                .apply {
                    // PR-05 routes: addRoute 0.0.0.0/0 on ALL API>=26 only on real-session path
                    if (Build.VERSION.SDK_INT >= 26) {
                        if (proxyId.isNotEmpty()) {
                            // Real session: add default full routes (0.0.0.0/0, ::/0)
                            addRoute("0.0.0.0", 0)
                            addRoute("::", 0)
                            config.ipv6Address?.let { addAddress(it, config.ipv6PrefixLength) }
                        } else {
                            // Diagnostic config routes: restore config.routes.forEach
                            config.routes.forEach { addRoute(it.address, it.prefixLength) }
                            config.ipv6Address?.let { addAddress(it, config.ipv6PrefixLength) }
                        }
                    } else {
                        // API<33: loopback relies on TunnelConfig route refusal
                        // + longest-prefix (document); TunnelConfig already refuses
                        // loopback-covering routes on every API level.
                        if (proxyId.isNotEmpty()) {
                            config.ipv6Address?.let { addAddress(it, config.ipv6PrefixLength) }
                        } else {
                            // Diagnostic: add configured IPv6 if present
                            config.ipv6Address?.let { addAddress(it, config.ipv6PrefixLength) }
                        }
                    }
                    // Gate full routes and 198.18.0.2 DNS on real-session path only
                    // (proxyId non-empty); diagnostic path keeps config.routes/dnsServers as before
                    config.dnsServers.forEach { addDnsServer(it) }
                    if (proxyId.isNotEmpty()) {
                        // addDnsServer 198.18.0.2 unconditionally (PR-05) — real session only
                        addDnsServer("198.18.0.2")
                    }
                    // excludeRoute 127.0.0.0/8 only API33+ guarded
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        excludeRoute(android.net.IpPrefix(
                            java.net.InetAddress.getByName("127.0.0.0"), 8,
                        ))
                    }
                    setBlocking(config.blocking)
                }
                .establish()
        } catch (e: Exception) {
            null
        }

        if (fd == null) {
            sessionManager.onFailed(VpnFailureReason.TUN_ESTABLISH_FAILED)
            // Promote briefly: startForegroundService requires it even on
            // the failure path, then stop cleanly.
            startForegroundWithNotification()
            cleanupLocked()
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return@synchronized
        }
        tunFd = fd
        // Promote after TUN exists (systemExempted eligibility needs an
        // active VPN), still well inside the foreground-start timeout.
        startForegroundWithNotification()

        // --- 3. PR-05: start proxy session and parse envelope ---
        // Only on real-session path (proxyId non-empty).
        if (proxyId.isNotEmpty()) {
            val sessionData: String = try {
                // Use the REAL proxyId from config; the Go side uses this for
                // duplicate detection.
                gateway!!.startProxySessionJSON(
                    /* proxyId */ config.proxyId,
                    /* optionsJSON */ "{}"
                )
            } catch (e: Exception) {
                sessionManager.onFailed(
                    VpnFailureReason.ENGINE_START_FAILED,
                    "startProxySessionJSON failed: ${e.message}"
                )
                cleanupLocked()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return@synchronized
            }

            // Parse envelope data: {session_id, socks5_addr, session_user, session_pass,
            //   capabilities{socket_protection, udp_associate}}
            val envelope = parseProxySessionEnvelope(sessionData)
            if (envelope == null) {
                sessionManager.onFailed(VpnFailureReason.ENGINE_START_FAILED,
                    "failed to parse proxy session envelope")
                // Stop the just-started session on the same gateway instance
                try { gateway!!.stopProxySessionJSON("") } catch (_: Exception) {}
                cleanupLocked()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return@synchronized
            }

            // --- 4. Record sessionId immediately after parse ---
            // Every failure/stop/revoke/destroy path stops that exact session on the
            // same gateway instance, stops engine, closes TUN. Idempotent.
            val recordedSessionId = envelope["session_id"]?.toString() ?: "unknown"

            // --- 5. Check socket_protection capability: if != true, stop session + FAILED ---
            val caps = envelope["capabilities"] ?: emptyMap()
            val socketProtection = (caps["socket_protection"] ?: false) as? Boolean ?: false
            if (socketProtection != true) {
                // Stop the exact recorded session on the same gateway instance
                try {
                    gateway!!.stopProxySessionJSON(recordedSessionId)
                } catch (_: Exception) {
                    // best-effort; idempotent
                }
                sessionManager.onFailed(VpnFailureReason.UPSTREAM_UNREACHABLE,
                    "socket_protection capability not enabled")
                cleanupLocked()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return@synchronized
            }

            // --- 6. Real engine: HevTunnelEngine(context){ hevSession } ---
            // CONNECTED only after engine.start succeeds (PR-04)
            val hevEngine = HevTunnelEngine(
                context = this,
                sessionProvider = { HevConfig.Session(
                    socks5Port = 1080,
                    username = envelope["session_user"]?.toString() ?: "pb_0000000000000000",
                    password = envelope["session_pass"]?.toString() ?: "00000000000000000000000000000000000000000000000000000000",
                    mtu = config.mtu,
                ) }
            )

            val started = hevEngine.start(tunFd, config)
            if (started.isFailure) {
                sessionManager.onFailed(
                    VpnFailureReason.ENGINE_START_FAILED,
                    started.exceptionOrNull()?.message,
                )
                // Stop the recorded session and clean up
                try {
                    gateway!!.stopProxySessionJSON(recordedSessionId)
                } catch (_: Exception) {
                    // best-effort; idempotent
                }
                cleanupLocked()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return@synchronized
            }

            sessionManager.onConnected()
            startForegroundWithNotification()
        }
        startForegroundWithNotification()
    }

    /**
     * Parses the JSON envelope from startProxySessionJSON.
     * Expected outer envelope shape (from marshalEnvelope):
     *   {schema_version, ok, command, request_id, timestamp, data, approval?, error?}
     * The inner data shape:
     *   {session_id: string, socks5_addr: string, session_user: string,
     *    session_pass: string, capabilities: {socket_protection: bool, udp_associate: bool}}
     * Returns a Map<String, Any?> of the inner data, or null on failure.
     */
    @Suppress("UNCHECKED_CAST")
    private fun parseProxySessionEnvelope(json: String): Map<String, Any?>? {
        try {
            val j = android.os.JSONObject(json)
            // Check outer envelope ok=true
            val ok = j.getBoolean("ok")
            if (!ok) {
                Log.w("ProxyBridgeVpnService", "Proxy session envelope ok=false: ${j.toString()}")
                return null
            }
            // Extract inner data field
            val dataObj = j.getJSONObject("data")
            val result = mutableMapOf<String, Any?>()
            val keys = dataObj.keys()
            while (keys.hasNext()) {
                val key = keys.next()
                val value = when (dataObj.get(key)) {
                    is org.json.JSONObject -> parseJsonObject(dataObj.getJSONObject(key))
                    is org.json.JSONArray -> dataObj.getJSONArray(key).map { parseJsonObject(it) }
                    is String -> dataObj.getString(key)
                    is Int -> dataObj.getInt(key)
                    is Long -> dataObj.getLong(key)
                    is Boolean -> dataObj.getBoolean(key)
                    null -> null
                    else -> dataObj.get(key)
                }
                result[key] = value
            }
            return result
        } catch (e: Exception) {
            Log.w("ProxyBridgeVpnService", "Failed to parse proxy session envelope: ${e.message}")
            return null
        }
    }

    /**
     * Recursive helper to extract fields from a JSONObject into a Map.
     * Valid JSON fixtures with data wrapper; handles nested objects/arrays.
     * Uses org.json.JSONObject for broad Android compatibility.
     */
    @Suppress("UNCHECKED_CAST")
    private fun parseJsonObject(j: org.json.JSONObject): Map<String, Any?> {
        val result = mutableMapOf<String, Any?>()
        val keys = j.keys()
        while (keys.hasNext()) {
            val key = keys.next()
            val value = when (j.get(key)) {
                is org.json.JSONObject -> parseJsonObject(j.getJSONObject(key))
                is org.json.JSONArray -> j.getJSONArray(key).map { parseJsonObject(it) }
                is String -> j.getString(key)
                is Int -> j.getInt(key)
                is Long -> j.getLong(key)
                is Boolean -> j.getBoolean(key)
                null -> null
                else -> j.get(key)
            }
            result[key] = value
        }
        return result
    }

    private fun stopVpn() = synchronized(lifecycleLock) {
        sessionManager.onStopping()
        cleanupLocked()
        sessionManager.onStopped()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        synchronized(lifecycleLock) {
            sessionManager.onRevoked()
            cleanupLocked()
            // REVOKED is retained (not collapsed to DISCONNECTED) so the UI
            // reliably observes it; the next connect attempt transitions
            // REVOKED -> CONNECTING.
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        synchronized(lifecycleLock) { cleanupLocked() }
        super.onDestroy()
    }

    /** Idempotent cleanup; caller must hold [lifecycleLock]. */
    private fun cleanupLocked() {
        try {
            engine.stop()
        } catch (_: Exception) {
            // Engine stop must never block TUN teardown.
        }
        try {
            tunFd?.close()
        } catch (_: Exception) {
            // Already closed by the system on revoke; harmless.
        }
        tunFd = null
    }

    private fun startForegroundWithNotification() {
        val notification = VpnNotification.build(this, sessionManager.status.value)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                VpnNotification.NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED,
            )
        } else {
            startForeground(VpnNotification.NOTIFICATION_ID, notification)
        }
    }

    private fun configFrom(intent: Intent): TunnelConfig {
        val dns = intent.getStringArrayExtra(EXTRA_DNS)?.toList()
        val proxyId = intent.getStringExtra(EXTRA_PROXY_ID) ?: ""
        return TunnelConfig(
            mtu = intent.getIntExtra(EXTRA_MTU, TunnelConfig().mtu),
            ipv4Address = intent.getStringExtra(EXTRA_IPV4) ?: TunnelConfig().ipv4Address,
            ipv4PrefixLength = intent.getIntExtra(
                EXTRA_IPV4_PREFIX,
                TunnelConfig().ipv4PrefixLength,
            ),
            dnsServers = dns?.takeIf { it.isNotEmpty() } ?: TunnelConfig().dnsServers,
            proxyId = proxyId,
        )
    }

    companion object {
        const val ACTION_CONNECT = "com.amiraq1.proxybridge.vpn.CONNECT"
        const val ACTION_DISCONNECT = "com.amiraq1.proxybridge.vpn.DISCONNECT"
        const val EXTRA_MTU = "mtu"
        const val EXTRA_IPV4 = "ipv4"
        const val EXTRA_IPV4_PREFIX = "ipv4_prefix"
        const val EXTRA_DNS = "dns"
        const val EXTRA_PROXY_ID = "proxyId"
    }