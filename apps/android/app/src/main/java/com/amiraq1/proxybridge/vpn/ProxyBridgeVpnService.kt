package com.amiraq1.proxybridge.vpn

import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.IpPrefix
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import com.amiraq1.proxybridge.bridge.BridgeGateway
import java.net.InetAddress

/** Owns one TUN and, for a real connection, its Go session and Hev engine. */
class ProxyBridgeVpnService : VpnService() {
    private val sessionManager = VpnSessionManager.shared
    private val lifecycleLock = Any()
    private val diagnosticEngine = NoOpTunnelEngine()
    private var hevEngine: HevTunnelEngine? = null
    private var gateway: BridgeGateway? = null
    private var recordedSessionId: String? = null
    private var tunFd: ParcelFileDescriptor? = null
    val socketProtector: SocketProtector by lazy { SocketProtector(this) }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_CONNECT -> startVpn(configFrom(intent))
            else -> stopVpn() // Disconnect or a system restart without a connect request.
        }
        return START_NOT_STICKY
    }

    private fun startVpn(config: TunnelConfig) = synchronized(lifecycleLock) {
        if (tunFd != null) return@synchronized
        sessionManager.onConnecting(config.proxyId)
        val realSession = config.proxyId.isNotEmpty()
        // Retain the exact gateway even if the activity is recreated before disconnect.
        val bridge = if (realSession) sessionManager.gateway else null
        gateway = bridge
        try {
            if (realSession && bridge == null) {
                return@synchronized failLocked(VpnFailureReason.UNKNOWN, "VPN gateway not initialized")
            }
            bridge?.setSocketProtector(socketProtector)
            var establishError: String? = null
            val fd = try {
                establishTun(config)
            } catch (e: Exception) {
                establishError = "${e.javaClass.simpleName}: ${e.message}"
                null
            } ?: return@synchronized failLocked(VpnFailureReason.TUN_ESTABLISH_FAILED, establishError)
            tunFd = fd
            startForegroundWithNotification()

            val engine: TunnelEngine = if (bridge == null) {
                diagnosticEngine
            } else {
                val raw = bridge.startProxySessionJSON(config.proxyId, "{}")
                val data = EnvelopeParser.parseEnvelope(raw)
                recordedSessionId = data?.session_id ?: EnvelopeParser.sessionIdForCleanup(raw)
                if (data == null) {
                    return@synchronized failLocked(VpnFailureReason.ENGINE_START_FAILED, "Invalid proxy session response")
                }
                if (!data.capabilities.socket_protection) {
                    return@synchronized failLocked(VpnFailureReason.UPSTREAM_UNREACHABLE, "Socket protection unavailable")
                }
                val session = data.toHevSession(config)
                HevTunnelEngine(this) { session }.also { hevEngine = it }
            }
            if (engine.start(fd, config).isFailure) {
                return@synchronized failLocked(VpnFailureReason.ENGINE_START_FAILED)
            }
            sessionManager.onConnected()
            startForegroundWithNotification()
        } catch (_: Exception) {
            // Bridge and configuration errors can contain credentials; never log them.
            failLocked(VpnFailureReason.ENGINE_START_FAILED)
        }
    }

    private fun establishTun(config: TunnelConfig): ParcelFileDescriptor? = Builder()
        .setSession(config.sessionName)
        .setMtu(config.mtu)
        .addAddress(config.ipv4Address, config.ipv4PrefixLength)
        .apply {
            config.ipv6Address?.let { addAddress(it, config.ipv6PrefixLength) }
            config.dnsServers.forEach { addDnsServer(it) }
            if (config.proxyId.isNotEmpty()) {
                addRoute("0.0.0.0", 0)
                addRoute("::", 0)
                addDnsServer("198.18.0.2")
            } else {
                config.routes.forEach { addRoute(it.address, it.prefixLength) }
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                (config.proxyId.isNotEmpty() || config.routes.isNotEmpty())
            ) {
                excludeRoute(IpPrefix(InetAddress.getByName("127.0.0.0"), 8))
            }
            setBlocking(config.blocking)
        }
        .establish()

    private fun failLocked(reason: VpnFailureReason, detail: String? = null) {
        sessionManager.onFailed(reason, detail)
        if (tunFd == null) {
            // Even an early failure came from startForegroundService. Promotion may
            // be denied if VPN consent was revoked before establishment.
            try { startForegroundWithNotification() } catch (_: SecurityException) { }
        }
        cleanupLocked()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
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
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        synchronized(lifecycleLock) { cleanupLocked() }
        super.onDestroy()
    }

    /** Stop the borrower before closing the TUN. Each release is independent. */
    private fun cleanupLocked() {
        val engine = hevEngine ?: diagnosticEngine
        hevEngine = null
        try { engine.stop() } catch (_: Exception) { }
        val id = recordedSessionId
        recordedSessionId = null
        if (!id.isNullOrBlank()) {
            try { gateway?.stopProxySessionJSON(id) } catch (_: Exception) { }
        }
        gateway = null
        try { tunFd?.close() } catch (_: Exception) { }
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
        val defaults = TunnelConfig()
        return TunnelConfig(
            mtu = intent.getIntExtra(EXTRA_MTU, defaults.mtu),
            ipv4Address = intent.getStringExtra(EXTRA_IPV4) ?: defaults.ipv4Address,
            ipv4PrefixLength = intent.getIntExtra(EXTRA_IPV4_PREFIX, defaults.ipv4PrefixLength),
            dnsServers = intent.getStringArrayExtra(EXTRA_DNS)?.toList() ?: defaults.dnsServers,
            proxyId = intent.getStringExtra(EXTRA_PROXY_ID).orEmpty(),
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
}
