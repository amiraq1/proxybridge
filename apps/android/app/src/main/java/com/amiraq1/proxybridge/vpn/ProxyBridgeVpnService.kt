package com.amiraq1.proxybridge.vpn

import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor

/**
 * Android VPN service foundation (PR-02, RFC-004 §3.2).
 *
 * Owns consent-backed TUN creation, foreground lifecycle, and cleanup.
 * Packet processing is delegated to a [TunnelEngine]; PR-02 uses
 * [NoOpTunnelEngine], so this proves lifecycle only and moves no traffic.
 * The real TUN-to-SOCKS5 engine arrives in PR-03 behind the same contract.
 */
class ProxyBridgeVpnService : VpnService() {

    private val sessionManager: VpnSessionManager
        get() = VpnSessionManager.shared

    private var engine: TunnelEngine = NoOpTunnelEngine()
    private var tunFd: ParcelFileDescriptor? = null

    /** Exposed for the Go bridge socket-protection callback (ADR-1, PR-04). */
    val socketProtector: SocketProtector by lazy { SocketProtector(this) }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_CONNECT -> startVpn(configFrom(intent))
            ACTION_DISCONNECT -> stopVpn()
            else -> {
                // Restarted by the system without an action: do not resurrect
                // a tunnel silently; report disconnected and stop.
                sessionManager.onStopped()
                stopSelf()
            }
        }
        return START_NOT_STICKY
    }

    private fun startVpn(config: TunnelConfig) {
        if (tunFd != null) return // already running; connect is idempotent
        sessionManager.onConnecting()
        startForegroundWithNotification()

        val fd = try {
            Builder()
                .setSession(config.sessionName)
                .setMtu(config.mtu)
                .addAddress(config.ipv4Address, config.ipv4PrefixLength)
                .apply {
                    config.ipv6Address?.let { addAddress(it, config.ipv6PrefixLength) }
                    config.dnsServers.forEach { addDnsServer(it) }
                    config.routes.forEach { addRoute(it.address, it.prefixLength) }
                    setBlocking(config.blocking)
                }
                .establish()
        } catch (e: Exception) {
            null
        }

        if (fd == null) {
            sessionManager.onFailed(VpnFailureReason.TUN_ESTABLISH_FAILED)
            cleanup()
            stopSelf()
            return
        }
        tunFd = fd

        val started = engine.start(fd, config)
        if (started.isFailure) {
            sessionManager.onFailed(
                VpnFailureReason.ENGINE_START_FAILED,
                started.exceptionOrNull()?.message,
            )
            cleanup()
            stopSelf()
            return
        }
        sessionManager.onConnected()
        startForegroundWithNotification()
    }

    private fun stopVpn() {
        sessionManager.onStopping()
        cleanup()
        sessionManager.onStopped()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        sessionManager.onRevoked()
        cleanup()
        sessionManager.onStopped()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        cleanup()
        super.onDestroy()
    }

    /** Idempotent resource cleanup: engine first, then the TUN fd we own. */
    private fun cleanup() {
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
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(VpnNotification.NOTIFICATION_ID, notification)
        }
    }

    private fun configFrom(intent: Intent): TunnelConfig {
        val dns = intent.getStringArrayExtra(EXTRA_DNS)?.toList()
        return TunnelConfig(
            mtu = intent.getIntExtra(EXTRA_MTU, TunnelConfig().mtu),
            ipv4Address = intent.getStringExtra(EXTRA_IPV4) ?: TunnelConfig().ipv4Address,
            ipv4PrefixLength = intent.getIntExtra(
                EXTRA_IPV4_PREFIX,
                TunnelConfig().ipv4PrefixLength,
            ),
            dnsServers = dns?.takeIf { it.isNotEmpty() } ?: TunnelConfig().dnsServers,
        )
    }

    companion object {
        const val ACTION_CONNECT = "com.amiraq1.proxybridge.vpn.CONNECT"
        const val ACTION_DISCONNECT = "com.amiraq1.proxybridge.vpn.DISCONNECT"
        const val EXTRA_MTU = "mtu"
        const val EXTRA_IPV4 = "ipv4"
        const val EXTRA_IPV4_PREFIX = "ipv4_prefix"
        const val EXTRA_DNS = "dns"
    }
}
