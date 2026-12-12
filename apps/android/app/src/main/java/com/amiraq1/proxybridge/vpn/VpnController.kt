package com.amiraq1.proxybridge.vpn

import android.content.Context
import android.content.Intent
import android.net.VpnService
import androidx.core.content.ContextCompat
import com.amiraq1.proxybridge.bridge.BridgeGateway

/**
 * UI-facing connect/disconnect commands (RFC-004 §4.2).
 * Consent flow: call [prepareIntent]; if it returns an intent, launch it
 * for result and only call [connect] after RESULT_OK. If it returns null,
 * consent already exists and [connect] may be called directly.
 */
class VpnController(
    private val sessionManager: VpnSessionManager = VpnSessionManager.shared,
    private val bridgeGateway: BridgeGateway? = null,
) {

    fun prepareIntent(context: Context): Intent? {
        val intent = VpnService.prepare(context)
        if (intent != null) sessionManager.onPermissionRequested()
        return intent
    }

    fun onConsentResult(granted: Boolean) {
        if (!granted) sessionManager.onConsentDenied()
    }

    fun connect(context: Context, config: TunnelConfig = TunnelConfig()) {
        bridgeGateway?.let { sessionManager.gateway = it }
        val intent = Intent(context, ProxyBridgeVpnService::class.java).apply {
            action = ProxyBridgeVpnService.ACTION_CONNECT
            putExtra(ProxyBridgeVpnService.EXTRA_MTU, config.mtu)
            putExtra(ProxyBridgeVpnService.EXTRA_IPV4, config.ipv4Address)
            putExtra(ProxyBridgeVpnService.EXTRA_IPV4_PREFIX, config.ipv4PrefixLength)
            putExtra(ProxyBridgeVpnService.EXTRA_DNS, config.dnsServers.toTypedArray())
            putExtra(ProxyBridgeVpnService.EXTRA_PROXY_ID, config.proxyId)
        }
        ContextCompat.startForegroundService(context, intent)
    }

    fun disconnect(context: Context) {
        val intent = Intent(context, ProxyBridgeVpnService::class.java).apply {
            action = ProxyBridgeVpnService.ACTION_DISCONNECT
        }
        context.startService(intent)
    }
}
