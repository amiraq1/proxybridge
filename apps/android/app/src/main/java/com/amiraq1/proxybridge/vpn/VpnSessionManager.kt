package com.amiraq1.proxybridge.vpn

import com.amiraq1.proxybridge.bridge.BridgeGateway
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Owns the current VPN session state and is the only writer of it.
 * The service reports lifecycle events here; UI observes [status].
 * All operations are idempotent where the lifecycle demands it
 * (repeated stop/revoke must be harmless).
 */
class VpnSessionManager {

    private val _status = MutableStateFlow(VpnStatus())
    val status: StateFlow<VpnStatus> = _status.asStateFlow()

    /** The service snapshots this gateway for each connection. */
    @Volatile
    var gateway: BridgeGateway? = null

    @Synchronized
    fun onPermissionRequested(proxyId: String? = null): Boolean {
        if (_status.value.state !in setOf(VpnState.DISCONNECTED, VpnState.FAILED, VpnState.REVOKED)) return false
        _status.value = VpnStateMachine.transition(_status.value, VpnState.REQUESTING_PERMISSION)
            .copy(proxyId = proxyId)
        return true
    }

    /** Consume the original choice once. Only an explicit empty ID means diagnostic. */
    @Synchronized
    fun takeApprovedConfig(availableIds: Collection<String>): TunnelConfig? {
        val request = _status.value
        if (request.state != VpnState.REQUESTING_PERMISSION) return null
        val id = request.proxyId
        if (id == null || (id.isNotEmpty() && (id.isBlank() || id !in availableIds))) {
            move(VpnState.FAILED, VpnFailureReason.PROXY_UNAVAILABLE)
            return null
        }
        onConnecting(id)
        return TunnelConfig(proxyId = id)
    }

    @Synchronized
    fun onConsentDenied() {
        if (_status.value.state == VpnState.REQUESTING_PERMISSION) {
            move(VpnState.FAILED, VpnFailureReason.CONSENT_DENIED)
        }
    }

    @Synchronized
    fun onConnecting(proxyId: String = "") {
        _status.value = VpnStateMachine.transition(_status.value, VpnState.CONNECTING)
            .copy(proxyId = proxyId)
    }

    @Synchronized
    fun onConnected() {
        move(VpnState.CONNECTED)
    }

    @Synchronized
    fun onReconnecting() {
        if (_status.value.state == VpnState.CONNECTED) move(VpnState.RECONNECTING)
    }

    @Synchronized
    fun onFailed(reason: VpnFailureReason, detail: String? = null) {
        val state = _status.value.state
        if (state == VpnState.FAILED || state == VpnState.DISCONNECTED) return
        move(VpnState.FAILED, reason, detail)
    }

    /** Idempotent: stopping an already stopped/failed session is a no-op. */
    @Synchronized
    fun onStopping() {
        when (_status.value.state) {
            VpnState.CONNECTING, VpnState.CONNECTED, VpnState.RECONNECTING ->
                move(VpnState.STOPPING)
            else -> Unit
        }
    }

    @Synchronized
    fun onStopped() {
        when (_status.value.state) {
            VpnState.STOPPING, VpnState.FAILED, VpnState.REVOKED,
            VpnState.REQUESTING_PERMISSION,
            -> move(VpnState.DISCONNECTED)
            else -> Unit
        }
    }

    /** System revoked VPN consent. Idempotent. */
    @Synchronized
    fun onRevoked() {
        when (_status.value.state) {
            VpnState.CONNECTING, VpnState.CONNECTED,
            VpnState.RECONNECTING, VpnState.STOPPING,
            -> move(VpnState.REVOKED)
            else -> Unit
        }
    }

    private fun move(to: VpnState, reason: VpnFailureReason? = null, detail: String? = null) {
        _status.value = VpnStateMachine.transition(_status.value, to, reason, detail)
    }

    companion object {
        /** Process-wide instance shared by service and UI. */
        val shared: VpnSessionManager = VpnSessionManager()
    }
}
