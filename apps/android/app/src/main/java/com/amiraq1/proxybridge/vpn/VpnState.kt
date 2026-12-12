package com.amiraq1.proxybridge.vpn

/**
 * Single source of truth for VPN connection state (RFC-004 §4.2).
 * Pure logic, no Android dependencies, so transitions are unit-testable.
 */
enum class VpnState {
    DISCONNECTED,
    REQUESTING_PERMISSION,
    CONNECTING,
    CONNECTED,
    STOPPING,
    FAILED,
    REVOKED,
    RECONNECTING,
}

enum class VpnFailureReason {
    CONSENT_DENIED,
    TUN_ESTABLISH_FAILED,
    ENGINE_START_FAILED,
    UPSTREAM_UNREACHABLE,
    DNS_FAILURE,
    AUTH_FAILURE,
    PROXY_UNAVAILABLE,
    START_REQUEST_FAILED,
    UDP_UNSUPPORTED,
    UNKNOWN,
}

data class VpnStatus(
    val state: VpnState = VpnState.DISCONNECTED,
    val failureReason: VpnFailureReason? = null,
    val detail: String? = null,
    val proxyId: String? = null,
) {
    val isActive: Boolean
        get() = state == VpnState.CONNECTING ||
            state == VpnState.CONNECTED ||
            state == VpnState.RECONNECTING
}

/** Allowed transitions; anything else is a programming error and is rejected. */
object VpnStateMachine {
    private val allowed: Map<VpnState, Set<VpnState>> = mapOf(
        VpnState.DISCONNECTED to setOf(VpnState.REQUESTING_PERMISSION, VpnState.CONNECTING),
        VpnState.REQUESTING_PERMISSION to setOf(
            VpnState.CONNECTING, VpnState.DISCONNECTED, VpnState.FAILED,
        ),
        VpnState.CONNECTING to setOf(
            VpnState.CONNECTED, VpnState.STOPPING, VpnState.FAILED, VpnState.REVOKED,
        ),
        VpnState.CONNECTED to setOf(
            VpnState.STOPPING, VpnState.RECONNECTING, VpnState.FAILED, VpnState.REVOKED,
        ),
        VpnState.RECONNECTING to setOf(
            VpnState.CONNECTED, VpnState.STOPPING, VpnState.FAILED, VpnState.REVOKED,
        ),
        VpnState.STOPPING to setOf(VpnState.DISCONNECTED, VpnState.REVOKED),
        VpnState.FAILED to setOf(VpnState.DISCONNECTED, VpnState.REQUESTING_PERMISSION, VpnState.CONNECTING),
        VpnState.REVOKED to setOf(VpnState.DISCONNECTED, VpnState.REQUESTING_PERMISSION, VpnState.CONNECTING),
    )

    fun canTransition(from: VpnState, to: VpnState): Boolean =
        from == to || allowed[from]?.contains(to) == true

    fun transition(current: VpnStatus, to: VpnState, reason: VpnFailureReason? = null, detail: String? = null): VpnStatus {
        require(canTransition(current.state, to)) {
            "Illegal VPN state transition ${current.state} -> $to"
        }
        return VpnStatus(
            state = to,
            failureReason = if (to == VpnState.FAILED) reason ?: VpnFailureReason.UNKNOWN else null,
            detail = detail,
            proxyId = when (to) {
                VpnState.REQUESTING_PERMISSION, VpnState.CONNECTING, VpnState.CONNECTED, VpnState.RECONNECTING,
                VpnState.STOPPING -> current.proxyId
                else -> null
            },
        )
    }
}
