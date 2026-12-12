package com.amiraq1.proxybridge.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class VpnStateMachineTest {

    @Test
    fun happyPathTransitions() {
        var status = VpnStatus()
        status = VpnStateMachine.transition(status, VpnState.REQUESTING_PERMISSION)
        status = VpnStateMachine.transition(status, VpnState.CONNECTING)
        status = VpnStateMachine.transition(status, VpnState.CONNECTED)
        status = VpnStateMachine.transition(status, VpnState.STOPPING)
        status = VpnStateMachine.transition(status, VpnState.DISCONNECTED)
        assertEquals(VpnState.DISCONNECTED, status.state)
    }

    @Test
    fun illegalTransitionRejected() {
        try {
            VpnStateMachine.transition(VpnStatus(), VpnState.CONNECTED)
            fail("DISCONNECTED -> CONNECTED must be rejected")
        } catch (expected: IllegalArgumentException) {
            // expected
        }
    }

    @Test
    fun failureCarriesReason() {
        val status = VpnStateMachine.transition(
            VpnStatus(VpnState.CONNECTING),
            VpnState.FAILED,
            VpnFailureReason.TUN_ESTABLISH_FAILED,
        )
        assertEquals(VpnFailureReason.TUN_ESTABLISH_FAILED, status.failureReason)
    }
}

class VpnSessionManagerTest {

    @Test
    fun repeatedStopIsIdempotent() {
        val manager = VpnSessionManager()
        manager.onStopping()
        manager.onStopped()
        manager.onStopped()
        assertEquals(VpnState.DISCONNECTED, manager.status.value.state)
    }

    @Test
    fun revokeFromConnectedThenStop() {
        val manager = VpnSessionManager()
        manager.onPermissionRequested()
        manager.onConnecting()
        manager.onConnected()
        manager.onRevoked()
        assertEquals(VpnState.REVOKED, manager.status.value.state)
        manager.onRevoked() // idempotent
        manager.onStopped()
        assertEquals(VpnState.DISCONNECTED, manager.status.value.state)
    }

    @Test
    fun consentDeniedFailsWithReason() {
        val manager = VpnSessionManager()
        manager.onPermissionRequested()
        manager.onConsentDenied()
        assertEquals(VpnState.FAILED, manager.status.value.state)
        assertEquals(VpnFailureReason.CONSENT_DENIED, manager.status.value.failureReason)
        manager.onStopped()
        assertEquals(VpnState.DISCONNECTED, manager.status.value.state)
    }

    @Test
    fun capabilitiesCoverageLabelling() {
        assertEquals(
            "full",
            TunnelCapabilities(tcp = true, udp = true, dns = true, ipv6 = false).coverage,
        )
        assertEquals(
            "tcp_only",
            TunnelCapabilities(tcp = true, udp = false, dns = true, ipv6 = true).coverage,
        )
        assertFalse(VpnStatus(VpnState.DISCONNECTED).isActive)
        assertTrue(VpnStatus(VpnState.CONNECTED).isActive)
    }
}
