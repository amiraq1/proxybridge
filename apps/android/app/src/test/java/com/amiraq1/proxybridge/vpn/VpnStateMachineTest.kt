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
        manager.onConnecting()
        manager.onConnected()
        manager.onStopping()
        manager.onStopped()
        assertEquals(VpnState.DISCONNECTED, manager.status.value.state)
        manager.onStopping() // repeated stop of a stopped session: no-op
        manager.onStopped()
        assertEquals(VpnState.DISCONNECTED, manager.status.value.state)
    }

    @Test
    fun retryAfterFailureWithExistingConsent() {
        // Consent already granted: prepare() returns null, connect goes
        // straight to CONNECTING from FAILED. Must not throw.
        val manager = VpnSessionManager()
        manager.onConnecting()
        manager.onFailed(VpnFailureReason.TUN_ESTABLISH_FAILED)
        assertEquals(VpnState.FAILED, manager.status.value.state)
        manager.onConnecting()
        manager.onConnected()
        assertEquals(VpnState.CONNECTED, manager.status.value.state)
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
        assertEquals(VpnState.REVOKED, manager.status.value.state)
        // REVOKED is retained for the UI; retry goes REVOKED -> CONNECTING.
        manager.onConnecting()
        manager.onConnected()
        assertEquals(VpnState.CONNECTED, manager.status.value.state)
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
            TunnelCapabilities(tcp = true, udp = true, dns = true, ipv6 = true).coverage,
        )
        assertEquals(
            "partial",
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
