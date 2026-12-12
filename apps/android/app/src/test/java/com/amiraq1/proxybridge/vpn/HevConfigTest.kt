package com.amiraq1.proxybridge.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class HevConfigTest {

    private fun session(
        username: String = "pb_0123456789abcdef",
        password: String = "a".repeat(64),
        mtu: Int = 1500,
        ipv4: String = "198.18.0.1",
    ) = HevConfig.Session(
        socks5Port = 1080,
        username = username,
        password = password,
        mtu = mtu,
        ipv4 = ipv4,
    )

    @Test
    fun rendersLoopbackPinnedConfig() {
        val yaml = HevConfig.render(session())
        assertTrue(yaml.contains("address: 127.0.0.1"))
        assertTrue(yaml.contains("port: 1080"))
        assertTrue(yaml.contains("udp: 'udp'"))
        assertEquals("127.0.0.1", HevConfig.SOCKS5_ADDRESS)
    }

    @Test
    fun rejectsNonForwarderCredentialShapes() {
        expectFailure { session(username = "admin") }
        expectFailure { session(password = "hunter2") }
        expectFailure { session(username = "pb_0123456789abcdeg") }
        expectFailure { session(password = "a".repeat(63) + "\r") }
    }

    @Test
    fun rejectsBadAddressesAndMtu() {
        expectFailure { session(ipv4 = "example.com") }
        expectFailure { session(ipv4 = "999.1.1.1") }
        expectFailure { session(mtu = 8500) }
        expectFailure { session(mtu = 100) }
    }

    @Test
    fun tunnelConfigRefusesLoopbackRoutes() {
        expectFailure {
            TunnelConfig(routes = listOf(TunnelConfig.Route("0.0.0.0", 0)))
        }
        expectFailure {
            TunnelConfig(routes = listOf(TunnelConfig.Route("127.0.0.0", 8)))
        }
        // Diagnostic default stays route-free and valid.
        TunnelConfig()
    }

    private fun expectFailure(block: () -> Unit) {
        try {
            block()
            fail("expected IllegalArgumentException")
        } catch (expected: IllegalArgumentException) {
            // expected
        }
    }
}
