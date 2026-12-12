package com.amiraq1.proxybridge.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class EnvelopeParserTest {
    private val password = "a".repeat(64)
    private val valid = """{
        "schema_version": "proxybridge/v1",
        "command": "proxy session start",
        "ok": true,
        "data": {
            "session_id": "sess_123",
            "socks5_addr": "127.0.0.1:42317",
            "session_user": "pb_0123456789abcdef",
            "session_pass": "$password",
            "expires_at": "2026-12-12T19:30:00Z",
            "capabilities": {
                "socket_protection": true,
                "udp_associate": true,
                "future_flag": false
            }
        }
    }"""

    @Test
    fun parsesBridgeEnvelopeAndUsesAssignedPort() {
        val data = requireNotNull(EnvelopeParser.parseEnvelope(valid))
        assertEquals("sess_123", data.session_id)
        assertTrue(data.capabilities.socket_protection)
        assertTrue(data.capabilities.udp_associate)
        val session = data.toHevSession(TunnelConfig())
        assertEquals(42317, session.socks5Port)
        assertEquals("pb_0123456789abcdef", session.username)
        assertEquals(password, session.password)
    }

    @Test
    fun refusesInvalidOrNonLoopbackEndpoints() {
        val data = requireNotNull(EnvelopeParser.parseEnvelope(valid))
        for (address in listOf("192.0.2.1:1080", "127.0.0.1", "127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:x")) {
            assertThrows(IllegalArgumentException::class.java) {
                data.copy(socks5_addr = address).toHevSession(TunnelConfig())
            }
        }
    }

    @Test
    fun rejectsOkFalseEvenWithCompleteData() {
        val error = valid.replace("\"ok\": true", "\"ok\": false")
        assertNull(EnvelopeParser.parseEnvelope(error))
        assertEquals("sess_123", EnvelopeParser.sessionIdForCleanup(error))
    }

    @Test
    fun preservesDisabledSocketProtection() {
        val json = valid.replace("\"socket_protection\": true", "\"socket_protection\": false")
        assertFalse(requireNotNull(EnvelopeParser.parseEnvelope(json)).capabilities.socket_protection)
    }

    @Test
    fun recoversOnlyKnownSessionIdsAfterParseFailure() {
        val partial = """{"schema_version":"1","ok":true,"data":{"session_id":"sess_123"}}"""
        assertNull(EnvelopeParser.parseEnvelope(partial))
        assertEquals("sess_123", EnvelopeParser.sessionIdForCleanup(partial))
        for (json in listOf("not valid json", "{}", valid.replace("sess_123", " "), """{"data":{"session_id":42}}""")) {
            assertNull(EnvelopeParser.parseEnvelope(json))
            assertNull(EnvelopeParser.sessionIdForCleanup(json))
        }
    }
}
