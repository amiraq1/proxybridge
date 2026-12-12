package com.amiraq1.proxybridge.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class EnvelopeParserTest {

    @Test
    fun parseEnvelope_validDataWrappedJson_returnsData() {
        val json = """{
            "schema_version": "1",
            "ok": true,
            "data": {
                "session_id": "test_session_123",
                "socks5_addr": "127.0.0.1:1080",
                "session_user": "pb_0123456789abcdef",
                "session_pass": "a".repeat(64),
                "capabilities": {
                    "socket_protection": true,
                    "udp_associate": true
                }
            }
        }"""

        val result = EnvelopeParser.parseEnvelope(json)
        assertNotNull(result)
        assertEquals("test_session_123", result.session_id)
        assertEquals("127.0.0.1:1080", result.socks5_addr)
        assertEquals("pb_0123456789abcdef", result.session_user)
        assertTrue(result.session_pass.length >= 64)
        assertTrue(result.capabilities.socket_protection)
        assertTrue(result.capabilities.udp_associate)
    }

    @Test
    fun parseEnvelope_okFalse_returnsNull() {
        val json = """{
            "schema_version": "1",
            "ok": false,
            "data": {
                "session_id": "test",
                "socks5_addr": "127.0.0.1:1080",
                "session_user": "pb_0123456789abcdef",
                "session_pass": "a".repeat(64),
                "capabilities": {
                    "socket_protection": true,
                    "udp_associate": true
                }
            }
        }"""

        val result = EnvelopeParser.parseEnvelope(json)
        assertNull(result)
    }

    @Test
    fun parseEnvelope_invalidJson_returnsNull() {
        val result = EnvelopeParser.parseEnvelope("not valid json")
        assertNull(result)
    }

    @Test
    fun parseEnvelope_missingCapabilities_socketProtectionFalse() {
        val json = """{
            "schema_version": "1",
            "ok": true,
            "data": {
                "session_id": "test_session_123",
                "socks5_addr": "127.0.0.1:1080",
                "session_user": "pb_0123456789abcdef",
                "session_pass": "a".repeat(64),
                "capabilities": {
                    "socket_protection": false,
                    "udp_associate": true
                }
            }
        }"""

        val result = EnvelopeParser.parseEnvelope(json)
        assertNotNull(result)
        assertFalse(result.capabilities.socket_protection)
    }

    @Test
    fun parseEnvelope_missingFields_returnsNull() {
        val json = """{
            "schema_version": "1",
            "ok": true,
            "data": {
                "session_id": "test"
            }
        }"""

        val result = EnvelopeParser.parseEnvelope(json)
        assertNull(result)
    }
}