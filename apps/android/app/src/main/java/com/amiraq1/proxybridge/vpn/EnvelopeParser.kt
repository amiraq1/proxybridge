package com.amiraq1.proxybridge.vpn

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * Testable envelope parser for proxy session data.
 * Uses kotlinx.serialization so the same code runs in pure JVM tests.
 *
 * Expected outer envelope shape (from marshalEnvelope):
 *   {schema_version: string, ok: boolean, data: {...}}
 * The inner data shape:
 *   {session_id: string, socks5_addr: string, session_user: string,
 *    session_pass: string, capabilities: {socket_protection: bool, udp_associate: bool}}
 */
object EnvelopeParser {
    private val codec = Json { ignoreUnknownKeys = true }

    @Serializable
    data class Capabilities(
        val socket_protection: Boolean,
        val udp_associate: Boolean
    )

    @Serializable
    data class EnvelopeData(
        val session_id: String,
        val socks5_addr: String,
        val session_user: String,
        val session_pass: String,
        val capabilities: Capabilities
    ) {
        fun toHevSession(config: TunnelConfig): HevConfig.Session {
            val host = socks5_addr.substringBefore(':')
            val port = socks5_addr.substringAfter(':', "")
            require(host == HevConfig.SOCKS5_ADDRESS && port.all { it in '0'..'9' })
            return HevConfig.Session(
                socks5Port = port.toInt(), username = session_user, password = session_pass,
                mtu = config.mtu, ipv4 = config.ipv4Address,
            )
        }
    }

    @Serializable
    data class ProxyEnvelope(
        val schema_version: String,
        val ok: Boolean,
        val data: EnvelopeData? = null
    )

    /**
     * Parses the proxy session envelope JSON.
     * Returns the inner [EnvelopeData] if [ok] is true, or null if [ok] is false
     * or on parse failure.
     */
    fun parseEnvelope(json: String): EnvelopeData? {
        try {
            val envelope = codec.decodeFromString<ProxyEnvelope>(json)
            return envelope.data?.takeIf { envelope.ok && it.session_id.isNotBlank() }
        } catch (e: Exception) {
            return null
        }
    }

    /** Recover only an explicit, nonblank ID when other fields failed validation. */
    fun sessionIdForCleanup(json: String): String? = try {
        val root = codec.parseToJsonElement(json) as? JsonObject
        val data = root?.get("data") as? JsonObject
        val id = data?.get("session_id") as? JsonPrimitive
        id?.takeIf { it.isString && it.content.isNotBlank() }?.content
    } catch (_: IllegalArgumentException) {
        null
    }
}
