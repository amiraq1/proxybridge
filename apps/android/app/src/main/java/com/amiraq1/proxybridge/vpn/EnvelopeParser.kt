package com.amiraq1.proxybridge.vpn

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/**
 * Testable envelope parser for proxy session data.
 * Uses kotlinx.serialization (already a project dependency) instead of
 * android.os.JSONObject, so it works in pure JVM unit tests without
 * Android framework classes.
 *
 * Expected outer envelope shape (from marshalEnvelope):
 *   {schema_version: string, ok: boolean, data: {...}}
 * The inner data shape:
 *   {session_id: string, socks5_addr: string, session_user: string,
 *    session_pass: string, capabilities: {socket_protection: bool, udp_associate: bool}}
 */
object EnvelopeParser {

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
    )

    @Serializable
    data class ProxyEnvelope(
        val schema_version: String,
        val ok: Boolean,
        val data: EnvelopeData?
    )

    /**
     * Parses the proxy session envelope JSON.
     * Returns the inner [EnvelopeData] if [ok] is true, or null if [ok] is false
     * or on parse failure.
     */
    fun parseEnvelope(json: String): EnvelopeData? {
        try {
            val envelope: ProxyEnvelope = Json.decodeFromString(json)
            return if (envelope.ok) envelope.data else null
        } catch (e: Exception) {
            return null
        }
    }
}