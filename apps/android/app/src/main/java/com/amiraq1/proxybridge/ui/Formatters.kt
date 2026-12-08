package com.amiraq1.proxybridge.ui

import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Locale

/**
 * Truncates a hex params_hash or cryptographic digest to first 8 + ellipsis + last 4 characters
 * so full digests are kept secondary unless expanded in a details affordance.
 */
fun truncateParamsHash(hash: String): String = truncateHandle(hash, head = 8, tail = 4)

/**
 * Middle-truncates non-secret identifiers (proxy_id, approval_id, provider_id, correlation_tag,
 * entry hash) while leaving short handles intact.
 */
fun truncateHandle(value: String, head: Int = 8, tail: Int = 4): String {
    val clean = value.trim()
    val minKeep = head + tail + 1
    if (clean.length <= minKeep) return clean
    return "${clean.take(head)}…${clean.takeLast(tail)}"
}

/**
 * Maps technical Go policy action identifiers into calm human-readable operator titles.
 */
fun humanizeAction(action: String): String =
    when (action.trim().lowercase(Locale.ROOT)) {
        "proxy.delete" -> "Delete proxy"
        "proxy.create" -> "Create proxy"
        "proxy.import" -> "Import proxy"
        "profile.import" -> "Import WireGuard profile"
        "provider.add" -> "Register provider"
        "broker.session_open" -> "Open broker session"
        "broker.session_close" -> "Close broker session"
        "vault.rotate" -> "Rotate vault master key"
        else -> action.ifBlank { "Approval request" }
    }

private val operatorTimeFormatter: DateTimeFormatter =
    DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm 'UTC'", Locale.US)

/**
 * Formats an ISO-8601 timestamp into a concise, scannable UTC timestamp or relative minute delta.
 */
fun formatOperatorTimestamp(rawIso: String, nowInstant: Instant = Instant.now()): String {
    val clean = rawIso.trim()
    if (clean.isBlank()) return ""
    return runCatching {
        val ts = Instant.parse(clean)
        val deltaSec = nowInstant.epochSecond - ts.epochSecond
        when {
            deltaSec in 0..59 -> "Just now"
            deltaSec in 60..3599 -> "${deltaSec / 60}m ago"
            else -> operatorTimeFormatter.format(ts.atOffset(ZoneOffset.UTC))
        }
    }.getOrElse { clean }
}

private val credentialedUrlRegex = Regex("(?i)(https?|socks5h?)://[^/@\\s]+:[^/@\\s]+@")
private val bearerTokenRegex = Regex("(?i)bearer\\s+[A-Za-z0-9._~+/=-]+")

/**
 * Strips potential stack traces, multi-line noise, or accidental credential substrings
 * before showing status/error text in a Snackbar or inline banner.
 */
fun sanitizeFeedbackMessage(raw: String?, fallback: String = "Operation failed"): String {
    if (raw.isNullOrBlank()) return fallback
    val firstLine = raw.lineSequence().firstOrNull()?.trim().orEmpty()
    if (firstLine.isBlank()) return fallback
    val scrubbed = firstLine
        .replace(credentialedUrlRegex, "$1://[REDACTED]@")
        .replace(bearerTokenRegex, "Bearer [REDACTED]")
    return if (scrubbed.length > 160) scrubbed.take(157) + "..." else scrubbed
}
