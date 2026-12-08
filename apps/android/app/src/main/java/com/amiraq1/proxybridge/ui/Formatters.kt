package com.amiraq1.proxybridge.ui

/**
 * Truncates a hex params_hash to first 8 + ellipsis + last 4 characters
 * so full hashes are never exposed in UI cards or dialogs.
 */
fun truncateParamsHash(hash: String): String {
    val clean = hash.trim()
    if (clean.length <= 12) return clean
    return "${clean.take(8)}…${clean.takeLast(4)}"
}

private val credentialedUrlRegex = Regex("(?i)(https?|socks5h?)://[^/@\\s]+:[^/@\\s]+@")
private val bearerTokenRegex = Regex("(?i)bearer\\s+[A-Za-z0-9._~+/=-]+")

/**
 * Strips potential stack traces, multi-line noise, or accidental credential substrings
 * before showing status/error text in a Snackbar or UI card.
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
