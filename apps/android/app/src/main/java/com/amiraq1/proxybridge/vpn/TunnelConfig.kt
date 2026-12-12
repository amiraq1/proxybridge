package com.amiraq1.proxybridge.vpn

/**
 * TUN interface configuration. Kept outside Compose UI code (RFC-004 §4.2).
 * Defaults are conservative placeholders for PR-02 lifecycle work; the
 * production values are finalized with the TUN engine in PR-03.
 */
data class TunnelConfig(
    val sessionName: String = "ProxyBridge",
    val mtu: Int = 1500,
    val ipv4Address: String = "10.10.10.2",
    val ipv4PrefixLength: Int = 32,
    val proxyId: String = "",
    // Real sessions install ::/0; diagnostics have no IPv6 route.
    val ipv6Address: String? = if (proxyId.isNotEmpty()) "fd00::2" else null,
    val ipv6PrefixLength: Int = 128,
    val dnsServers: List<String> = emptyList(),
    /**
     * Diagnostic-safe default: NO routes and NO custom DNS.
     * While the engine cannot forward packets (PR-02 NoOp), any route or
     * DNS server pointing into the TUN blackholes that traffic, and a
     * private subnet route can intercept real LAN traffic. Creating the
     * TUN interface needs only its address; routes/DNS arrive with the
     * forwarding engine in PR-03, explicitly.
     */
    val routes: List<Route> = emptyList(),
    val blocking: Boolean = true,
) {
    data class Route(val address: String, val prefixLength: Int) {
        fun coversLoopback(): Boolean {
            val octets = address.split(".").mapNotNull { it.toIntOrNull() }
            if (octets.size != 4) return prefixLength == 0
            if (prefixLength == 0) return true
            if (prefixLength <= 8) return (octets[0] shr (8 - prefixLength)) == (127 shr (8 - prefixLength))
            return octets[0] == 127
        }
    }

    init {
        require(mtu in 576..9000) { "MTU out of range: $mtu" }
        require(ipv4PrefixLength in 0..32) { "IPv4 prefix out of range" }
        require(ipv6PrefixLength in 0..128) { "IPv6 prefix out of range" }
        // Loopback must never be TUN-routed: the local Go session and Hev
        // talk over 127.0.0.1 (RFC-004 ADR-2). A route covering
        // 127.0.0.0/8 would loop that traffic into the tunnel.
        require(routes.none { it.coversLoopback() }) {
            "Routes must not cover 127.0.0.0/8"
        }
    }
}

/** What a chosen source can actually carry; drives honest UI labelling (RFC-004 §5). */
data class TunnelCapabilities(
    val tcp: Boolean,
    val udp: Boolean,
    val dns: Boolean,
    val ipv6: Boolean,
) {
    val coverage: String
        get() = when {
            tcp && udp && dns && ipv6 -> "full"
            tcp && udp && dns -> "partial" // IPv6 family not covered
            else -> "tcp_only"
        }
}
