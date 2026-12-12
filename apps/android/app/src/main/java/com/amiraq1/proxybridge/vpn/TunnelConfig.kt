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
    val ipv6Address: String? = null,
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
    data class Route(val address: String, val prefixLength: Int)

    init {
        require(mtu in 576..9000) { "MTU out of range: $mtu" }
        require(ipv4PrefixLength in 0..32) { "IPv4 prefix out of range" }
        require(ipv6PrefixLength in 0..128) { "IPv6 prefix out of range" }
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
