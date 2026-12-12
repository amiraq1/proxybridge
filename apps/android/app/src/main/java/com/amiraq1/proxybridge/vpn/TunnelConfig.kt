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
    val dnsServers: List<String> = listOf("10.10.10.1"),
    /**
     * Diagnostic-safe default: route only the TUN subnet itself.
     * A full-device route (0.0.0.0/0) must NEVER be the default while the
     * engine cannot forward packets (PR-02 NoOp) — it would blackhole all
     * device traffic. Full routing is opt-in once PR-03 proves forwarding.
     */
    val routes: List<Route> = listOf(Route("10.10.10.0", 24)),
    val blocking: Boolean = true,
) {
    data class Route(val address: String, val prefixLength: Int)

    init {
        require(mtu in 576..9000) { "MTU out of range: $mtu" }
        require(ipv4PrefixLength in 0..32) { "IPv4 prefix out of range" }
        require(ipv6PrefixLength in 0..128) { "IPv6 prefix out of range" }
        require(routes.isNotEmpty()) { "At least one route is required" }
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
        get() = if (tcp && udp && dns) "full" else "tcp_only"
}
