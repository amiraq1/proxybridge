package com.amiraq1.proxybridge.vpn

/**
 * Generates the Hev Socks5 Tunnel config for one local proxy session.
 *
 * Hard invariant (RFC-004 ADR-2 / PR-03 proof obligation 1): the SOCKS5
 * server address MUST be the literal loopback 127.0.0.1. Hev has no
 * VpnService.protect() callback, so its sockets are kept out of the TUN
 * by construction — loopback is never captured by TUN routes — while all
 * real egress is dialed by Go and protected via SocketProtector.
 * Any non-loopback address is refused here, in code, not by convention.
 */
object HevConfig {

    data class Session(
        val socks5Port: Int,
        val username: String,
        val password: String,
        val mtu: Int = 8500,
        val ipv4: String = "198.18.0.1",
        val ipv6: String = "fc00::1",
        val mapDnsAddress: String = "198.18.0.2",
    ) {
        init {
            require(socks5Port in 1..65535) { "Invalid SOCKS5 port: $socks5Port" }
            require(username.isNotEmpty() && password.isNotEmpty()) {
                "Session credentials are required"
            }
            require(!username.contains('\n') && !password.contains('\n')) {
                "Session credentials must not contain newlines"
            }
        }
    }

    const val SOCKS5_ADDRESS: String = "127.0.0.1"

    fun render(session: Session): String = buildString {
        appendLine("tunnel:")
        appendLine("  name: tun0")
        appendLine("  mtu: ${session.mtu}")
        appendLine("  ipv4: ${session.ipv4}")
        appendLine("  ipv6: '${session.ipv6}'")
        appendLine("  icmp: 'off'")
        appendLine()
        appendLine("socks5:")
        appendLine("  port: ${session.socks5Port}")
        appendLine("  address: $SOCKS5_ADDRESS")
        appendLine("  udp: 'udp'")
        appendLine("  username: '${escapeYaml(session.username)}'")
        appendLine("  password: '${escapeYaml(session.password)}'")
        appendLine()
        appendLine("mapdns:")
        appendLine("  address: ${session.mapDnsAddress}")
        appendLine("  port: 53")
        appendLine("  network: 100.64.0.0")
        appendLine("  netmask: 255.192.0.0")
        appendLine("  cache-size: 10000")
    }

    private fun escapeYaml(value: String): String = value.replace("'", "''")
}
