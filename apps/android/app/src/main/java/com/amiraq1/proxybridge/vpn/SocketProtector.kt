package com.amiraq1.proxybridge.vpn

import android.net.VpnService

/**
 * Synchronous socket protection callback (RFC-004 ADR-1).
 *
 * Go owns upstream sockets and calls this before connect(); Kotlin only
 * forwards to [VpnService.protect]. A false result must abort the
 * connection attempt — no unprotected dial is ever permitted. The fd is
 * never stored and socket ownership never moves to Kotlin.
 *
 * Implements the Go-side `SocketProtector` interface in pkg/bridge
 * (PR-04) via gomobile reverse binding.
 */
class SocketProtector(private val vpnService: VpnService) : bridge.SocketProtector {

    /** gomobile-friendly signature: Go int64 fd in, boolean out. */
    override fun protect(fd: Long): Boolean {
        if (fd < 0 || fd > Int.MAX_VALUE) return false
        return try {
            vpnService.protect(fd.toInt())
        } catch (_: Exception) {
            false
        }
    }
}
