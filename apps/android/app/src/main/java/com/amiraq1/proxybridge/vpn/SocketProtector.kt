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
 * The Go-side counterpart is the proposed `SocketProtector` interface in
 * pkg/bridge (PR-04); this class is its Android implementation.
 */
class SocketProtector(private val vpnService: VpnService) {

    /** gomobile-friendly signature: Go int64 fd in, boolean out. */
    fun protect(fd: Long): Boolean {
        if (fd < 0 || fd > Int.MAX_VALUE) return false
        return try {
            vpnService.protect(fd.toInt())
        } catch (_: Exception) {
            false
        }
    }
}
