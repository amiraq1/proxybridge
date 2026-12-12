package com.amiraq1.proxybridge.vpn

import android.os.ParcelFileDescriptor

/**
 * Abstract TUN-to-SOCKS5 engine (RFC-004 §4.2). PR-02 ships only this
 * contract plus a no-op implementation; the real engine (Hev PoC) is
 * PR-03 and must not leak into the service.
 */
interface TunnelEngine {
    /** Starts packet processing on [tunFd]. The engine does not own the fd. */
    fun start(tunFd: ParcelFileDescriptor, config: TunnelConfig): Result<Unit>

    /** Idempotent. Safe to call when never started. */
    fun stop()

    val isRunning: Boolean
}

/** Lifecycle-only engine for PR-02: proves service/TUN plumbing, moves no packets. */
class NoOpTunnelEngine : TunnelEngine {
    @Volatile
    private var running = false

    override fun start(tunFd: ParcelFileDescriptor, config: TunnelConfig): Result<Unit> {
        running = true
        return Result.success(Unit)
    }

    override fun stop() {
        running = false
    }

    override val isRunning: Boolean
        get() = running
}
