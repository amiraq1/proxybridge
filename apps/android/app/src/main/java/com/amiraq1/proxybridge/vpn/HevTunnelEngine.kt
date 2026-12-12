package com.amiraq1.proxybridge.vpn

import android.content.Context
import android.os.ParcelFileDescriptor
import hev.htproxy.TProxyService
import java.io.File

/**
 * Hev Socks5 Tunnel engine (PR-03 stage B).
 *
 * The native library only ever dials the loopback SOCKS5 address pinned
 * by [HevConfig]; real egress stays in Go under ADR-1 protection.
 * Session credentials come from the bridge session via [sessionProvider]
 * (wired in PR-04); until then this engine is not the service default.
 *
 * The generated config contains local session credentials, so it lives
 * in app-private no-backup storage and is deleted on stop, startup failure,
 * and engine initialization (to clean up any file left behind by a crash).
 *
 * Caller contract: [tunFd] is borrowed (not detached) and must remain open
 * until [stop] returns.
 */
class HevTunnelEngine internal constructor(
    configDir: File,
    private val sessionSpecProvider: () -> PreparedSession?,
    private val nativeBridge: NativeBridge,
) : TunnelEngine {

    constructor(
        context: Context,
        sessionProvider: () -> HevConfig.Session?,
    ) : this(
        configDir = context.noBackupFilesDir,
        sessionSpecProvider = {
            sessionProvider()?.let { PreparedSession(it.mtu, HevConfig.render(it)) }
        },
        nativeBridge = TProxyNativeBridge,
    )

    internal data class PreparedSession(
        val mtu: Int,
        val renderedConfig: String,
    )

    internal interface NativeBridge {
        fun start(configPath: String, tunFd: Int): Boolean
        fun stop(): Boolean
        fun isRunning(): Boolean
        fun stats(): LongArray?
    }

    private object TProxyNativeBridge : NativeBridge {
        override fun start(configPath: String, tunFd: Int): Boolean =
            TProxyService.TProxyStartService(configPath, tunFd)

        override fun stop(): Boolean = TProxyService.TProxyStopService()

        override fun isRunning(): Boolean = TProxyService.TProxyIsRunning()

        override fun stats(): LongArray? = TProxyService.TProxyGetStats()
    }

    private val lock = Any()
    private val configFile = File(configDir, "hev-session.yml")

    @Volatile
    private var running = false

    init {
        // Remove any stale session config left behind by a prior process kill.
        configFile.delete()
    }

    override fun start(tunFd: ParcelFileDescriptor, config: TunnelConfig): Result<Unit> =
        startWithFd(tunFd.fd, config.mtu)

    internal fun startWithFd(tunFd: Int, tunnelMtu: Int): Result<Unit> = synchronized(lock) {
        if (isRunning) return Result.success(Unit)
        running = false

        val session = sessionSpecProvider()
            ?: return Result.failure(IllegalStateException("No local proxy session"))
        if (session.mtu != tunnelMtu) {
            return Result.failure(
                IllegalStateException("Hev MTU ${session.mtu} != tunnel MTU $tunnelMtu"),
            )
        }
        return try {
            configFile.writeText(session.renderedConfig)
            val started = nativeBridge.start(configFile.absolutePath, tunFd)
            if (!started) {
                configFile.delete()
                return Result.failure(IllegalStateException("Hev failed to start"))
            }
            running = true
            Result.success(Unit)
        } catch (e: Exception) {
            configFile.delete()
            Result.failure(e)
        } catch (e: LinkageError) {
            configFile.delete()
            Result.failure(e)
        }
    }

    override fun stop() {
        synchronized(lock) {
            if (running || runCatching { nativeBridge.isRunning() }.getOrDefault(false)) {
                runCatching { nativeBridge.stop() }
            }
            running = false
            configFile.delete()
        }
    }

    override val isRunning: Boolean
        get() = running && runCatching { nativeBridge.isRunning() }.getOrDefault(false)

    /** [txPackets, txBytes, rxPackets, rxBytes] when running. */
    fun stats(): LongArray? =
        if (isRunning) runCatching { nativeBridge.stats() }.getOrNull() else null
}
