package com.amiraq1.proxybridge.vpn

import java.io.File
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class HevTunnelEngineTest {

    @get:Rule
    val tempDir = TemporaryFolder()

    private class FakeNativeBridge : HevTunnelEngine.NativeBridge {
        var startResult: Boolean = true
        var startError: Throwable? = null
        var runningState: Boolean = false
        var startCalls: Int = 0
        var stopCalls: Int = 0
        var lastConfigPath: String? = null
        var lastConfigContents: String? = null
        var lastTunFd: Int? = null
        var statsValue: LongArray? = longArrayOf(10L, 200L, 30L, 400L)

        override fun start(configPath: String, tunFd: Int): Boolean {
            startCalls++
            lastConfigPath = configPath
            lastTunFd = tunFd
            lastConfigContents = File(configPath).takeIf { it.exists() }?.readText()
            startError?.let { throw it }
            if (startResult) {
                runningState = true
            }
            return startResult
        }

        override fun stop(): Boolean {
            stopCalls++
            runningState = false
            return true
        }

        override fun isRunning(): Boolean = runningState

        override fun stats(): LongArray? = statsValue
    }

    private fun configFile(): File = File(tempDir.root, "hev-session.yml")

    @Test
    fun initDeletesStaleConfigFile() {
        configFile().writeText("stale: true")
        assertTrue(configFile().exists())

        HevTunnelEngine(
            configDir = tempDir.root,
            sessionSpecProvider = { null },
            nativeBridge = FakeNativeBridge(),
        )

        assertFalse(configFile().exists())
    }

    @Test
    fun startFailsWhenSessionMissing() {
        val bridge = FakeNativeBridge()
        val engine = HevTunnelEngine(
            configDir = tempDir.root,
            sessionSpecProvider = { null },
            nativeBridge = bridge,
        )

        val result = engine.startWithFd(tunFd = 42, tunnelMtu = 1500)

        assertTrue(result.isFailure)
        assertEquals(0, bridge.startCalls)
        assertFalse(configFile().exists())
        assertFalse(engine.isRunning)
    }

    @Test
    fun startFailsOnMtuMismatch() {
        val bridge = FakeNativeBridge()
        val engine = HevTunnelEngine(
            configDir = tempDir.root,
            sessionSpecProvider = { HevTunnelEngine.PreparedSession(mtu = 1400, renderedConfig = "tunnel:\n  mtu: 1400\n") },
            nativeBridge = bridge,
        )

        val result = engine.startWithFd(tunFd = 42, tunnelMtu = 1500)

        assertTrue(result.isFailure)
        assertEquals("Hev MTU 1400 != tunnel MTU 1500", result.exceptionOrNull()?.message)
        assertEquals(0, bridge.startCalls)
        assertFalse(configFile().exists())
    }

    @Test
    fun startWritesConfigAndStartsNative() {
        val bridge = FakeNativeBridge()
        val yaml = "tunnel:\n  mtu: 1500\n"
        val engine = HevTunnelEngine(
            configDir = tempDir.root,
            sessionSpecProvider = { HevTunnelEngine.PreparedSession(mtu = 1500, renderedConfig = yaml) },
            nativeBridge = bridge,
        )

        val result = engine.startWithFd(tunFd = 77, tunnelMtu = 1500)

        assertTrue(result.isSuccess)
        assertTrue(engine.isRunning)
        assertEquals(1, bridge.startCalls)
        assertEquals(77, bridge.lastTunFd)
        assertEquals(configFile().absolutePath, bridge.lastConfigPath)
        assertEquals(yaml, bridge.lastConfigContents)
        assertArrayEquals(longArrayOf(10L, 200L, 30L, 400L), engine.stats())
    }

    @Test
    fun startIsIdempotentWhileNativeIsRunning() {
        val bridge = FakeNativeBridge()
        val engine = HevTunnelEngine(
            configDir = tempDir.root,
            sessionSpecProvider = { HevTunnelEngine.PreparedSession(mtu = 1500, renderedConfig = "ok") },
            nativeBridge = bridge,
        )

        assertTrue(engine.startWithFd(tunFd = 10, tunnelMtu = 1500).isSuccess)
        assertTrue(engine.startWithFd(tunFd = 10, tunnelMtu = 1500).isSuccess)

        assertEquals(1, bridge.startCalls)
    }

    @Test
    fun startRestartsAfterNativeExitsUnexpectedly() {
        val bridge = FakeNativeBridge()
        val engine = HevTunnelEngine(
            configDir = tempDir.root,
            sessionSpecProvider = { HevTunnelEngine.PreparedSession(mtu = 1500, renderedConfig = "ok") },
            nativeBridge = bridge,
        )

        assertTrue(engine.startWithFd(tunFd = 10, tunnelMtu = 1500).isSuccess)
        assertTrue(engine.isRunning)

        // Simulate native worker thread exiting on its own.
        bridge.runningState = false
        assertFalse(engine.isRunning)
        assertNull(engine.stats())

        assertTrue(engine.startWithFd(tunFd = 11, tunnelMtu = 1500).isSuccess)
        assertEquals(2, bridge.startCalls)
        assertEquals(11, bridge.lastTunFd)
        assertTrue(engine.isRunning)
    }

    @Test
    fun startDeletesConfigWhenNativeStartReturnsFalse() {
        val bridge = FakeNativeBridge().apply { startResult = false }
        val engine = HevTunnelEngine(
            configDir = tempDir.root,
            sessionSpecProvider = { HevTunnelEngine.PreparedSession(mtu = 1500, renderedConfig = "secret") },
            nativeBridge = bridge,
        )

        val result = engine.startWithFd(tunFd = 10, tunnelMtu = 1500)

        assertTrue(result.isFailure)
        assertFalse(engine.isRunning)
        assertFalse(configFile().exists())
    }

    @Test
    fun startCatchesLinkageErrorAndDeletesConfig() {
        val bridge = FakeNativeBridge().apply {
            startError = UnsatisfiedLinkError("libhev-socks5-tunnel.so not found for x86_64")
        }
        val engine = HevTunnelEngine(
            configDir = tempDir.root,
            sessionSpecProvider = { HevTunnelEngine.PreparedSession(mtu = 1500, renderedConfig = "secret") },
            nativeBridge = bridge,
        )

        val result = engine.startWithFd(tunFd = 10, tunnelMtu = 1500)

        assertTrue(result.isFailure)
        assertTrue(result.exceptionOrNull() is UnsatisfiedLinkError)
        assertFalse(engine.isRunning)
        assertFalse(configFile().exists())
    }

    @Test
    fun stopStopsNativeAndDeletesConfig() {
        val bridge = FakeNativeBridge()
        val engine = HevTunnelEngine(
            configDir = tempDir.root,
            sessionSpecProvider = { HevTunnelEngine.PreparedSession(mtu = 1500, renderedConfig = "secret") },
            nativeBridge = bridge,
        )

        assertTrue(engine.startWithFd(tunFd = 10, tunnelMtu = 1500).isSuccess)
        assertTrue(configFile().exists())

        engine.stop()

        assertEquals(1, bridge.stopCalls)
        assertFalse(engine.isRunning)
        assertFalse(configFile().exists())
        assertNull(engine.stats())
    }
}
