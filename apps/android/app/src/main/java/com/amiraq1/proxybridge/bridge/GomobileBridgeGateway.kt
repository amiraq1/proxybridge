package com.amiraq1.proxybridge.bridge

/**
 * Adapts the `gomobile bind`-generated `bridge.Bridge_` JNI proxy to [BridgeGateway].
 *
 * Note: Because Go package `bridge` also exports `type Bridge struct`, `gobind` generates
 * package-level `bridge.Bridge.newBridge(...)` returning `bridge.Bridge_`.
 */
class GomobileBridgeGateway private constructor(
    private val nativeBridge: bridge.Bridge_
) : BridgeGateway {

    override fun unlock(passphrase: String) = nativeBridge.unlock(passphrase)

    override fun lock() = nativeBridge.lock()

    override fun close() = nativeBridge.close()

    override fun statusJSON(): String = nativeBridge.statusJSON()

    override fun listProvidersJSON(): String = nativeBridge.listProvidersJSON()

    override fun addURnetworkProviderJSON(
        displayName: String,
        token: String,
        approvalId: String
    ): String = nativeBridge.addURnetworkProviderJSON(displayName, token, approvalId)

    override fun addLocalProviderJSON(
        kind: String,
        displayName: String,
        approvalId: String
    ): String = nativeBridge.addLocalProviderJSON(kind, displayName, approvalId)

    override fun importStandardProxyJSON(
        providerId: String,
        label: String,
        proxyUrl: String,
        approvalId: String
    ): String = nativeBridge.importStandardProxyJSON(providerId, label, proxyUrl, approvalId)

    override fun importWireGuardProfileJSON(
        providerId: String,
        label: String,
        confText: String,
        approvalId: String
    ): String = nativeBridge.importWireGuardProfileJSON(providerId, label, confText, approvalId)

    override fun listProxiesJSON(providerId: String): String =
        nativeBridge.listProxiesJSON(providerId)

    override fun createHTTPSProxyJSON(
        providerId: String,
        label: String,
        locationCode: String,
        approvalId: String,
        uniqueExit: Boolean
    ): String = nativeBridge.createHTTPSProxyJSON(providerId, label, locationCode, approvalId, uniqueExit)

    override fun testProxyJSON(proxyId: String, checkUrl: String): String =
        nativeBridge.testProxyJSON(proxyId, checkUrl)

    override fun deleteProxyJSON(proxyId: String, approvalId: String): String =
        nativeBridge.deleteProxyJSON(proxyId, approvalId)

    override fun runDiagnosticsJSON(
        proxyId: String,
        targetUrl: String,
        ipEndpoint: String,
        dnsHost: String,
        samples: Long,
        compareDirect: Boolean
    ): String = nativeBridge.runDiagnosticsJSON(
        proxyId,
        targetUrl,
        ipEndpoint,
        dnsHost,
        samples,
        compareDirect
    )

    override fun diagnosticsHistoryJSON(proxyId: String, limit: Long): String =
        nativeBridge.diagnosticsHistoryJSON(proxyId, limit)

    override fun listApprovalsJSON(statusFilter: String): String =
        nativeBridge.listApprovalsJSON(statusFilter)

    override fun approveRequestJSON(approvalId: String, note: String): String =
        nativeBridge.approveRequestJSON(approvalId, note)

    override fun denyRequestJSON(approvalId: String, note: String): String =
        nativeBridge.denyRequestJSON(approvalId, note)

    override fun verifyAuditJSON(): String = nativeBridge.verifyAuditJSON()

    override fun setSocketProtector(protector: bridge.SocketProtector) =
        nativeBridge.setSocketProtector(protector)

    override fun startProxySessionJSON(proxyId: String, optionsJSON: String): String =
        nativeBridge.startProxySessionJSON(proxyId, optionsJSON)

    override fun stopProxySessionJSON(sessionId: String): String =
        nativeBridge.stopProxySessionJSON(sessionId)

    override fun proxySessionStatusJSON(sessionId: String): String =
        nativeBridge.proxySessionStatusJSON(sessionId)

    companion object {
        fun open(dbPath: String, vaultPath: String, passphrase: String): BridgeGateway {
            val handle = bridge.Bridge.newBridge(dbPath, vaultPath, passphrase)
            return GomobileBridgeGateway(handle)
        }
    }
}
