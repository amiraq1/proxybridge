package com.amiraq1.proxybridge.bridge

/**
 * JVM-testable facade matching the Go methods generated from pkg/bridge by `gomobile bind`.
 */
interface BridgeGateway {
    fun unlock(passphrase: String)
    fun lock()
    fun close()

    fun statusJSON(): String
    fun listProvidersJSON(): String
    fun addURnetworkProviderJSON(displayName: String, token: String, approvalId: String): String
    fun addLocalProviderJSON(kind: String, displayName: String, approvalId: String): String
    fun importStandardProxyJSON(providerId: String, label: String, proxyUrl: String, approvalId: String): String
    fun importWireGuardProfileJSON(providerId: String, label: String, confText: String, approvalId: String): String
    fun listProxiesJSON(providerId: String): String
    fun createHTTPSProxyJSON(
        providerId: String,
        label: String,
        locationCode: String,
        approvalId: String,
        uniqueExit: Boolean
    ): String

    fun testProxyJSON(proxyId: String, checkUrl: String): String
    fun deleteProxyJSON(proxyId: String, approvalId: String): String
    fun runDiagnosticsJSON(
        proxyId: String,
        targetUrl: String,
        ipEndpoint: String,
        dnsHost: String,
        samples: Long,
        compareDirect: Boolean
    ): String

    fun diagnosticsHistoryJSON(proxyId: String, limit: Long): String
    fun listApprovalsJSON(statusFilter: String): String
    fun approveRequestJSON(approvalId: String, note: String): String
    fun denyRequestJSON(approvalId: String, note: String): String
    fun verifyAuditJSON(): String
    fun setSocketProtector(protector: bridge.SocketProtector)
    fun startProxySessionJSON(proxyId: String, optionsJSON: String): String
    fun stopProxySessionJSON(sessionId: String): String
    fun proxySessionStatusJSON(sessionId: String): String
}
