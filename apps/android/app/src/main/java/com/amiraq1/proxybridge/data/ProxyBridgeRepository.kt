package com.amiraq1.proxybridge.data

import com.amiraq1.proxybridge.bridge.BridgeGateway
import com.amiraq1.proxybridge.model.ApprovalSummary
import com.amiraq1.proxybridge.model.AuditVerifyResult
import com.amiraq1.proxybridge.model.DeleteResult
import com.amiraq1.proxybridge.model.DiagnosticsHistoryItem
import com.amiraq1.proxybridge.model.DiagnosticsReport
import com.amiraq1.proxybridge.model.PendingApproval
import com.amiraq1.proxybridge.model.ProviderSummary
import com.amiraq1.proxybridge.model.ProxySummary
import com.amiraq1.proxybridge.model.ProxyTestResult
import com.amiraq1.proxybridge.model.ResponseEnvelope
import com.amiraq1.proxybridge.model.SCHEMA_VERSION
import com.amiraq1.proxybridge.model.StatusSummary
import kotlinx.serialization.KSerializer
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json

sealed interface BridgeResult<out T> {
    data class Success<T>(val data: T) : BridgeResult<T>
    data class ApprovalRequired<T>(
        val approval: PendingApproval,
        val message: String
    ) : BridgeResult<T>

    data class Failure<T>(
        val code: String,
        val message: String,
        val partialData: T? = null
    ) : BridgeResult<T>
}

class ProxyBridgeRepository(
    private val gateway: BridgeGateway,
    private val json: Json = defaultJson()
) {
    fun unlock(passphrase: String) = gateway.unlock(passphrase)

    fun lock() = gateway.lock()

    fun close() = gateway.close()

    fun getStatus(): BridgeResult<StatusSummary> =
        decode(gateway.statusJSON(), StatusSummary.serializer())

    fun listProviders(): BridgeResult<List<ProviderSummary>> =
        decode(gateway.listProvidersJSON(), ListSerializer(ProviderSummary.serializer()))

    fun addURnetworkProvider(
        displayName: String,
        token: String,
        approvalId: String = ""
    ): BridgeResult<ProviderSummary> =
        decode(
            gateway.addURnetworkProviderJSON(displayName, token, approvalId),
            ProviderSummary.serializer()
        )

    fun addLocalProvider(
        kind: String,
        displayName: String,
        approvalId: String = ""
    ): BridgeResult<ProviderSummary> =
        decode(
            gateway.addLocalProviderJSON(kind, displayName, approvalId),
            ProviderSummary.serializer()
        )

    fun importStandardProxy(
        providerId: String,
        label: String,
        proxyUrl: String,
        approvalId: String = ""
    ): BridgeResult<ProxySummary> =
        decode(
            gateway.importStandardProxyJSON(providerId, label, proxyUrl, approvalId),
            ProxySummary.serializer()
        )

    fun importWireGuardProfile(
        providerId: String,
        label: String,
        confText: String,
        approvalId: String = ""
    ): BridgeResult<ProxySummary> =
        decode(
            gateway.importWireGuardProfileJSON(providerId, label, confText, approvalId),
            ProxySummary.serializer()
        )

    fun listProxies(providerId: String = ""): BridgeResult<List<ProxySummary>> =
        decode(gateway.listProxiesJSON(providerId), ListSerializer(ProxySummary.serializer()))

    fun createHTTPSProxy(
        providerId: String,
        label: String,
        locationCode: String,
        approvalId: String = "",
        uniqueExit: Boolean = false
    ): BridgeResult<ProxySummary> =
        decode(
            gateway.createHTTPSProxyJSON(providerId, label, locationCode, approvalId, uniqueExit),
            ProxySummary.serializer()
        )

    fun testProxy(proxyId: String, checkUrl: String = ""): BridgeResult<ProxyTestResult> =
        decode(gateway.testProxyJSON(proxyId, checkUrl), ProxyTestResult.serializer())

    fun deleteProxy(proxyId: String, approvalId: String = ""): BridgeResult<DeleteResult> =
        decode(gateway.deleteProxyJSON(proxyId, approvalId), DeleteResult.serializer())

    fun runDiagnostics(
        proxyId: String = "",
        targetUrl: String = "",
        ipEndpoint: String = "",
        dnsHost: String = "",
        samples: Long = 3L,
        compareDirect: Boolean = true
    ): BridgeResult<DiagnosticsReport> =
        decode(
            gateway.runDiagnosticsJSON(proxyId, targetUrl, ipEndpoint, dnsHost, samples, compareDirect),
            DiagnosticsReport.serializer()
        )

    fun diagnosticsHistory(proxyId: String = "", limit: Long = 20L): BridgeResult<List<DiagnosticsHistoryItem>> =
        decode(
            gateway.diagnosticsHistoryJSON(proxyId, limit),
            ListSerializer(DiagnosticsHistoryItem.serializer())
        )

    fun listApprovals(statusFilter: String = ""): BridgeResult<List<ApprovalSummary>> =
        decode(gateway.listApprovalsJSON(statusFilter), ListSerializer(ApprovalSummary.serializer()))

    fun approveRequest(approvalId: String, note: String): BridgeResult<ApprovalSummary> =
        decode(gateway.approveRequestJSON(approvalId, note), ApprovalSummary.serializer())

    fun denyRequest(approvalId: String, note: String): BridgeResult<ApprovalSummary> =
        decode(gateway.denyRequestJSON(approvalId, note), ApprovalSummary.serializer())

    fun verifyAudit(): BridgeResult<AuditVerifyResult> =
        decode(gateway.verifyAuditJSON(), AuditVerifyResult.serializer())

    private fun <T> decode(raw: String, dataSerializer: KSerializer<T>): BridgeResult<T> {
        return try {
            val env = json.decodeFromString(
                ResponseEnvelope.serializer(dataSerializer),
                raw
            )
            if (env.schemaVersion != SCHEMA_VERSION) {
                return BridgeResult.Failure(
                    code = "SCHEMA_MISMATCH",
                    message = "Unexpected schema_version: ${env.schemaVersion}"
                )
            }
            if (env.ok) {
                val payload = env.data
                if (payload != null) {
                    BridgeResult.Success(payload)
                } else {
                    BridgeResult.Failure("EMPTY_DATA", "Bridge response succeeded without data")
                }
            } else if (env.approval != null) {
                BridgeResult.ApprovalRequired(
                    approval = env.approval,
                    message = env.error?.message ?: "Out-of-band approval required"
                )
            } else {
                BridgeResult.Failure(
                    code = env.error?.code ?: "UNKNOWN_ERROR",
                    message = env.error?.message ?: "Operation failed",
                    partialData = env.data
                )
            }
        } catch (ex: Exception) {
            BridgeResult.Failure(
                code = "DECODE_ERROR",
                message = ex.message ?: "Failed to parse bridge JSON response"
            )
        }
    }

    companion object {
        fun defaultJson(): Json = Json {
            ignoreUnknownKeys = true
            isLenient = false
        }
    }
}
