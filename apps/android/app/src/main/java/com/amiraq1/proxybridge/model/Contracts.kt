package com.amiraq1.proxybridge.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

const val SCHEMA_VERSION = "proxybridge/v1"

@Serializable
data class ResponseEnvelope<T>(
    @SerialName("schema_version") val schemaVersion: String,
    @SerialName("ok") val ok: Boolean,
    @SerialName("command") val command: String = "",
    @SerialName("request_id") val requestId: String = "",
    @SerialName("timestamp") val timestamp: String = "",
    @SerialName("data") val data: T? = null,
    @SerialName("approval") val approval: PendingApproval? = null,
    @SerialName("error") val error: ErrorDetail? = null
)

@Serializable
data class PendingApproval(
    @SerialName("status") val status: String,
    @SerialName("approval_id") val approvalId: String,
    @SerialName("action") val action: String,
    @SerialName("scope") val scope: String,
    @SerialName("params_hash") val paramsHash: String,
    @SerialName("expires_at") val expiresAt: String
)

@Serializable
data class ErrorDetail(
    @SerialName("code") val code: String,
    @SerialName("message") val message: String,
    @SerialName("retryable") val retryable: Boolean = false,
    @SerialName("correlation_tag") val correlationTag: String? = null
)

@Serializable
data class StatusSummary(
    @SerialName("db_path") val dbPath: String,
    @SerialName("vault_path") val vaultPath: String,
    @SerialName("vault_initialized") val vaultInitialized: Boolean,
    @SerialName("vault_unlocked") val vaultUnlocked: Boolean,
    @SerialName("active_profile") val activeProfile: String,
    @SerialName("provider_count") val providerCount: Int,
    @SerialName("proxy_count") val proxyCount: Int,
    @SerialName("pending_approvals") val pendingApprovals: Int,
    @SerialName("pending_journal") val pendingJournal: Int
)

@Serializable
data class ProviderSummary(
    @SerialName("id") val id: String,
    @SerialName("kind") val kind: String,
    @SerialName("display_name") val displayName: String,
    @SerialName("status") val status: String,
    @SerialName("capabilities") val capabilities: Map<String, Boolean> = emptyMap(),
    @SerialName("created_at") val createdAt: String = "",
    @SerialName("updated_at") val updatedAt: String = ""
)

@Serializable
data class ProxySummary(
    @SerialName("proxy_id") val proxyId: String,
    @SerialName("provider_id") val providerId: String,
    @SerialName("track") val track: String,
    @SerialName("external_id") val externalId: String? = null,
    @SerialName("correlation_tag") val correlationTag: String,
    @SerialName("protocol") val protocol: String,
    @SerialName("location_code") val locationCode: String? = null,
    @SerialName("label") val label: String? = null,
    @SerialName("status") val status: String,
    @SerialName("created_at") val createdAt: String = "",
    @SerialName("updated_at") val updatedAt: String = ""
)

@Serializable
data class ProxyTestResult(
    @SerialName("proxy_id") val proxyId: String,
    @SerialName("protocol") val protocol: String,
    @SerialName("reachable") val reachable: Boolean,
    @SerialName("latency_ms") val latencyMs: Long,
    @SerialName("exit_ip") val exitIp: String? = null,
    @SerialName("checked_at") val checkedAt: String = ""
)

@Serializable
data class ApprovalSummary(
    @SerialName("approval_id") val approvalId: String,
    @SerialName("action") val action: String,
    @SerialName("scope") val scope: String,
    @SerialName("target_ref") val targetRef: String,
    @SerialName("params_hash") val paramsHash: String,
    @SerialName("requested_by") val requestedBy: String,
    @SerialName("status") val status: String,
    @SerialName("created_at") val createdAt: String,
    @SerialName("expires_at") val expiresAt: String,
    @SerialName("decided_at") val decidedAt: String? = null,
    @SerialName("consumed_at") val consumedAt: String? = null,
    @SerialName("decision_note") val decisionNote: String? = null
)

@Serializable
data class DiagnosticsSampleResult(
    @SerialName("sample_index") val sampleIndex: Int,
    @SerialName("success") val success: Boolean,
    @SerialName("http_status") val httpStatus: Int? = null,
    @SerialName("latency_ms") val latencyMs: Long,
    @SerialName("failure_kind") val failureKind: String? = null
)

@Serializable
data class DNSCheckResult(
    @SerialName("hostname") val hostname: String,
    @SerialName("resolved_addrs") val resolvedAddrs: List<String> = emptyList(),
    @SerialName("success") val success: Boolean,
    @SerialName("latency_ms") val latencyMs: Long,
    @SerialName("leak_checked") val leakChecked: Boolean = false,
    @SerialName("leak_endpoint_used") val leakEndpointUsed: Boolean = false,
    @SerialName("leak_dns_ip") val leakDnsIp: String? = null,
    @SerialName("leak_risk") val leakRisk: String? = null,
    @SerialName("error_summary") val errorSummary: String? = null
)

@Serializable
data class DiagnosticsReport(
    @SerialName("run_id") val runId: String,
    @SerialName("mode") val mode: String,
    @SerialName("proxy_id") val proxyId: String? = null,
    @SerialName("status") val status: String,
    @SerialName("samples_requested") val samplesRequested: Int,
    @SerialName("samples_succeeded") val samplesSucceeded: Int,
    @SerialName("success_rate") val successRate: Double,
    @SerialName("min_ms") val minMs: Long,
    @SerialName("avg_ms") val avgMs: Long,
    @SerialName("max_ms") val maxMs: Long,
    @SerialName("jitter_ms") val jitterMs: Long,
    @SerialName("http_status") val httpStatus: Int? = null,
    @SerialName("failure_kind") val failureKind: String? = null,
    @SerialName("samples") val samples: List<DiagnosticsSampleResult> = emptyList(),
    @SerialName("exit_ip") val exitIp: String? = null,
    @SerialName("direct_exit_ip") val directExitIp: String? = null,
    @SerialName("direct_vs_proxy_diff") val directVsProxyDiff: Boolean? = null,
    @SerialName("dns") val dns: DNSCheckResult? = null,
    @SerialName("error_summary") val errorSummary: String? = null,
    @SerialName("checked_at") val checkedAt: String = ""
)

@Serializable
data class DiagnosticsHistoryItem(
    @SerialName("id") val id: String,
    @SerialName("proxy_id") val proxyId: String? = null,
    @SerialName("mode") val mode: String,
    @SerialName("status") val status: String,
    @SerialName("latency_avg_ms") val latencyAvgMs: Long,
    @SerialName("success_rate") val successRate: Double,
    @SerialName("exit_ip") val exitIp: String? = null,
    @SerialName("error_summary") val errorSummary: String? = null,
    @SerialName("created_at") val createdAt: String = ""
)

@Serializable
data class AuditVerifyResult(
    @SerialName("valid") val valid: Boolean,
    @SerialName("checked_count") val checkedCount: Long,
    @SerialName("last_seq") val lastSeq: Long,
    @SerialName("last_entry_hash") val lastEntryHash: String? = null,
    @SerialName("broken_at_seq") val brokenAtSeq: Long? = null,
    @SerialName("failure_reason") val failureReason: String? = null
)

@Serializable
data class DeleteResult(
    @SerialName("proxy_id") val proxyId: String,
    @SerialName("status") val status: String
)
