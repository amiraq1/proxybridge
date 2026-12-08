package com.amiraq1.proxybridge.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.amiraq1.proxybridge.data.BridgeResult
import com.amiraq1.proxybridge.data.ProxyBridgeRepository
import com.amiraq1.proxybridge.model.ApprovalSummary
import com.amiraq1.proxybridge.model.AuditVerifyResult
import com.amiraq1.proxybridge.model.DiagnosticsHistoryItem
import com.amiraq1.proxybridge.model.DiagnosticsReport
import com.amiraq1.proxybridge.model.PendingApproval
import com.amiraq1.proxybridge.model.ProviderSummary
import com.amiraq1.proxybridge.model.ProxySummary
import com.amiraq1.proxybridge.model.ProxyTestResult
import com.amiraq1.proxybridge.model.StatusSummary
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class PendingChallengeOperation(
    val approval: PendingApproval,
    val description: String,
    val retryWithApproval: suspend (approvalId: String) -> Unit
)

data class ProxyBridgeUiState(
    val isBusy: Boolean = false,
    val status: StatusSummary? = null,
    val providers: List<ProviderSummary> = emptyList(),
    val proxies: List<ProxySummary> = emptyList(),
    val approvals: List<ApprovalSummary> = emptyList(),
    val lastProxyTest: ProxyTestResult? = null,
    val lastDiagnostics: DiagnosticsReport? = null,
    val diagnosticsHistory: List<DiagnosticsHistoryItem> = emptyList(),
    val auditVerify: AuditVerifyResult? = null,
    val activeChallenge: PendingChallengeOperation? = null,
    val bannerMessage: String? = null,
    val errorMessage: String? = null
)

class ProxyBridgeViewModel(
    private val repository: ProxyBridgeRepository,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO
) : ViewModel() {

    private val _uiState = MutableStateFlow(ProxyBridgeUiState())
    val uiState: StateFlow<ProxyBridgeUiState> = _uiState.asStateFlow()

    init {
        refreshAll()
    }

    fun refreshAll() {
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            val (statusRes, provRes, proxyRes, apprRes, histRes) = withContext(ioDispatcher) {
                RefreshBundle(
                    status = repository.getStatus(),
                    providers = repository.listProviders(),
                    proxies = repository.listProxies(),
                    approvals = repository.listApprovals(""),
                    history = repository.diagnosticsHistory("", 20L)
                )
            }
            _uiState.update { cur ->
                cur.copy(
                    isBusy = false,
                    status = (statusRes as? BridgeResult.Success)?.data ?: cur.status,
                    providers = (provRes as? BridgeResult.Success)?.data ?: cur.providers,
                    proxies = (proxyRes as? BridgeResult.Success)?.data ?: cur.proxies,
                    approvals = (apprRes as? BridgeResult.Success)?.data ?: cur.approvals,
                    diagnosticsHistory = (histRes as? BridgeResult.Success)?.data ?: cur.diagnosticsHistory,
                    errorMessage = firstError(statusRes, provRes, proxyRes, apprRes)
                )
            }
        }
    }

    fun unlockVault(passphraseProvider: () -> String) {
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null, bannerMessage = null) }
            val err = withContext(ioDispatcher) {
                runCatching {
                    val pass = passphraseProvider()
                    repository.unlock(pass)
                }.exceptionOrNull()
            }
            if (err != null) {
                _uiState.update { it.copy(isBusy = false, errorMessage = err.message ?: "Failed to unlock vault") }
            } else {
                _uiState.update { it.copy(bannerMessage = "Vault unlocked via Android Keystore") }
                refreshAll()
            }
        }
    }

    fun lockVault() {
        viewModelScope.launch {
            withContext(ioDispatcher) { runCatching { repository.lock() } }
            _uiState.update { it.copy(bannerMessage = "Vault locked") }
            refreshAll()
        }
    }

    fun verifyAudit() {
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null, bannerMessage = null) }
            val res = withContext(ioDispatcher) { repository.verifyAudit() }
            when (res) {
                is BridgeResult.Success -> _uiState.update {
                    it.copy(
                        isBusy = false,
                        auditVerify = res.data,
                        bannerMessage = "Audit chain valid (${res.data.checkedCount} entries)"
                    )
                }
                is BridgeResult.Failure -> _uiState.update {
                    it.copy(
                        isBusy = false,
                        auditVerify = res.partialData,
                        errorMessage = "${res.code}: ${res.message}"
                    )
                }
                is BridgeResult.ApprovalRequired -> _uiState.update { it.copy(isBusy = false) }
            }
        }
    }

    fun addURnetworkProvider(displayName: String, token: String) {
        executeGatedWrite(
            description = "Register URnetwork provider '$displayName'",
            call = { approvalId -> repository.addURnetworkProvider(displayName, token, approvalId) },
            onSuccessMsg = { p -> "Added URnetwork provider ${p.displayName} (${p.id})" }
        )
    }

    fun addLocalProvider(kind: String, displayName: String) {
        executeGatedWrite(
            description = "Register local $kind provider '$displayName'",
            call = { approvalId -> repository.addLocalProvider(kind, displayName, approvalId) },
            onSuccessMsg = { p -> "Added $kind provider ${p.displayName} (${p.id})" }
        )
    }

    fun createHTTPSProxy(providerId: String, label: String, locationCode: String, uniqueExit: Boolean) {
        executeGatedWrite(
            description = "Provision HTTPS proxy '$label' on $providerId",
            call = { approvalId ->
                repository.createHTTPSProxy(providerId, label, locationCode, approvalId, uniqueExit)
            },
            onSuccessMsg = { px -> "Created HTTPS proxy ${px.proxyId}" }
        )
    }

    fun importStandardProxy(providerId: String, label: String, proxyUrl: String) {
        executeGatedWrite(
            description = "Import standard proxy '$label' into SecretVault",
            call = { approvalId ->
                repository.importStandardProxy(providerId, label, proxyUrl, approvalId)
            },
            onSuccessMsg = { px -> "Imported proxy ${px.proxyId}" }
        )
    }

    fun importWireGuardProfile(providerId: String, label: String, confText: String) {
        executeGatedWrite(
            description = "Import WireGuard profile '$label' with isolated keys",
            call = { approvalId ->
                repository.importWireGuardProfile(providerId, label, confText, approvalId)
            },
            onSuccessMsg = { px -> "Imported WireGuard profile ${px.proxyId}" }
        )
    }

    fun testProxy(proxyId: String) {
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null, bannerMessage = null) }
            val res = withContext(ioDispatcher) { repository.testProxy(proxyId) }
            when (res) {
                is BridgeResult.Success -> _uiState.update {
                    it.copy(
                        isBusy = false,
                        lastProxyTest = res.data,
                        bannerMessage = "Proxy ${res.data.proxyId}: reachable=${res.data.reachable} (${res.data.latencyMs} ms, exit=${res.data.exitIp ?: "n/a"})"
                    )
                }
                is BridgeResult.Failure -> _uiState.update {
                    it.copy(
                        isBusy = false,
                        lastProxyTest = res.partialData,
                        errorMessage = "${res.code}: ${res.message}"
                    )
                }
                is BridgeResult.ApprovalRequired -> _uiState.update { it.copy(isBusy = false) }
            }
            refreshAll()
        }
    }

    fun deleteProxy(proxyId: String) {
        executeGatedWrite(
            description = "Delete proxy $proxyId (destructive)",
            call = { approvalId -> repository.deleteProxy(proxyId, approvalId) },
            onSuccessMsg = { "Deleted proxy $proxyId" }
        )
    }

    fun runDiagnostics(proxyId: String, samples: Long, compareDirect: Boolean) {
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null, bannerMessage = null) }
            val res = withContext(ioDispatcher) {
                repository.runDiagnostics(proxyId = proxyId, samples = samples, compareDirect = compareDirect)
            }
            when (res) {
                is BridgeResult.Success -> _uiState.update {
                    it.copy(
                        isBusy = false,
                        lastDiagnostics = res.data,
                        bannerMessage = "Diagnostics ${res.data.status}: avg=${res.data.avgMs}ms exit=${res.data.exitIp ?: "n/a"}"
                    )
                }
                is BridgeResult.Failure -> _uiState.update {
                    it.copy(
                        isBusy = false,
                        lastDiagnostics = res.partialData,
                        errorMessage = "${res.code}: ${res.message}"
                    )
                }
                is BridgeResult.ApprovalRequired -> _uiState.update { it.copy(isBusy = false) }
            }
            refreshAll()
        }
    }

    /**
     * MUST only be called after BiometricPrompt authentication succeeds.
     */
    fun confirmActiveChallengeAfterBiometric(
        note: String = "biometric-confirmed",
        unlockPassphraseProvider: (() -> String)? = null
    ) {
        val challenge = _uiState.value.activeChallenge ?: return
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            if (!unlockVaultIfNeeded(unlockPassphraseProvider)) {
                return@launch
            }
            val approveRes = withContext(ioDispatcher) {
                repository.approveRequest(challenge.approval.approvalId, note)
            }
            when (approveRes) {
                is BridgeResult.Success -> {
                    _uiState.update { it.copy(activeChallenge = null) }
                    challenge.retryWithApproval(challenge.approval.approvalId)
                }
                is BridgeResult.Failure -> _uiState.update {
                    it.copy(isBusy = false, errorMessage = "${approveRes.code}: ${approveRes.message}")
                }
                is BridgeResult.ApprovalRequired -> _uiState.update { it.copy(isBusy = false) }
            }
        }
    }

    fun dismissActiveChallenge() {
        _uiState.update {
            it.copy(
                activeChallenge = null,
                bannerMessage = "Request saved as pending_approval in Approvals tab"
            )
        }
        refreshAll()
    }

    /**
     * MUST only be called after BiometricPrompt authentication succeeds.
     */
    fun approvePendingItemAfterBiometric(
        approvalId: String,
        note: String = "biometric-approved",
        unlockPassphraseProvider: (() -> String)? = null
    ) {
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null, bannerMessage = null) }
            if (!unlockVaultIfNeeded(unlockPassphraseProvider)) {
                return@launch
            }
            val res = withContext(ioDispatcher) { repository.approveRequest(approvalId, note) }
            when (res) {
                is BridgeResult.Success -> {
                    _uiState.update {
                        it.copy(bannerMessage = "Approved ${res.data.approvalId} (${res.data.action})")
                    }
                    refreshAll()
                }
                is BridgeResult.Failure -> _uiState.update {
                    it.copy(isBusy = false, errorMessage = "${res.code}: ${res.message}")
                }
                is BridgeResult.ApprovalRequired -> _uiState.update { it.copy(isBusy = false) }
            }
        }
    }

    private suspend fun unlockVaultIfNeeded(passphraseProvider: (() -> String)?): Boolean {
        if (passphraseProvider == null || _uiState.value.status?.vaultUnlocked == true) {
            return true
        }
        val unlockErr = withContext(ioDispatcher) {
            runCatching { repository.unlock(passphraseProvider()) }.exceptionOrNull()
        }
        if (unlockErr != null) {
            _uiState.update {
                it.copy(isBusy = false, errorMessage = unlockErr.message ?: "Failed to unlock vault")
            }
            return false
        }
        return true
    }

    /**
     * MUST only be called after BiometricPrompt authentication succeeds.
     */
    fun denyPendingItemAfterBiometric(approvalId: String, note: String = "biometric-denied") {
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null, bannerMessage = null) }
            val res = withContext(ioDispatcher) { repository.denyRequest(approvalId, note) }
            when (res) {
                is BridgeResult.Success -> {
                    _uiState.update {
                        it.copy(bannerMessage = "Rejected ${res.data.approvalId}")
                    }
                    refreshAll()
                }
                is BridgeResult.Failure -> _uiState.update {
                    it.copy(isBusy = false, errorMessage = "${res.code}: ${res.message}")
                }
                is BridgeResult.ApprovalRequired -> _uiState.update { it.copy(isBusy = false) }
            }
        }
    }

    fun clearFeedback() {
        _uiState.update { it.copy(bannerMessage = null, errorMessage = null) }
    }

    private fun <T> executeGatedWrite(
        description: String,
        call: (approvalId: String) -> BridgeResult<T>,
        onSuccessMsg: (T) -> String
    ) {
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null, bannerMessage = null) }
            val res = withContext(ioDispatcher) { call("") }
            handleWriteOutcome(description, res, call, onSuccessMsg)
        }
    }

    private suspend fun <T> handleWriteOutcome(
        description: String,
        res: BridgeResult<T>,
        call: (approvalId: String) -> BridgeResult<T>,
        onSuccessMsg: (T) -> String
    ) {
        when (res) {
            is BridgeResult.Success -> {
                _uiState.update { it.copy(bannerMessage = onSuccessMsg(res.data)) }
                refreshAll()
            }
            is BridgeResult.ApprovalRequired -> {
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        activeChallenge = PendingChallengeOperation(
                            approval = res.approval,
                            description = description,
                            retryWithApproval = { approvedId ->
                                val retryRes = withContext(ioDispatcher) { call(approvedId) }
                                handleWriteOutcome(description, retryRes, call, onSuccessMsg)
                            }
                        )
                    )
                }
                refreshAll()
            }
            is BridgeResult.Failure -> {
                _uiState.update {
                    it.copy(isBusy = false, errorMessage = "${res.code}: ${res.message}")
                }
            }
        }
    }

    private fun firstError(vararg results: BridgeResult<*>): String? {
        for (r in results) {
            if (r is BridgeResult.Failure) {
                return "${r.code}: ${r.message}"
            }
        }
        return null
    }

    private data class RefreshBundle(
        val status: BridgeResult<StatusSummary>,
        val providers: BridgeResult<List<ProviderSummary>>,
        val proxies: BridgeResult<List<ProxySummary>>,
        val approvals: BridgeResult<List<ApprovalSummary>>,
        val history: BridgeResult<List<DiagnosticsHistoryItem>>
    )

    override fun onCleared() {
        super.onCleared()
        runCatching { repository.close() }
    }

    class Factory(private val repository: ProxyBridgeRepository) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            return ProxyBridgeViewModel(repository) as T
        }
    }
}
