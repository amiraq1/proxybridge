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
    val activeOperations: Int = 0,
    val isRefreshing: Boolean = false,
    val isAwaitingBiometric: Boolean = false,
    val hasLoadedInitial: Boolean = false,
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
) {
    val isBusy: Boolean get() = activeOperations > 0 || isRefreshing || isAwaitingBiometric
}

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
            _uiState.update { it.copy(isRefreshing = true, errorMessage = null) }
            val bundle = try {
                withContext(ioDispatcher) {
                    RefreshBundle(
                        status = repository.getStatus(),
                        providers = repository.listProviders(),
                        proxies = repository.listProxies(),
                        approvals = repository.listApprovals(""),
                        history = repository.diagnosticsHistory("", 20L)
                    )
                }
            } finally {
                _uiState.update { it.copy(isRefreshing = false, hasLoadedInitial = true) }
            }
            _uiState.update { cur ->
                cur.copy(
                    status = (bundle.status as? BridgeResult.Success)?.data ?: cur.status,
                    providers = (bundle.providers as? BridgeResult.Success)?.data ?: cur.providers,
                    proxies = (bundle.proxies as? BridgeResult.Success)?.data ?: cur.proxies,
                    approvals = (bundle.approvals as? BridgeResult.Success)?.data ?: cur.approvals,
                    diagnosticsHistory = (bundle.history as? BridgeResult.Success)?.data ?: cur.diagnosticsHistory,
                    errorMessage = firstError(bundle.status, bundle.providers, bundle.proxies, bundle.approvals)
                )
            }
        }
    }

    fun unlockVault(passphraseProvider: () -> String) {
        _uiState.update { it.copy(isAwaitingBiometric = false) }
        launchTracked {
            val err = withContext(ioDispatcher) {
                runCatching { repository.unlock(passphraseProvider()) }.exceptionOrNull()
            }
            if (err != null) {
                _uiState.update {
                    it.copy(errorMessage = sanitizeFeedbackMessage(err.message, "Failed to unlock vault"))
                }
            } else {
                _uiState.update { it.copy(bannerMessage = "Vault unlocked via Android Keystore") }
                refreshAll()
            }
        }
    }

    fun lockVault() {
        launchTracked {
            withContext(ioDispatcher) { runCatching { repository.lock() } }
            _uiState.update { it.copy(bannerMessage = "Vault locked") }
            refreshAll()
        }
    }

    fun verifyAudit() {
        launchTracked {
            val res = withContext(ioDispatcher) { repository.verifyAudit() }
            when (res) {
                is BridgeResult.Success -> _uiState.update {
                    it.copy(
                        auditVerify = res.data,
                        bannerMessage = "Audit chain valid (${res.data.checkedCount} entries)"
                    )
                }
                is BridgeResult.Failure -> _uiState.update {
                    it.copy(
                        auditVerify = res.partialData,
                        errorMessage = formatFailure(res)
                    )
                }
                is BridgeResult.ApprovalRequired -> Unit
            }
        }
    }

    fun addURnetworkProvider(displayName: String, token: String) {
        executeGatedWrite(
            description = "Register URnetwork provider '$displayName'",
            call = { approvalId -> repository.addURnetworkProvider(displayName, token, approvalId) },
            onSuccessMsg = { p -> "Added URnetwork provider ${p.displayName}" }
        )
    }

    fun addLocalProvider(kind: String, displayName: String) {
        executeGatedWrite(
            description = "Register local $kind provider '$displayName'",
            call = { approvalId -> repository.addLocalProvider(kind, displayName, approvalId) },
            onSuccessMsg = { p -> "Added $kind provider ${p.displayName}" }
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
        launchTracked {
            val res = withContext(ioDispatcher) { repository.testProxy(proxyId) }
            when (res) {
                is BridgeResult.Success -> _uiState.update {
                    it.copy(
                        lastProxyTest = res.data,
                        bannerMessage = "Proxy ${res.data.proxyId}: reachable=${res.data.reachable} (${res.data.latencyMs} ms)"
                    )
                }
                is BridgeResult.Failure -> _uiState.update {
                    it.copy(
                        lastProxyTest = res.partialData,
                        errorMessage = formatFailure(res)
                    )
                }
                is BridgeResult.ApprovalRequired -> Unit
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
        launchTracked {
            val res = withContext(ioDispatcher) {
                repository.runDiagnostics(proxyId = proxyId, samples = samples, compareDirect = compareDirect)
            }
            when (res) {
                is BridgeResult.Success -> _uiState.update {
                    it.copy(
                        lastDiagnostics = res.data,
                        bannerMessage = "Diagnostics ${res.data.status}: avg ${res.data.avgMs} ms"
                    )
                }
                is BridgeResult.Failure -> _uiState.update {
                    it.copy(
                        lastDiagnostics = res.partialData,
                        errorMessage = formatFailure(res)
                    )
                }
                is BridgeResult.ApprovalRequired -> Unit
            }
            refreshAll()
        }
    }

    fun beginBiometricPrompt() {
        _uiState.update { it.copy(isAwaitingBiometric = true) }
    }

    fun cancelBiometricPrompt(reason: String? = null) {
        _uiState.update {
            it.copy(
                isAwaitingBiometric = false,
                errorMessage = reason?.let { msg -> sanitizeFeedbackMessage(msg) } ?: it.errorMessage
            )
        }
    }

    /**
     * MUST only be called after BiometricPrompt authentication succeeds.
     */
    fun confirmActiveChallengeAfterBiometric(
        note: String = "biometric-confirmed",
        unlockPassphraseProvider: (() -> String)? = null
    ) {
        _uiState.update { it.copy(isAwaitingBiometric = false) }
        val challenge = _uiState.value.activeChallenge ?: return
        launchTracked {
            if (!unlockVaultIfNeeded(unlockPassphraseProvider)) {
                return@launchTracked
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
                    it.copy(errorMessage = formatFailure(approveRes))
                }
                is BridgeResult.ApprovalRequired -> Unit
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
        _uiState.update { it.copy(isAwaitingBiometric = false) }
        launchTracked {
            if (!unlockVaultIfNeeded(unlockPassphraseProvider)) {
                return@launchTracked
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
                    it.copy(errorMessage = formatFailure(res))
                }
                is BridgeResult.ApprovalRequired -> Unit
            }
        }
    }

    /**
     * MUST only be called after BiometricPrompt authentication succeeds.
     */
    fun denyPendingItemAfterBiometric(approvalId: String, note: String = "biometric-denied") {
        _uiState.update { it.copy(isAwaitingBiometric = false) }
        launchTracked {
            val res = withContext(ioDispatcher) { repository.denyRequest(approvalId, note) }
            when (res) {
                is BridgeResult.Success -> {
                    _uiState.update {
                        it.copy(bannerMessage = "Denied ${res.data.approvalId}")
                    }
                    refreshAll()
                }
                is BridgeResult.Failure -> _uiState.update {
                    it.copy(errorMessage = formatFailure(res))
                }
                is BridgeResult.ApprovalRequired -> Unit
            }
        }
    }

    fun clearFeedback() {
        _uiState.update { it.copy(bannerMessage = null, errorMessage = null) }
    }

    private fun launchTracked(block: suspend () -> Unit) {
        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    activeOperations = it.activeOperations + 1,
                    errorMessage = null,
                    bannerMessage = null
                )
            }
            try {
                block()
            } finally {
                _uiState.update {
                    it.copy(activeOperations = (it.activeOperations - 1).coerceAtLeast(0))
                }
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
                it.copy(errorMessage = sanitizeFeedbackMessage(unlockErr.message, "Failed to unlock vault"))
            }
            return false
        }
        return true
    }

    private fun <T> executeGatedWrite(
        description: String,
        call: (approvalId: String) -> BridgeResult<T>,
        onSuccessMsg: (T) -> String
    ) {
        launchTracked {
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
                    it.copy(errorMessage = formatFailure(res))
                }
            }
        }
    }

    private fun firstError(vararg results: BridgeResult<*>): String? {
        for (r in results) {
            if (r is BridgeResult.Failure) {
                return formatFailure(r)
            }
        }
        return null
    }

    private fun formatFailure(failure: BridgeResult.Failure<*>): String {
        val cleanMsg = sanitizeFeedbackMessage(failure.message)
        return "${failure.code}: $cleanMsg"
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
