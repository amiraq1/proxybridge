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
    val isInitializing: Boolean = false,
    val isRefreshing: Boolean = false,
    val isAwaitingBiometric: Boolean = false,
    val isRunningDiagnostics: Boolean = false,
    val hasLoadedInitial: Boolean = false,
    val status: StatusSummary? = null,
    val providers: List<ProviderSummary> = emptyList(),
    val proxies: List<ProxySummary> = emptyList(),
    val approvals: List<ApprovalSummary> = emptyList(),
    val selectedProxyId: String? = null,
    val testingProxyIds: Set<String> = emptySet(),
    val proxyTestResults: Map<String, ProxyTestResult> = emptyMap(),
    val lastProxyTest: ProxyTestResult? = null,
    val lastDiagnostics: DiagnosticsReport? = null,
    val diagnosticsHistory: List<DiagnosticsHistoryItem> = emptyList(),
    val auditVerify: AuditVerifyResult? = null,
    val activeChallenge: PendingChallengeOperation? = null,
    val bannerMessage: String? = null,
    val errorMessage: String? = null
) {
    val isBusy: Boolean get() = activeOperations > 0 || isRefreshing || isAwaitingBiometric || isInitializing
}

class ProxyBridgeViewModel private constructor(
    initialRepository: ProxyBridgeRepository?,
    private val repositoryProvider: (suspend () -> ProxyBridgeRepository)?,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO
) : ViewModel() {

    constructor(
        repository: ProxyBridgeRepository,
        ioDispatcher: CoroutineDispatcher = Dispatchers.IO
    ) : this(
        initialRepository = repository,
        repositoryProvider = null,
        ioDispatcher = ioDispatcher
    )

    constructor(
        ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
        repositoryProvider: suspend () -> ProxyBridgeRepository
    ) : this(
        initialRepository = null,
        repositoryProvider = repositoryProvider,
        ioDispatcher = ioDispatcher
    )

    @Volatile
    private var repository: ProxyBridgeRepository? = initialRepository
    private val inFlightOps = mutableSetOf<String>()

    private val _uiState = MutableStateFlow(
        ProxyBridgeUiState(isInitializing = initialRepository == null)
    )
    val uiState: StateFlow<ProxyBridgeUiState> = _uiState.asStateFlow()

    init {
        if (initialRepository != null) {
            refreshAll()
        } else {
            initializeAndLoad()
        }
    }

    private fun initializeAndLoad() {
        val provider = repositoryProvider ?: return
        if (!inFlightOps.add("init")) return
        viewModelScope.launch {
            _uiState.update { it.copy(isInitializing = true, errorMessage = null) }
            try {
                val result = withContext(ioDispatcher) {
                    runCatching { provider() }
                }
                result.onSuccess { repo ->
                    repository = repo
                    _uiState.update { it.copy(isInitializing = false) }
                    inFlightOps.remove("init")
                    refreshAll()
                }.onFailure { err ->
                    _uiState.update {
                        it.copy(
                            isInitializing = false,
                            hasLoadedInitial = true,
                            errorMessage = sanitizeFeedbackMessage(err.message, "Failed to initialize local vault")
                        )
                    }
                }
            } finally {
                inFlightOps.remove("init")
            }
        }
    }

    fun selectProxy(proxyId: String?) {
        _uiState.update { it.copy(selectedProxyId = proxyId) }
    }

    fun refreshAll() {
        val repo = repository
        if (repo == null) {
            if (repositoryProvider != null) {
                initializeAndLoad()
            }
            return
        }
        if (!inFlightOps.add("refresh")) return
        viewModelScope.launch {
            _uiState.update { it.copy(isRefreshing = true, errorMessage = null) }
            try {
                val bundle = withContext(ioDispatcher) {
                    RefreshBundle(
                        status = repo.getStatus(),
                        providers = repo.listProviders(),
                        proxies = repo.listProxies(),
                        approvals = repo.listApprovals(""),
                        history = repo.diagnosticsHistory("", 20L)
                    )
                }
                _uiState.update { cur ->
                    val updatedProxies = (bundle.proxies as? BridgeResult.Success)?.data ?: cur.proxies
                    val activeSelected = cur.selectedProxyId?.takeIf { sel ->
                        updatedProxies.any { it.proxyId == sel && it.status != "deleted" }
                    }
                    cur.copy(
                        status = (bundle.status as? BridgeResult.Success)?.data ?: cur.status,
                        providers = (bundle.providers as? BridgeResult.Success)?.data ?: cur.providers,
                        proxies = updatedProxies,
                        selectedProxyId = activeSelected,
                        approvals = (bundle.approvals as? BridgeResult.Success)?.data ?: cur.approvals,
                        diagnosticsHistory = (bundle.history as? BridgeResult.Success)?.data ?: cur.diagnosticsHistory,
                        errorMessage = firstError(bundle.status, bundle.providers, bundle.proxies, bundle.approvals)
                    )
                }
            } finally {
                inFlightOps.remove("refresh")
                _uiState.update { it.copy(isRefreshing = false, hasLoadedInitial = true) }
            }
        }
    }

    fun unlockVault(passphraseProvider: () -> String) {
        val repo = repository ?: return
        _uiState.update { it.copy(isAwaitingBiometric = false) }
        launchTracked(opKey = "unlock") {
            val err = withContext(ioDispatcher) {
                runCatching { repo.unlock(passphraseProvider()) }.exceptionOrNull()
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
        val repo = repository ?: return
        launchTracked(opKey = "lock") {
            withContext(ioDispatcher) { runCatching { repo.lock() } }
            _uiState.update { it.copy(bannerMessage = "Vault locked") }
            refreshAll()
        }
    }

    fun verifyAudit() {
        val repo = repository ?: return
        launchTracked(opKey = "verify_audit") {
            val res = withContext(ioDispatcher) { repo.verifyAudit() }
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
        val repo = repository ?: return
        executeGatedWrite(
            opKey = "add_ur:$displayName",
            description = "Register URnetwork provider '$displayName'",
            call = { approvalId -> repo.addURnetworkProvider(displayName, token, approvalId) },
            onSuccessMsg = { p -> "Added URnetwork provider ${p.displayName}" }
        )
    }

    fun addLocalProvider(kind: String, displayName: String) {
        val repo = repository ?: return
        executeGatedWrite(
            opKey = "add_local:$kind:$displayName",
            description = "Register local $kind provider '$displayName'",
            call = { approvalId -> repo.addLocalProvider(kind, displayName, approvalId) },
            onSuccessMsg = { p -> "Added $kind provider ${p.displayName}" }
        )
    }

    fun createHTTPSProxy(providerId: String, label: String, locationCode: String, uniqueExit: Boolean) {
        val repo = repository ?: return
        executeGatedWrite(
            opKey = "create_https:$providerId:$label",
            description = "Provision HTTPS proxy '$label' on $providerId",
            call = { approvalId ->
                repo.createHTTPSProxy(providerId, label, locationCode, approvalId, uniqueExit)
            },
            onSuccessMsg = { px -> "Created HTTPS proxy ${px.proxyId}" }
        )
    }

    fun importStandardProxy(providerId: String, label: String, proxyUrl: String) {
        val repo = repository ?: return
        executeGatedWrite(
            opKey = "import_std:$providerId:$label",
            description = "Import standard proxy '$label' into SecretVault",
            call = { approvalId ->
                repo.importStandardProxy(providerId, label, proxyUrl, approvalId)
            },
            onSuccessMsg = { px -> "Imported proxy ${px.proxyId}" }
        )
    }

    fun importWireGuardProfile(providerId: String, label: String, confText: String) {
        val repo = repository ?: return
        executeGatedWrite(
            opKey = "import_wg:$providerId:$label",
            description = "Import WireGuard profile '$label' with isolated keys",
            call = { approvalId ->
                repo.importWireGuardProfile(providerId, label, confText, approvalId)
            },
            onSuccessMsg = { px -> "Imported WireGuard profile ${px.proxyId}" }
        )
    }

    fun testProxy(proxyId: String) {
        val repo = repository ?: return
        launchTracked(opKey = "test:$proxyId") {
            _uiState.update { it.copy(testingProxyIds = it.testingProxyIds + proxyId) }
            try {
                val res = withContext(ioDispatcher) { repo.testProxy(proxyId) }
                when (res) {
                    is BridgeResult.Success -> _uiState.update { cur ->
                        cur.copy(
                            lastProxyTest = res.data,
                            proxyTestResults = cur.proxyTestResults + (proxyId to res.data),
                            bannerMessage = "Proxy ${res.data.proxyId}: reachable=${res.data.reachable} (${res.data.latencyMs} ms)"
                        )
                    }
                    is BridgeResult.Failure -> _uiState.update { cur ->
                        val partial = res.partialData
                        cur.copy(
                            lastProxyTest = partial ?: cur.lastProxyTest,
                            proxyTestResults = if (partial != null) {
                                cur.proxyTestResults + (proxyId to partial)
                            } else {
                                cur.proxyTestResults + (proxyId to ProxyTestResult(
                                    proxyId = proxyId,
                                    protocol = cur.proxies.firstOrNull { it.proxyId == proxyId }?.protocol.orEmpty(),
                                    reachable = false,
                                    latencyMs = 0L
                                ))
                            },
                            errorMessage = formatFailure(res)
                        )
                    }
                    is BridgeResult.ApprovalRequired -> Unit
                }
                refreshAll()
            } finally {
                _uiState.update { it.copy(testingProxyIds = it.testingProxyIds - proxyId) }
            }
        }
    }

    fun deleteProxy(proxyId: String) {
        val repo = repository ?: return
        executeGatedWrite(
            opKey = "delete:$proxyId",
            description = "Delete proxy $proxyId (destructive)",
            call = { approvalId -> repo.deleteProxy(proxyId, approvalId) },
            onSuccessMsg = { "Deleted proxy $proxyId" }
        )
    }

    fun runDiagnostics(proxyId: String, samples: Long, compareDirect: Boolean) {
        val repo = repository ?: return
        launchTracked(opKey = "diag") {
            _uiState.update { it.copy(isRunningDiagnostics = true) }
            try {
                val res = withContext(ioDispatcher) {
                    repo.runDiagnostics(proxyId = proxyId, samples = samples, compareDirect = compareDirect)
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
            } finally {
                _uiState.update { it.copy(isRunningDiagnostics = false) }
            }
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
        val repo = repository ?: return
        _uiState.update { it.copy(isAwaitingBiometric = false) }
        val challenge = _uiState.value.activeChallenge ?: return
        launchTracked(opKey = "confirm_challenge:${challenge.approval.approvalId}") {
            if (!unlockVaultIfNeeded(repo, unlockPassphraseProvider)) {
                return@launchTracked
            }
            val approveRes = withContext(ioDispatcher) {
                repo.approveRequest(challenge.approval.approvalId, note)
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
        val repo = repository ?: return
        _uiState.update { it.copy(isAwaitingBiometric = false) }
        launchTracked(opKey = "approve:$approvalId") {
            if (!unlockVaultIfNeeded(repo, unlockPassphraseProvider)) {
                return@launchTracked
            }
            val res = withContext(ioDispatcher) { repo.approveRequest(approvalId, note) }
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
        val repo = repository ?: return
        _uiState.update { it.copy(isAwaitingBiometric = false) }
        launchTracked(opKey = "deny:$approvalId") {
            val res = withContext(ioDispatcher) { repo.denyRequest(approvalId, note) }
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

    private fun launchTracked(opKey: String, block: suspend () -> Unit) {
        if (!inFlightOps.add(opKey)) return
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
                inFlightOps.remove(opKey)
                _uiState.update {
                    it.copy(activeOperations = (it.activeOperations - 1).coerceAtLeast(0))
                }
            }
        }
    }

    private suspend fun unlockVaultIfNeeded(
        repo: ProxyBridgeRepository,
        passphraseProvider: (() -> String)?
    ): Boolean {
        if (passphraseProvider == null || _uiState.value.status?.vaultUnlocked == true) {
            return true
        }
        val unlockErr = withContext(ioDispatcher) {
            runCatching { repo.unlock(passphraseProvider()) }.exceptionOrNull()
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
        opKey: String,
        description: String,
        call: (approvalId: String) -> BridgeResult<T>,
        onSuccessMsg: (T) -> String
    ) {
        launchTracked(opKey = opKey) {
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
        runCatching { repository?.close() }
    }

    class Factory(
        private val repository: ProxyBridgeRepository? = null,
        private val repositoryProvider: (suspend () -> ProxyBridgeRepository)? = null
    ) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            return when {
                repository != null -> ProxyBridgeViewModel(repository) as T
                repositoryProvider != null -> ProxyBridgeViewModel(repositoryProvider = repositoryProvider) as T
                else -> error("Either repository or repositoryProvider must be provided")
            }
        }
    }
}
