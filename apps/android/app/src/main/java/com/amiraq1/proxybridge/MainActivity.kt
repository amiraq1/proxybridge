package com.amiraq1.proxybridge

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.LayoutDirection
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.viewmodel.compose.viewModel
import com.amiraq1.proxybridge.bridge.GomobileBridgeGateway
import com.amiraq1.proxybridge.data.ProxyBridgeRepository
import com.amiraq1.proxybridge.security.BiometricGate
import com.amiraq1.proxybridge.security.VaultKeyManager
import com.amiraq1.proxybridge.ui.NavDestination
import com.amiraq1.proxybridge.ui.ProxyBridgeShell
import com.amiraq1.proxybridge.ui.ProxyBridgeViewModel
import com.amiraq1.proxybridge.ui.screens.ApprovalsScreen
import com.amiraq1.proxybridge.ui.screens.DashboardScreen
import com.amiraq1.proxybridge.ui.screens.DiagnosticsScreen
import com.amiraq1.proxybridge.ui.screens.ProvidersScreen
import com.amiraq1.proxybridge.ui.screens.ProxiesScreen
import com.amiraq1.proxybridge.ui.theme.ProxyBridgeTheme
import com.amiraq1.proxybridge.ui.truncateParamsHash
import java.io.File

class MainActivity : FragmentActivity() {

    private lateinit var vaultKeyManager: VaultKeyManager
    private lateinit var repository: ProxyBridgeRepository

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )

        val stateDir = File(filesDir, "proxybridge").apply { mkdirs() }
        val dbPath = File(stateDir, "proxybridge.db").absolutePath
        val vaultPath = File(stateDir, "vault.enc").absolutePath

        vaultKeyManager = VaultKeyManager.create(applicationContext)
        val gateway = GomobileBridgeGateway.open(dbPath, vaultPath, "")
        repository = ProxyBridgeRepository(gateway)

        setContent {
            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                ProxyBridgeTheme {
                    val vm: ProxyBridgeViewModel = viewModel(
                        factory = ProxyBridgeViewModel.Factory(repository)
                    )
                    ProxyBridgeApp(
                        activity = this@MainActivity,
                        vaultKeyManager = vaultKeyManager,
                        viewModel = vm
                    )
                }
            }
        }
    }
}

@Composable
private fun ProxyBridgeApp(
    activity: FragmentActivity,
    vaultKeyManager: VaultKeyManager,
    viewModel: ProxyBridgeViewModel
) {
    val state by viewModel.uiState.collectAsState()
    var currentTab by rememberSaveable { mutableStateOf(NavDestination.Dashboard) }
    var biometricError by remember { mutableStateOf<String?>(null) }

    ProxyBridgeShell(
        state = state,
        currentTab = currentTab,
        onSelectTab = { currentTab = it },
        onRefresh = { viewModel.refreshAll() },
        externalFeedback = biometricError,
        onFeedbackConsumed = {
            biometricError = null
            viewModel.clearFeedback()
        },
        onConfirmActiveChallenge = {
            val challenge = state.activeChallenge ?: return@ProxyBridgeShell
            val truncHash = truncateParamsHash(challenge.approval.paramsHash)
            BiometricGate.authenticate(
                activity = activity,
                title = activity.getString(R.string.bio_confirm_action_title, challenge.approval.action),
                subtitle = activity.getString(
                    R.string.bio_confirm_action_subtitle,
                    challenge.approval.scope,
                    truncHash
                ),
                onAuthenticated = {
                    viewModel.confirmActiveChallengeAfterBiometric(
                        unlockPassphraseProvider = { vaultKeyManager.getOrCreatePassphrase() }
                    )
                },
                onRejected = { msg -> biometricError = msg }
            )
        },
        onDeferActiveChallenge = { viewModel.dismissActiveChallenge() }
    ) { activeTab ->
        when (activeTab) {
            NavDestination.Dashboard -> DashboardScreen(
                state = state,
                onUnlockVault = {
                    BiometricGate.authenticate(
                        activity = activity,
                        title = activity.getString(R.string.bio_unlock_title),
                        subtitle = activity.getString(R.string.bio_unlock_subtitle),
                        onAuthenticated = {
                            viewModel.unlockVault { vaultKeyManager.getOrCreatePassphrase() }
                        },
                        onRejected = { msg -> biometricError = msg }
                    )
                },
                onLockVault = { viewModel.lockVault() },
                onVerifyAudit = { viewModel.verifyAudit() },
                onRefresh = { viewModel.refreshAll() },
                onNavigateToApprovals = { currentTab = NavDestination.Approvals }
            )

            NavDestination.Providers -> ProvidersScreen(
                providers = state.providers,
                isBusy = state.isBusy,
                onAddURnetwork = { name, token -> viewModel.addURnetworkProvider(name, token) },
                onAddLocalProvider = { kind, name -> viewModel.addLocalProvider(kind, name) }
            )

            NavDestination.Proxies -> ProxiesScreen(
                providers = state.providers,
                proxies = state.proxies,
                lastTestResult = state.lastProxyTest,
                isBusy = state.isBusy,
                onCreateHTTPSProxy = { pId, label, loc, unique ->
                    viewModel.createHTTPSProxy(pId, label, loc, unique)
                },
                onImportStandardProxy = { pId, label, url ->
                    viewModel.importStandardProxy(pId, label, url)
                },
                onImportWireGuardProfile = { pId, label, conf ->
                    viewModel.importWireGuardProfile(pId, label, conf)
                },
                onTestProxy = { pxId -> viewModel.testProxy(pxId) },
                onDeleteProxy = { pxId -> viewModel.deleteProxy(pxId) }
            )

            NavDestination.Diagnostics -> DiagnosticsScreen(
                proxies = state.proxies,
                lastReport = state.lastDiagnostics,
                history = state.diagnosticsHistory,
                isBusy = state.isBusy,
                onRunDiagnostics = { pxId, samples, compareDirect ->
                    viewModel.runDiagnostics(pxId, samples, compareDirect)
                }
            )

            NavDestination.Approvals -> ApprovalsScreen(
                approvals = state.approvals,
                isBusy = state.isBusy,
                onApproveWithBiometrics = { approvalId ->
                    BiometricGate.authenticate(
                        activity = activity,
                        title = activity.getString(R.string.bio_approve_title),
                        subtitle = activity.getString(R.string.bio_approve_subtitle, approvalId),
                        onAuthenticated = {
                            viewModel.approvePendingItemAfterBiometric(
                                approvalId = approvalId,
                                unlockPassphraseProvider = { vaultKeyManager.getOrCreatePassphrase() }
                            )
                        },
                        onRejected = { msg -> biometricError = msg }
                    )
                },
                onRejectWithBiometrics = { approvalId ->
                    BiometricGate.authenticate(
                        activity = activity,
                        title = activity.getString(R.string.bio_reject_title),
                        subtitle = activity.getString(R.string.bio_reject_subtitle, approvalId),
                        onAuthenticated = {
                            viewModel.denyPendingItemAfterBiometric(approvalId)
                        },
                        onRejected = { msg -> biometricError = msg }
                    )
                }
            )
        }
    }
}
