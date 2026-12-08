package com.amiraq1.proxybridge

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.LayoutDirection
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.viewmodel.compose.viewModel
import com.amiraq1.proxybridge.bridge.GomobileBridgeGateway
import com.amiraq1.proxybridge.data.ProxyBridgeRepository
import com.amiraq1.proxybridge.security.BiometricGate
import com.amiraq1.proxybridge.security.VaultKeyManager
import com.amiraq1.proxybridge.ui.PendingChallengeOperation
import com.amiraq1.proxybridge.ui.ProxyBridgeViewModel
import com.amiraq1.proxybridge.ui.components.LoadingBar
import com.amiraq1.proxybridge.ui.screens.ApprovalsScreen
import com.amiraq1.proxybridge.ui.screens.DashboardScreen
import com.amiraq1.proxybridge.ui.screens.DiagnosticsScreen
import com.amiraq1.proxybridge.ui.screens.ProvidersScreen
import com.amiraq1.proxybridge.ui.screens.ProxiesScreen
import com.amiraq1.proxybridge.ui.theme.Dimens
import com.amiraq1.proxybridge.ui.theme.ProxyBridgeTheme
import java.io.File

private enum class NavDestination(val label: String, val icon: ImageVector) {
    Dashboard("Dashboard", Icons.Filled.Home),
    Providers("Providers", Icons.Filled.Public),
    Proxies("Proxies", Icons.Filled.Hub),
    Diagnostics("Diagnostics", Icons.Filled.Speed),
    Approvals("Approvals", Icons.Filled.VerifiedUser)
}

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

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ProxyBridgeApp(
    activity: FragmentActivity,
    vaultKeyManager: VaultKeyManager,
    viewModel: ProxyBridgeViewModel
) {
    val state by viewModel.uiState.collectAsState()
    var currentTab by remember { mutableStateOf(NavDestination.Dashboard) }
    var biometricError by remember { mutableStateOf<String?>(null) }
    val snackbarHostState = remember { SnackbarHostState() }

    LaunchedEffect(state.bannerMessage, state.errorMessage, biometricError) {
        val msg = biometricError ?: state.errorMessage ?: state.bannerMessage
        if (msg != null) {
            snackbarHostState.showSnackbar(msg)
            biometricError = null
            viewModel.clearFeedback()
        }
    }

    val pendingCount = state.status?.pendingApprovals ?: state.approvals.count { it.status == "pending" }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("ProxyBridge") }
            )
        },
        snackbarHost = { SnackbarHost(snackbarHostState) },
        bottomBar = {
            NavigationBar {
                NavDestination.entries.forEach { dest ->
                    NavigationBarItem(
                        selected = currentTab == dest,
                        onClick = { currentTab = dest },
                        icon = {
                            if (dest == NavDestination.Approvals && pendingCount > 0) {
                                BadgedBox(badge = { Badge { Text(pendingCount.toString()) } }) {
                                    Icon(dest.icon, contentDescription = dest.label)
                                }
                            } else {
                                Icon(dest.icon, contentDescription = dest.label)
                            }
                        },
                        label = { Text(dest.label) }
                    )
                }
            }
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
        ) {
            LoadingBar(visible = state.isBusy)

            when (currentTab) {
                NavDestination.Dashboard -> DashboardScreen(
                    state = state,
                    onUnlockVault = {
                        BiometricGate.authenticate(
                            activity = activity,
                            title = "Unlock ProxyBridge Vault",
                            subtitle = "Confirm device biometric or screen lock to unwrap SecretStore master key",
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
                            title = "Approve Operation",
                            subtitle = "Confirm $approvalId via biometrics or device credential",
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
                            title = "Reject Operation",
                            subtitle = "Confirm rejection of $approvalId",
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

    state.activeChallenge?.let { challenge ->
        PendingChallengeDialog(
            challenge = challenge,
            onConfirmBiometric = {
                BiometricGate.authenticate(
                    activity = activity,
                    title = "Confirm ${challenge.approval.action}",
                    subtitle = "Scope: ${challenge.approval.scope} • params_hash: ${challenge.approval.paramsHash.take(16)}...",
                    onAuthenticated = {
                        viewModel.confirmActiveChallengeAfterBiometric(
                            unlockPassphraseProvider = { vaultKeyManager.getOrCreatePassphrase() }
                        )
                    },
                    onRejected = { msg -> biometricError = msg }
                )
            },
            onDefer = { viewModel.dismissActiveChallenge() }
        )
    }
}

@Composable
private fun PendingChallengeDialog(
    challenge: PendingChallengeOperation,
    onConfirmBiometric: () -> Unit,
    onDefer: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDefer,
        title = { Text("Biometric Approval Required") },
        text = {
            Column {
                Text(challenge.description, style = MaterialTheme.typography.bodyMedium)
                Text(
                    text = "action: ${challenge.approval.action} (${challenge.approval.scope})",
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(top = Dimens.Space1)
                )
                Text(
                    text = "params_hash: ${challenge.approval.paramsHash}",
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace
                )
                Text(
                    text = "expires_at: ${challenge.approval.expiresAt}",
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace
                )
            }
        },
        confirmButton = {
            Button(onClick = onConfirmBiometric) {
                Text("Confirm with Biometrics")
            }
        },
        dismissButton = {
            TextButton(onClick = onDefer) {
                Text("Defer to Approvals")
            }
        }
    )
}
