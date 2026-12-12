package com.amiraq1.proxybridge

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.width
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.printToString
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.amiraq1.proxybridge.model.ApprovalSummary
import com.amiraq1.proxybridge.model.ProviderSummary
import com.amiraq1.proxybridge.model.ProxySummary
import com.amiraq1.proxybridge.model.ProxyTestResult
import com.amiraq1.proxybridge.model.StatusSummary
import com.amiraq1.proxybridge.ui.NavDestination
import com.amiraq1.proxybridge.ui.ProxyBridgeShell
import com.amiraq1.proxybridge.ui.ProxyBridgeUiState
import com.amiraq1.proxybridge.ui.components.HandleText
import com.amiraq1.proxybridge.ui.screens.ApprovalsScreen
import com.amiraq1.proxybridge.ui.screens.DashboardScreen
import com.amiraq1.proxybridge.ui.screens.DiagnosticsScreen
import com.amiraq1.proxybridge.ui.screens.ProvidersScreen
import com.amiraq1.proxybridge.ui.screens.ProxiesScreen
import com.amiraq1.proxybridge.ui.theme.LightColorSchemeFallback
import com.amiraq1.proxybridge.ui.theme.ProxyBridgeTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config

@RunWith(AndroidJUnit4::class)
@Config(sdk = [35], qualifiers = "en-rUS-w360dp-h800dp")
class OperatorUiComposeTest {

    @get:Rule
    val composeTestRule = createComposeRule()

    @Test
    fun disablesDynamicColorAndSeparatesInlineErrorsFromSuccessChannel() {
        var resolvedPrimary: Color? = null
        var dismissed = false
        val status = StatusSummary(
            dbPath = "/db",
            vaultPath = "/vault",
            vaultInitialized = true,
            vaultUnlocked = false,
            activeProfile = "default",
            providerCount = 1,
            proxyCount = 2,
            pendingApprovals = 1,
            pendingJournal = 0
        )

        composeTestRule.setContent {
            // Even when dynamicColor = true is passed on API 35, fixed Operator palette applies.
            ProxyBridgeTheme(darkTheme = false, dynamicColor = true) {
                resolvedPrimary = MaterialTheme.colorScheme.primary
                ProxyBridgeShell(
                    state = ProxyBridgeUiState(
                        hasLoadedInitial = true,
                        errorMessage = "VAULT_LOCKED: Unlock vault first",
                        status = status
                    ),
                    currentTab = NavDestination.Dashboard,
                    onSelectTab = {},
                    onRefresh = {},
                    externalFeedback = null,
                    onFeedbackConsumed = { dismissed = true },
                    onConfirmActiveChallenge = {},
                    onDeferActiveChallenge = {}
                ) {
                    DashboardScreen(
                        state = ProxyBridgeUiState(
                            hasLoadedInitial = true,
                            status = status
                        ),
                        onUnlockVault = {},
                        onLockVault = {},
                        onVerifyAudit = {},
                        onNavigateToApprovals = {}
                    )
                }
            }
        }

        assertEquals(LightColorSchemeFallback.primary, resolvedPrimary)
        composeTestRule.onNodeWithText("VAULT_LOCKED: Unlock vault first").assertIsDisplayed()
        composeTestRule.onNodeWithText("Locked — unlock to manage providers").performScrollTo().assertIsDisplayed()
        composeTestRule.onNodeWithText("Journal").performScrollTo().assertIsDisplayed()
        composeTestRule.onNodeWithContentDescription("Dismiss error").performClick()
        assertTrue(dismissed)
    }

    @Test
    fun diagnosticsDropdownScalesPastThreeProxiesAndSelectsFifth() {
        val fiveProxies = (1..5).map { idx ->
            ProxySummary(
                proxyId = "px_0195a8f29b41000$idx",
                providerId = "prv_1",
                track = "hosted_proxy",
                correlationTag = "pb_$idx",
                protocol = "https",
                label = "Node-$idx",
                status = "active"
            )
        }
        var ranProxyId = ""
        composeTestRule.setContent {
            ProxyBridgeTheme(darkTheme = false) {
                Box(modifier = Modifier.width(360.dp)) {
                    DiagnosticsScreen(
                        state = ProxyBridgeUiState(
                            hasLoadedInitial = true,
                            proxies = fiveProxies
                        ),
                        onRunDiagnostics = { id, _, _ -> ranProxyId = id }
                    )
                }
            }
        }

        composeTestRule.onNodeWithText("Proxy").performClick()
        try {
            composeTestRule.onNodeWithText("Proxy target (5 available)").assertIsDisplayed()
            composeTestRule.onNodeWithTag("diag_proxy_picker").performClick()
            composeTestRule.onNodeWithText("Node-5 (HTTPS • px_0195a…0005)").performScrollTo().performClick()
            composeTestRule.onNodeWithText("Run Proxy Check").performScrollTo().performClick()
        } catch (e: AssertionError) {
            throw AssertionError(
                "${e.message}\n--- SEMANTICS TREE ---\n${composeTestRule.onRoot(useUnmergedTree = true).printToString()}",
                e
            )
        }
        assertEquals("px_0195a8f29b410005", ranProxyId)
    }

    @Test
    fun handleTextMiddleTruncatesAndRevealsFullHandleInDetailsDialog() {
        val fullId = "px_0195a8f29b417d9c8e123a4f"
        composeTestRule.setContent {
            ProxyBridgeTheme {
                Box(modifier = Modifier.width(360.dp)) {
                    HandleText(label = "proxy_id", value = fullId)
                }
            }
        }
        composeTestRule.onNodeWithText("px_0195a…3a4f", useUnmergedTree = true).assertIsDisplayed()
        composeTestRule.onNodeWithText("px_0195a…3a4f", useUnmergedTree = true).performClick()
        composeTestRule.onNodeWithText(fullId).assertIsDisplayed()
        composeTestRule.onNodeWithText("Copy handle").assertIsDisplayed()
    }

    @Test
    fun providersExpandsOverflowCapabilityChipsAtLargeFontScale() {
        composeTestRule.setContent {
            ProxyBridgeTheme {
                val baseDensity = LocalDensity.current
                CompositionLocalProvider(
                    LocalDensity provides Density(density = baseDensity.density, fontScale = 1.3f)
                ) {
                    Box(modifier = Modifier.width(360.dp)) {
                        ProvidersScreen(
                            state = ProxyBridgeUiState(
                                hasLoadedInitial = true,
                                providers = listOf(
                                    ProviderSummary(
                                        id = "prv_ur",
                                        kind = "urnetwork",
                                        displayName = "Primary",
                                        status = "active",
                                        capabilities = mapOf(
                                            "hosted_proxy.protocol.https" to true,
                                            "hosted_proxy.protocol.socks5" to true,
                                            "hosted_proxy.create" to true,
                                            "hosted_proxy.delete" to true,
                                            "reconcile.correlation_tag" to true
                                        )
                                    )
                                )
                            ),
                            onAddURnetwork = { _, _ -> },
                            onAddLocalProvider = { _, _ -> }
                        )
                    }
                }
            }
        }
        composeTestRule.onNodeWithText("+2", useUnmergedTree = true).performClick()
        composeTestRule.onNodeWithText("Correlation Tag", useUnmergedTree = true).assertIsDisplayed()
    }

    @Test
    fun approvalsRendersHumanActionAndWrapsButtonsAtLargeFontScale() {
        var approvedId = ""
        composeTestRule.setContent {
            ProxyBridgeTheme {
                val baseDensity = LocalDensity.current
                CompositionLocalProvider(
                    LocalDensity provides Density(density = baseDensity.density, fontScale = 1.3f)
                ) {
                    Box(modifier = Modifier.width(360.dp)) {
                        ApprovalsScreen(
                            state = ProxyBridgeUiState(
                                hasLoadedInitial = true,
                                approvals = listOf(
                                    ApprovalSummary(
                                        approvalId = "apr_dest_1",
                                        action = "proxy.delete",
                                        scope = "destructive",
                                        targetRef = "px_1",
                                        paramsHash = "0123456789abcdef0123456789abcdef",
                                        requestedBy = "mcp:agent",
                                        status = "pending",
                                        createdAt = "2026-12-08T10:00:00Z",
                                        expiresAt = "2026-12-08T10:15:00Z"
                                    )
                                )
                            ),
                            onApproveWithBiometrics = { approvedId = it },
                            onRejectWithBiometrics = {}
                        )
                    }
                }
            }
        }
        composeTestRule.onNodeWithText("Delete proxy").assertIsDisplayed()
        composeTestRule.onNodeWithText("Destructive").assertIsDisplayed()
        composeTestRule.onNodeWithText("Approve").assertIsDisplayed()
        composeTestRule.onNodeWithText("Reject").assertIsDisplayed()
        composeTestRule.onNodeWithText("Approve").performClick()
        assertEquals("apr_dest_1", approvedId)
    }

    @Test
    fun proxiesShowsPerProxyTestStatusAndMovesDeleteToOverflowMenu() {
        var deletedId = ""
        composeTestRule.setContent {
            ProxyBridgeTheme(darkTheme = false) {
                Box(modifier = Modifier.width(360.dp)) {
                    ProxiesScreen(
                        state = ProxyBridgeUiState(
                            hasLoadedInitial = true,
                            proxies = listOf(
                                ProxySummary(
                                    proxyId = "px_tested",
                                    providerId = "prv_ur",
                                    track = "hosted_proxy",
                                    correlationTag = "pb_1",
                                    protocol = "https",
                                    label = "Tested Node",
                                    status = "active"
                                ),
                                ProxySummary(
                                    proxyId = "px_untested",
                                    providerId = "prv_ur",
                                    track = "hosted_proxy",
                                    correlationTag = "pb_2",
                                    protocol = "socks5",
                                    label = "Untested Node",
                                    status = "active"
                                )
                            ),
                            proxyTestResults = mapOf(
                                "px_tested" to ProxyTestResult(
                                    proxyId = "px_tested",
                                    protocol = "https",
                                    reachable = true,
                                    latencyMs = 37,
                                    exitIp = "198.51.100.12"
                                )
                            )
                        ),
                        onCreateHTTPSProxy = { _, _, _, _ -> },
                        onImportStandardProxy = { _, _, _ -> },
                        onImportWireGuardProfile = { _, _, _ -> },
                        onTestProxy = {},
                        onDeleteProxy = { deletedId = it }
                    )
                }
            }
        }

        composeTestRule.onNodeWithText("Reachable").assertIsDisplayed()
        composeTestRule.onNodeWithText("Not tested yet").assertIsDisplayed()
        composeTestRule.onNodeWithContentDescription("More actions for Tested Node").performClick()
        composeTestRule.onNodeWithText("Delete").performClick()
        composeTestRule.onNodeWithText("Delete Proxy").assertIsDisplayed()
        composeTestRule.onNodeWithText("Request Delete").performClick()
        assertEquals("px_tested", deletedId)
    }

    @Test
    fun dashboardErrorShowsRetryActionAndTriggersCallback() {
        var retried = false
        composeTestRule.setContent {
            ProxyBridgeTheme(darkTheme = true) {
                DashboardScreen(
                    state = ProxyBridgeUiState(
                        hasLoadedInitial = true,
                        errorMessage = "Vault open failed"
                    ),
                    onUnlockVault = {},
                    onLockVault = {},
                    onVerifyAudit = {},
                    onNavigateToApprovals = {},
                    onRetry = { retried = true }
                )
            }
        }
        composeTestRule.onNodeWithText("Vault open failed").assertIsDisplayed()
        composeTestRule.onNodeWithText("Retry").performClick()
        assertTrue(retried)
    }

    @Test
    fun proxiesTestingOneProxyLeavesOtherProxiesInteractiveInDarkSmallScreen() {
        var testedId = ""
        composeTestRule.setContent {
            ProxyBridgeTheme(darkTheme = true) {
                val baseDensity = LocalDensity.current
                CompositionLocalProvider(
                    LocalDensity provides Density(density = baseDensity.density, fontScale = 1.3f)
                ) {
                    Box(modifier = Modifier.width(320.dp)) {
                        ProxiesScreen(
                            state = ProxyBridgeUiState(
                                hasLoadedInitial = true,
                                testingProxyIds = setOf("px_busy"),
                                proxies = listOf(
                                    ProxySummary(
                                        proxyId = "px_busy",
                                        providerId = "prv_ur",
                                        track = "hosted_proxy",
                                        correlationTag = "pb_1",
                                        protocol = "https",
                                        label = "Busy Node",
                                        status = "active"
                                    ),
                                    ProxySummary(
                                        proxyId = "px_idle",
                                        providerId = "prv_ur",
                                        track = "hosted_proxy",
                                        correlationTag = "pb_2",
                                        protocol = "socks5",
                                        label = "Idle Node",
                                        status = "active"
                                    )
                                )
                            ),
                            onCreateHTTPSProxy = { _, _, _, _ -> },
                            onImportStandardProxy = { _, _, _ -> },
                            onImportWireGuardProfile = { _, _, _ -> },
                            onTestProxy = { testedId = it },
                            onDeleteProxy = {}
                        )
                    }
                }
            }
        }

        // One card is testing (status chip + disabled button), the other remains enabled & clickable.
        composeTestRule.onAllNodesWithText("Testing…", useUnmergedTree = true).assertCountEquals(2)
        composeTestRule.onNodeWithText("Test").assertIsEnabled().performClick()
        assertEquals("px_idle", testedId)
    }
}
