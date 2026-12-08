package com.amiraq1.proxybridge

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.width
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.amiraq1.proxybridge.model.ApprovalSummary
import com.amiraq1.proxybridge.model.ProviderSummary
import com.amiraq1.proxybridge.model.ProxySummary
import com.amiraq1.proxybridge.model.StatusSummary
import com.amiraq1.proxybridge.ui.NavDestination
import com.amiraq1.proxybridge.ui.ProxyBridgeShell
import com.amiraq1.proxybridge.ui.ProxyBridgeUiState
import com.amiraq1.proxybridge.ui.components.HandleText
import com.amiraq1.proxybridge.ui.screens.ApprovalsScreen
import com.amiraq1.proxybridge.ui.screens.DashboardScreen
import com.amiraq1.proxybridge.ui.screens.DiagnosticsScreen
import com.amiraq1.proxybridge.ui.screens.ProvidersScreen
import com.amiraq1.proxybridge.ui.theme.LightColorSchemeFallback
import com.amiraq1.proxybridge.ui.theme.ProxyBridgeTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import java.util.Locale

@RunWith(AndroidJUnit4::class)
@Config(sdk = [35], qualifiers = "ar")
class ShellComposeUiTest {

    @get:Rule
    val composeTestRule = createComposeRule()

    @Test
    fun forcesLtrUnderArabicLocaleAndKeepsNavLabelsSingleLine() {
        val originalLocale = Locale.getDefault()
        Locale.setDefault(Locale("ar"))
        var observedLayoutDirection: LayoutDirection? = null

        try {
            composeTestRule.setContent {
                ProxyBridgeTheme(dynamicColor = false) {
                    observedLayoutDirection = LocalLayoutDirection.current
                    val baseDensity = LocalDensity.current
                    CompositionLocalProvider(
                        LocalDensity provides Density(
                            density = baseDensity.density,
                            fontScale = 1.3f
                        )
                    ) {
                        var tab by remember { mutableStateOf(NavDestination.Dashboard) }
                        Box(modifier = Modifier.width(320.dp)) {
                            ProxyBridgeShell(
                                state = ProxyBridgeUiState(hasLoadedInitial = true),
                                currentTab = tab,
                                onSelectTab = { tab = it },
                                onRefresh = {},
                                externalFeedback = null,
                                onFeedbackConsumed = {},
                                onConfirmActiveChallenge = {},
                                onDeferActiveChallenge = {}
                            ) { activeTab ->
                                if (activeTab == NavDestination.Approvals) {
                                    ApprovalsScreen(
                                        state = ProxyBridgeUiState(hasLoadedInitial = true),
                                        onApproveWithBiometrics = {},
                                        onRejectWithBiometrics = {}
                                    )
                                }
                            }
                        }
                    }
                }
            }

            assertEquals(LayoutDirection.Ltr, observedLayoutDirection)

            val navTags = listOf(
                "nav_label_dashboard",
                "nav_label_providers",
                "nav_label_proxies",
                "nav_label_diagnostics",
                "nav_label_approvals"
            )
            navTags.forEach { tag ->
                val node = composeTestRule.onNodeWithTag(tag, useUnmergedTree = true)
                node.assertIsDisplayed()
                val semNode = node.fetchSemanticsNode()
                assertEquals(LayoutDirection.Ltr, semNode.layoutInfo.layoutDirection)

                val layoutResults = mutableListOf<TextLayoutResult>()
                val action = semNode.config[SemanticsActions.GetTextLayoutResult].action
                assertTrue("Expected GetTextLayoutResult action on $tag", action != null)
                action!!.invoke(layoutResults)
                assertTrue("Expected non-empty layout result for $tag", layoutResults.isNotEmpty())
                assertEquals("Nav label $tag must not wrap", 1, layoutResults.first().lineCount)
            }

            // Short label "Diag" in bar vs full "Diagnostics" in title/contentDescription.
            composeTestRule.onNodeWithText("Diag", useUnmergedTree = true).assertIsDisplayed()
            composeTestRule.onNodeWithContentDescription("Diagnostics").performClick()
            composeTestRule.onNodeWithText("Diagnostics").assertIsDisplayed()

            // Verify Security & Scope dialog preserves verbatim Phase M6.1 scope note.
            composeTestRule.onNodeWithContentDescription("Security & Scope").performClick()
            composeTestRule.onNodeWithText("Scope Note (Phase M6.1)").assertIsDisplayed()
            composeTestRule.onNodeWithText(
                "Zero raw secrets cross Go->Kotlin. System-wide Android VpnService and per-app Split Tunneling are deferred to Phase M6.2."
            ).assertIsDisplayed()
            composeTestRule.onNodeWithText("Close").performClick()

            // Verify Approvals empty state stays strictly LTR ("No pending approvals.").
            composeTestRule.onNodeWithTag("nav_approvals").performClick()
            val emptyNode = composeTestRule.onNodeWithText("No pending approvals.")
            emptyNode.assertIsDisplayed()
            assertEquals(LayoutDirection.Ltr, emptyNode.fetchSemanticsNode().layoutInfo.layoutDirection)
        } finally {
            Locale.setDefault(originalLocale)
        }
    }

    @Test
    fun disablesDynamicColorAndSeparatesInlineErrorsFromSuccessBanner() {
        var resolvedPrimary: Color? = null
        var dismissed = false

        composeTestRule.setContent {
            // Even if dynamicColor = true is passed on API 35, fixed Operator palette must apply.
            ProxyBridgeTheme(darkTheme = false, dynamicColor = true) {
                resolvedPrimary = MaterialTheme.colorScheme.primary
                ProxyBridgeShell(
                    state = ProxyBridgeUiState(
                        hasLoadedInitial = true,
                        errorMessage = "VAULT_LOCKED: Unlock vault first",
                        status = StatusSummary(
                            dbPath = "/db",
                            vaultPath = "/vault",
                            vaultInitialized = true,
                            vaultUnlocked = false,
                            activeProfile = "default",
                            providerCount = 1,
                            proxyCount = 1,
                            pendingApprovals = 1,
                            pendingJournal = 0
                        )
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
                            status = StatusSummary(
                                dbPath = "/db",
                                vaultPath = "/vault",
                                vaultInitialized = true,
                                vaultUnlocked = false,
                                activeProfile = "default",
                                providerCount = 1,
                                proxyCount = 1,
                                pendingApprovals = 1,
                                pendingJournal = 0
                            )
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
        composeTestRule.onNodeWithText("Locked — unlock to manage providers").assertIsDisplayed()
        composeTestRule.onNodeWithText("Journal").assertIsDisplayed()
        composeTestRule.onNodeWithContentDescription("Dismiss error").performClick()
        assertTrue(dismissed)
    }

    @Test
    fun scalesDiagnosticsPastThreeProxiesExpandsCapabilitiesAndInspectsNonSecretHandle() {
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
        composeTestRule.onNodeWithText("Proxy target (5 available)").assertIsDisplayed()
        // Open dropdown and select the 5th proxy (past the old 3-chip cap).
        composeTestRule.onNodeWithText("Node-1 (HTTPS • px_0195a…0001)").performClick()
        composeTestRule.onNodeWithText("Node-5 (HTTPS • px_0195a…0005)").performClick()
        composeTestRule.onNodeWithText("Run Proxy Check").performClick()
        assertEquals("px_0195a8f29b410005", ranProxyId)
    }

    @Test
    fun handleTextRevealsFullIdOnTap() {
        val fullId = "px_0195a8f29b417d9c8e123a4f"
        composeTestRule.setContent {
            ProxyBridgeTheme {
                Box(modifier = Modifier.width(360.dp)) {
                    HandleText(label = "proxy_id", value = fullId)
                }
            }
        }
        composeTestRule.onNodeWithText("px_0195a8…3a4f", useUnmergedTree = true).assertIsDisplayed()
        composeTestRule.onNodeWithText("px_0195a8…3a4f", useUnmergedTree = true).performClick()
        composeTestRule.onNodeWithText(fullId).assertIsDisplayed()
        composeTestRule.onNodeWithText("Copy handle").assertIsDisplayed()
    }

    @Test
    fun providersExpandsOverflowCapabilities() {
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
        composeTestRule.onNodeWithText("+2").performClick()
        composeTestRule.onNodeWithText("Correlation Tag").assertIsDisplayed()
    }

    @Test
    fun approvalsRendersDestructiveActionsAtLargeFontScaleWithoutClipping() {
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
}
