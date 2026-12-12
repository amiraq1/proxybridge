package com.amiraq1.proxybridge

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.width
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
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
import com.amiraq1.proxybridge.ui.NavDestination
import com.amiraq1.proxybridge.ui.ProxyBridgeShell
import com.amiraq1.proxybridge.ui.ProxyBridgeUiState
import com.amiraq1.proxybridge.ui.screens.ApprovalsScreen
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
    fun followsRtlUnderArabicLocaleAndKeepsNavLabelsSingleLine() {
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

            assertEquals(LayoutDirection.Rtl, observedLayoutDirection)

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
                assertEquals(LayoutDirection.Rtl, semNode.layoutInfo.layoutDirection)

                val layoutResults = mutableListOf<TextLayoutResult>()
                val action = semNode.config[SemanticsActions.GetTextLayoutResult].action
                assertTrue("Expected GetTextLayoutResult action on $tag", action != null)
                action!!.invoke(layoutResults)
                assertTrue("Expected non-empty layout result for $tag", layoutResults.isNotEmpty())
                assertEquals("Nav label $tag must not wrap", 1, layoutResults.first().lineCount)
            }

            // Arabic navigation & Security & Scope dialog.
            composeTestRule.onNodeWithContentDescription("التشخيص").performClick()
            composeTestRule.onNodeWithTag("nav_diagnostics").assertIsDisplayed()

            composeTestRule.onNodeWithContentDescription("الأمان والنطاق").performClick()
            composeTestRule.onNodeWithText("ملاحظة النطاق (Phase M6.1)").assertIsDisplayed()
            composeTestRule.onNodeWithText("إغلاق").performClick()

            // Verify Approvals empty state follows RTL in Arabic locale.
            composeTestRule.onNodeWithTag("nav_approvals").performClick()
            val emptyNode = composeTestRule.onNodeWithText("لا توجد موافقات معلّقة")
            emptyNode.assertIsDisplayed()
            assertEquals(LayoutDirection.Rtl, emptyNode.fetchSemanticsNode().layoutInfo.layoutDirection)
        } finally {
            Locale.setDefault(originalLocale)
        }
    }
}
