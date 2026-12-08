package com.amiraq1.proxybridge

import com.amiraq1.proxybridge.model.ApprovalSummary
import com.amiraq1.proxybridge.model.DiagnosticsHistoryItem
import com.amiraq1.proxybridge.model.ProviderSummary
import com.amiraq1.proxybridge.model.ProxySummary
import com.amiraq1.proxybridge.model.StatusSummary
import com.amiraq1.proxybridge.ui.ProxyBridgeUiState
import com.amiraq1.proxybridge.ui.components.StatusTone
import com.amiraq1.proxybridge.ui.formatOperatorTimestamp
import com.amiraq1.proxybridge.ui.humanizeAction
import com.amiraq1.proxybridge.ui.sanitizeFeedbackMessage
import com.amiraq1.proxybridge.ui.truncateHandle
import com.amiraq1.proxybridge.ui.screens.ApprovalFilter
import com.amiraq1.proxybridge.ui.screens.ApprovalsUiState
import com.amiraq1.proxybridge.ui.screens.DashboardUiState
import com.amiraq1.proxybridge.ui.screens.DiagnosticsUiState
import com.amiraq1.proxybridge.ui.screens.ProvidersUiState
import com.amiraq1.proxybridge.ui.screens.ProxiesUiState
import com.amiraq1.proxybridge.ui.screens.ProxyProviderFilter
import com.amiraq1.proxybridge.ui.screens.canNavigateToApprovals
import com.amiraq1.proxybridge.ui.screens.diagnosticsStatusTone
import com.amiraq1.proxybridge.ui.screens.filterApprovals
import com.amiraq1.proxybridge.ui.screens.filterProxies
import com.amiraq1.proxybridge.ui.screens.isProviderInputValid
import com.amiraq1.proxybridge.ui.screens.toApprovalsUiState
import com.amiraq1.proxybridge.ui.screens.toDashboardUiState
import com.amiraq1.proxybridge.ui.screens.toDiagnosticsUiState
import com.amiraq1.proxybridge.ui.screens.toProvidersUiState
import com.amiraq1.proxybridge.ui.screens.toProxiesUiState
import com.amiraq1.proxybridge.ui.truncateParamsHash
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class UiPolishUnitTest {

    private fun sampleStatus(pending: Int = 0) = StatusSummary(
        dbPath = "/data/user/0/app/db",
        vaultPath = "/data/user/0/app/vault",
        vaultInitialized = true,
        vaultUnlocked = true,
        activeProfile = "default",
        providerCount = 2,
        proxyCount = 3,
        pendingApprovals = pending,
        pendingJournal = 0
    )

    private fun sampleProviders() = listOf(
        ProviderSummary(id = "prv_ur", kind = "urnetwork", displayName = "UR", status = "active"),
        ProviderSummary(id = "prv_std", kind = "standard", displayName = "Std", status = "active"),
        ProviderSummary(id = "prv_wg", kind = "wireguard", displayName = "WG", status = "active")
    )

    private fun sampleProxies() = listOf(
        ProxySummary(
            proxyId = "px_1",
            providerId = "prv_ur",
            track = "hosted_proxy",
            correlationTag = "pb_1",
            protocol = "https",
            status = "active"
        ),
        ProxySummary(
            proxyId = "px_2",
            providerId = "prv_std",
            track = "hosted_proxy",
            correlationTag = "pb_2",
            protocol = "socks5",
            status = "active"
        ),
        ProxySummary(
            proxyId = "px_3",
            providerId = "prv_wg",
            track = "hosted_proxy",
            correlationTag = "pb_3",
            protocol = "wireguard",
            status = "active"
        ),
        ProxySummary(
            proxyId = "px_deleted",
            providerId = "prv_ur",
            track = "hosted_proxy",
            correlationTag = "pb_4",
            protocol = "https",
            status = "deleted"
        )
    )

    private fun sampleApprovals() = listOf(
        ApprovalSummary(
            approvalId = "apr_1",
            action = "proxy.delete",
            scope = "destructive",
            targetRef = "px_1",
            paramsHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            requestedBy = "android:local",
            status = "pending",
            createdAt = "2026-12-08T10:00:00Z",
            expiresAt = "2026-12-08T10:15:00Z"
        ),
        ApprovalSummary(
            approvalId = "apr_2",
            action = "provider.add",
            scope = "write",
            targetRef = "urnetwork",
            paramsHash = "abcdef0123456789abcdef0123456789",
            requestedBy = "android:local",
            status = "approved",
            createdAt = "2026-12-08T09:00:00Z",
            expiresAt = "2026-12-08T09:15:00Z"
        )
    )

    @Test
    fun truncatesParamsHashAndSanitizesFeedback() {
        val full = "a1b2c3d4e5f60718293a4b5c6d7e8f90deadbeef"
        assertEquals("a1b2c3d4…beef", truncateParamsHash(full))
        assertEquals("short123", truncateParamsHash("short123"))

        val dirty = "error: https://alice:SuperSecretPass@proxy.example:8443 failed\nstacktrace line 2"
        val clean = sanitizeFeedbackMessage(dirty)
        assertFalse(clean.contains("SuperSecretPass"))
        assertFalse(clean.contains("stacktrace"))
        assertTrue(clean.contains("https://[REDACTED]@"))
    }

    @Test
    fun kpiNavigationRuleRequiresPositivePendingCount() {
        assertFalse(canNavigateToApprovals(0))
        assertFalse(canNavigateToApprovals(-1))
        assertTrue(canNavigateToApprovals(1))
    }

    @Test
    fun mapsAllUiStatesCorrectly() {
        val loadingState = ProxyBridgeUiState(isRefreshing = true, hasLoadedInitial = false)
        assertTrue(toDashboardUiState(loadingState) is DashboardUiState.Loading)
        assertTrue(toProvidersUiState(loadingState) is ProvidersUiState.Loading)
        assertTrue(toProxiesUiState(loadingState, ProxyProviderFilter.All) is ProxiesUiState.Loading)
        assertTrue(toDiagnosticsUiState(loadingState) is DiagnosticsUiState.Loading)
        assertTrue(toApprovalsUiState(loadingState, ApprovalFilter.Pending) is ApprovalsUiState.Loading)

        val emptyState = ProxyBridgeUiState(hasLoadedInitial = true)
        assertTrue(toDashboardUiState(emptyState) is DashboardUiState.Empty)
        assertTrue(toProvidersUiState(emptyState) is ProvidersUiState.Empty)
        assertTrue(toProxiesUiState(emptyState, ProxyProviderFilter.All) is ProxiesUiState.Empty)
        assertTrue(toDiagnosticsUiState(emptyState) is DiagnosticsUiState.Empty)
        assertTrue(toApprovalsUiState(emptyState, ApprovalFilter.Pending) is ApprovalsUiState.Empty)

        val errState = ProxyBridgeUiState(hasLoadedInitial = true, errorMessage = "VAULT_LOCKED: locked")
        assertTrue(toDashboardUiState(errState) is DashboardUiState.Error)
        assertTrue(toProvidersUiState(errState) is ProvidersUiState.Error)
        assertTrue(toProxiesUiState(errState, ProxyProviderFilter.All) is ProxiesUiState.Error)
        assertTrue(toDiagnosticsUiState(errState) is DiagnosticsUiState.Error)
        assertTrue(toApprovalsUiState(errState, ApprovalFilter.Pending) is ApprovalsUiState.Error)

        val contentState = ProxyBridgeUiState(
            hasLoadedInitial = true,
            status = sampleStatus(pending = 1),
            providers = sampleProviders(),
            proxies = sampleProxies(),
            approvals = sampleApprovals(),
            diagnosticsHistory = listOf(
                DiagnosticsHistoryItem(
                    id = "diag_1",
                    mode = "direct",
                    status = "healthy",
                    latencyAvgMs = 24,
                    successRate = 1.0
                )
            )
        )
        val dash = toDashboardUiState(contentState) as DashboardUiState.Content
        assertTrue(dash.canNavigateToApprovals)
        assertEquals(1, dash.pendingApprovalsCount)
        assertTrue(toProvidersUiState(contentState) is ProvidersUiState.Content)
        assertTrue(toProxiesUiState(contentState, ProxyProviderFilter.All) is ProxiesUiState.Content)
        assertTrue(toDiagnosticsUiState(contentState) is DiagnosticsUiState.Content)
        assertTrue(toApprovalsUiState(contentState, ApprovalFilter.Pending) is ApprovalsUiState.Content)
    }

    @Test
    fun filtersProxiesAndApprovalsAndMapsDiagnosticsTones() {
        val providers = sampleProviders()
        val proxies = sampleProxies()

        assertEquals(listOf("px_1", "px_2", "px_3"), filterProxies(proxies, providers, ProxyProviderFilter.All).map { it.proxyId })
        assertEquals(listOf("px_1"), filterProxies(proxies, providers, ProxyProviderFilter.URnetwork).map { it.proxyId })
        assertEquals(listOf("px_2"), filterProxies(proxies, providers, ProxyProviderFilter.Standard).map { it.proxyId })
        assertEquals(listOf("px_3"), filterProxies(proxies, providers, ProxyProviderFilter.WireGuard).map { it.proxyId })

        val approvals = sampleApprovals()
        assertEquals(listOf("apr_1"), filterApprovals(approvals, ApprovalFilter.Pending).map { it.approvalId })
        assertEquals(listOf("apr_1", "apr_2"), filterApprovals(approvals, ApprovalFilter.All).map { it.approvalId })

        assertEquals(StatusTone.Healthy, diagnosticsStatusTone("healthy"))
        assertEquals(StatusTone.Degraded, diagnosticsStatusTone("degraded"))
        assertEquals(StatusTone.Destructive, diagnosticsStatusTone("unreachable"))

        assertFalse(isProviderInputValid("urnetwork", "", "tok"))
        assertFalse(isProviderInputValid("urnetwork", "Primary", ""))
        assertTrue(isProviderInputValid("urnetwork", "Primary", "tok"))
        assertTrue(isProviderInputValid("standard", "Std", ""))
    }

    @Test
    fun operatorFormattersTruncateHandlesHumanizeActionsAndFormatTime() {
        assertEquals("px_0195a…3a4f", truncateHandle("px_0195a8f29b417d9c8e123a4f"))
        assertEquals("px_short", truncateHandle("px_short"))

        assertEquals("Delete proxy", humanizeAction("proxy.delete"))
        assertEquals("Create proxy", humanizeAction("proxy.create"))
        assertEquals("Import WireGuard profile", humanizeAction("profile.import"))

        val now = java.time.Instant.parse("2026-12-08T10:15:00Z")
        assertEquals("Just now", formatOperatorTimestamp("2026-12-08T10:14:40Z", now))
        assertEquals("5m ago", formatOperatorTimestamp("2026-12-08T10:10:00Z", now))
        assertEquals("2026-12-07 08:00 UTC", formatOperatorTimestamp("2026-12-07T08:00:00Z", now))
    }
}
