package com.amiraq1.proxybridge.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ErrorOutline
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.tooling.preview.Preview
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.amiraq1.proxybridge.vpn.VpnSessionManager
import com.amiraq1.proxybridge.R
import com.amiraq1.proxybridge.model.ApprovalSummary
import com.amiraq1.proxybridge.model.AuditVerifyResult
import com.amiraq1.proxybridge.model.StatusSummary
import com.amiraq1.proxybridge.ui.ProxyBridgeUiState
import com.amiraq1.proxybridge.ui.components.EmptyState
import com.amiraq1.proxybridge.ui.components.HandleText
import com.amiraq1.proxybridge.ui.components.InlineWarningBanner
import com.amiraq1.proxybridge.ui.components.MetricTile
import com.amiraq1.proxybridge.ui.components.ProxyBridgeCard
import com.amiraq1.proxybridge.ui.components.SectionHeader
import com.amiraq1.proxybridge.ui.components.StatusChip
import com.amiraq1.proxybridge.ui.components.StatusTone
import com.amiraq1.proxybridge.ui.theme.Dimens
import com.amiraq1.proxybridge.ui.theme.ProxyBridgeTextStyles
import com.amiraq1.proxybridge.ui.theme.ProxyBridgeTheme

sealed interface DashboardUiState {
    data object Loading : DashboardUiState
    data object Empty : DashboardUiState
    data class Content(
        val status: StatusSummary,
        val activeProvidersCount: Int,
        val activeProxiesCount: Int,
        val pendingApprovalsCount: Int,
        val auditVerify: AuditVerifyResult?,
        val canNavigateToApprovals: Boolean,
        val hasDestructivePending: Boolean = false
    ) : DashboardUiState

    data class Error(
        val message: String,
        val cachedStatus: StatusSummary? = null
    ) : DashboardUiState
}

fun canNavigateToApprovals(pendingCount: Int): Boolean = pendingCount > 0

fun toDashboardUiState(state: ProxyBridgeUiState): DashboardUiState {
    val status = state.status
    if (!state.hasLoadedInitial && status == null && state.isBusy) {
        return DashboardUiState.Loading
    }
    if (status == null && state.errorMessage != null) {
        return DashboardUiState.Error(message = state.errorMessage, cachedStatus = null)
    }
    if (status == null) {
        return DashboardUiState.Empty
    }
    val pendingApprovals = state.approvals.filter { it.status == "pending" }
    val pendingCount = status.pendingApprovals.coerceAtLeast(pendingApprovals.size)
    return DashboardUiState.Content(
        status = status,
        activeProvidersCount = status.providerCount,
        activeProxiesCount = status.proxyCount,
        pendingApprovalsCount = pendingCount,
        auditVerify = state.auditVerify,
        canNavigateToApprovals = canNavigateToApprovals(pendingCount),
        hasDestructivePending = pendingApprovals.any { it.scope.equals("destructive", ignoreCase = true) }
    )
}

@Composable
fun DashboardScreen(
    state: ProxyBridgeUiState,
    onUnlockVault: () -> Unit,
    onLockVault: () -> Unit,
    onVerifyAudit: () -> Unit,
    onNavigateToApprovals: () -> Unit,
    modifier: Modifier = Modifier,
    onNavigateToProxies: () -> Unit = {},
    onRetry: () -> Unit = {}
) {
    when (val ui = toDashboardUiState(state)) {
        DashboardUiState.Loading -> {
            Column(
                modifier = modifier
                    .fillMaxSize()
                    .padding(horizontal = Dimens.ScreenHorizontal, vertical = Dimens.ScreenVertical),
                verticalArrangement = Arrangement.spacedBy(Dimens.CardGap)
            ) {
                ProxyBridgeCard {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(Dimens.Space1Half)
                    ) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(Dimens.ProgressSpinnerSmall),
                            strokeWidth = Dimens.BorderWidth * 2
                        )
                        Column(verticalArrangement = Arrangement.spacedBy(Dimens.SpaceHalf)) {
                            Text(
                                text = stringResource(R.string.dash_vault_title),
                                style = MaterialTheme.typography.titleMedium
                            )
                            Text(
                                text = stringResource(R.string.dash_vault_subtitle),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            }
        }

        DashboardUiState.Empty -> {
            EmptyState(
                icon = Icons.Filled.Shield,
                title = stringResource(R.string.dash_empty_title),
                helper = stringResource(R.string.dash_empty_helper),
                actionLabel = stringResource(R.string.dash_vault_action_init),
                onAction = onUnlockVault,
                modifier = modifier
            )
        }

        is DashboardUiState.Error -> {
            EmptyState(
                icon = Icons.Filled.ErrorOutline,
                title = ui.message,
                helper = stringResource(R.string.dash_empty_helper),
                actionLabel = stringResource(R.string.action_retry),
                onAction = onRetry,
                modifier = modifier
            )
        }

        is DashboardUiState.Content -> {
            DashboardContent(
                ui = ui,
                proxies = state.proxies,
                isBusy = state.isBusy,
                onUnlockVault = onUnlockVault,
                onLockVault = onLockVault,
                onVerifyAudit = onVerifyAudit,
                onNavigateToProxies = onNavigateToProxies,
                onNavigateToApprovals = onNavigateToApprovals,
                modifier = modifier
            )
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun DashboardContent(
    ui: DashboardUiState.Content,
    proxies: List<com.amiraq1.proxybridge.model.ProxySummary>,
    isBusy: Boolean,
    onUnlockVault: () -> Unit,
    onLockVault: () -> Unit,
    onVerifyAudit: () -> Unit,
    onNavigateToProxies: () -> Unit,
    onNavigateToApprovals: () -> Unit,
    modifier: Modifier = Modifier
) {
    val status = ui.status
    val vpnStatus by VpnSessionManager.shared.status.collectAsStateWithLifecycle()
    val (vpnLabel, vpnTone) = vpnStateLabelAndTone(vpnStatus.state)
    var showSecondaryDiagnostics by rememberSaveable { mutableStateOf(false) }

    val vaultHeadline: String
    val vaultBadgeLabel: String
    val vaultTone: StatusTone
    when {
        !status.vaultInitialized -> {
            vaultHeadline = stringResource(R.string.dash_vault_headline_uninitialized)
            vaultBadgeLabel = stringResource(R.string.dash_vault_uninitialized)
            vaultTone = StatusTone.Neutral
        }
        status.vaultUnlocked -> {
            vaultHeadline = stringResource(R.string.dash_vault_headline_unlocked)
            vaultBadgeLabel = stringResource(R.string.dash_vault_unlocked)
            vaultTone = StatusTone.Healthy
        }
        else -> {
            vaultHeadline = stringResource(R.string.dash_vault_headline_locked)
            vaultBadgeLabel = stringResource(R.string.dash_vault_locked)
            vaultTone = StatusTone.Neutral
        }
    }

    val auditSummaryWord = when (ui.auditVerify?.valid) {
        true -> stringResource(R.string.dash_status_audit_intact)
        false -> stringResource(R.string.dash_status_audit_mismatch)
        null -> stringResource(R.string.dash_status_audit_unverified)
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = Dimens.ScreenHorizontal, vertical = Dimens.ScreenVertical),
        verticalArrangement = Arrangement.spacedBy(Dimens.CardGap)
    ) {
        // Quiet operator status strip replacing any duplicate top title.
        Surface(
            color = MaterialTheme.colorScheme.surfaceContainerLow,
            shape = Dimens.CardShape,
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(
                text = stringResource(
                    R.string.dash_status_line_fmt,
                    vaultBadgeLabel,
                    auditSummaryWord,
                    ui.pendingApprovalsCount
                ),
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = Dimens.Space1Half, vertical = Dimens.Space1)
            )
        }

        ProxyBridgeCard(prominent = true) {
            Column(verticalArrangement = Arrangement.spacedBy(Dimens.Space1Half)) {
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalArrangement = Arrangement.spacedBy(Dimens.Space1)
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.padding(end = Dimens.Space1)
                    ) {
                        Icon(
                            imageVector = if (status.vaultUnlocked) Icons.Filled.Shield else Icons.Filled.Lock,
                            contentDescription = null,
                            tint = if (status.vaultUnlocked) {
                                MaterialTheme.colorScheme.secondary
                            } else {
                                MaterialTheme.colorScheme.onSurfaceVariant
                            },
                            modifier = Modifier.size(Dimens.IconMedium)
                        )
                        Spacer(Modifier.width(Dimens.Space1))
                        Text(
                            text = stringResource(R.string.dash_vault_title),
                            style = MaterialTheme.typography.labelLarge,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(Dimens.ChipGap)) {
                        StatusChip(
                            label = vaultBadgeLabel,
                            tone = vaultTone,
                            icon = if (status.vaultUnlocked) null else Icons.Filled.Lock
                        )
                        StatusChip(
                            label = vpnLabel,
                            tone = vpnTone
                        )
                    }
                }

                Text(
                    text = vaultHeadline,
                    style = MaterialTheme.typography.titleMedium
                )
                Text(
                    text = "${stringResource(R.string.dash_connection_label)}: $vpnLabel • ${stringResource(R.string.dash_vault_subtitle)}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                // Single primary CTA tailored to current vault state.
                if (!status.vaultUnlocked) {
                    Button(
                        onClick = onUnlockVault,
                        enabled = !isBusy,
                        modifier = Modifier
                            .fillMaxWidth()
                            .defaultMinSize(minHeight = Dimens.MinTouchTarget)
                    ) {
                        Text(
                            text = if (status.vaultInitialized) {
                                stringResource(R.string.dash_vault_action_unlock)
                            } else {
                                stringResource(R.string.dash_vault_action_init)
                            }
                        )
                    }
                } else {
                    Button(
                        onClick = onNavigateToProxies,
                        enabled = !isBusy,
                        modifier = Modifier
                            .fillMaxWidth()
                            .defaultMinSize(minHeight = Dimens.MinTouchTarget)
                    ) {
                        Text(stringResource(R.string.dash_action_view_proxies))
                    }
                    OutlinedButton(
                        onClick = onLockVault,
                        enabled = !isBusy,
                        modifier = Modifier
                            .fillMaxWidth()
                            .defaultMinSize(minHeight = Dimens.MinTouchTarget)
                    ) {
                        Text(stringResource(R.string.dash_vault_action_lock))
                    }
                }
            }
        }

        // Three status metrics strictly matching StatusSummary: Providers, Proxies, Journal.
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(Dimens.CardGap)
        ) {
            MetricTile(
                label = stringResource(R.string.dash_kpi_providers),
                value = ui.activeProvidersCount.toString(),
                caption = status.activeProfile.takeIf { it.isNotBlank() }?.let {
                    stringResource(R.string.dash_profile_caption_fmt, it)
                },
                modifier = Modifier.weight(1f)
            )
            MetricTile(
                label = stringResource(R.string.dash_kpi_proxies),
                value = ui.activeProxiesCount.toString(),
                modifier = Modifier.weight(1f)
            )
            MetricTile(
                label = stringResource(R.string.dash_kpi_journal),
                value = status.pendingJournal.toString(),
                caption = stringResource(
                    if (status.pendingJournal > 0) R.string.dash_journal_pending else R.string.dash_journal_clean
                ),
                tone = if (status.pendingJournal > 0) StatusTone.Degraded else null,
                modifier = Modifier.weight(1f)
            )
        }

        if (ui.canNavigateToApprovals) {
            SectionHeader(title = stringResource(R.string.dash_pending_section))
            InlineWarningBanner(
                title = stringResource(
                    if (ui.pendingApprovalsCount == 1) {
                        R.string.dash_pending_title_fmt
                    } else {
                        R.string.dash_pending_title_plural_fmt
                    },
                    ui.pendingApprovalsCount
                ),
                message = stringResource(
                    if (ui.hasDestructivePending) {
                        R.string.dash_pending_destructive_hint
                    } else {
                        R.string.dash_pending_write_hint
                    }
                ),
                isDestructive = ui.hasDestructivePending,
                actionLabel = stringResource(R.string.dash_pending_action),
                onAction = onNavigateToApprovals
            )
        }

        // Secondary level: diagnostics & audit chain (does not crowd the primary action).
        TextButton(
            onClick = { showSecondaryDiagnostics = !showSecondaryDiagnostics },
            modifier = Modifier
                .fillMaxWidth()
                .defaultMinSize(minHeight = Dimens.MinTouchTarget)
        ) {
            Text(
                text = stringResource(
                    if (showSecondaryDiagnostics) {
                        R.string.dash_secondary_diagnostics_hide
                    } else {
                        R.string.dash_secondary_diagnostics_show
                    }
                )
            )
            Spacer(Modifier.width(Dimens.SpaceHalf))
            Icon(
                imageVector = if (showSecondaryDiagnostics) Icons.Filled.ExpandLess else Icons.Filled.ExpandMore,
                contentDescription = null,
                modifier = Modifier.size(Dimens.IconSmall)
            )
        }

        if (showSecondaryDiagnostics) {
            SectionHeader(title = stringResource(R.string.dash_audit_section))

            ProxyBridgeCard {
                Column(verticalArrangement = Arrangement.spacedBy(Dimens.Space1Half)) {
                    val audit = ui.auditVerify
                    val auditHeadline = when (audit?.valid) {
                        true -> stringResource(R.string.dash_audit_headline_valid)
                        false -> stringResource(R.string.dash_audit_headline_mismatch)
                        null -> stringResource(R.string.dash_audit_headline_unverified)
                    }
                    val auditTone = when (audit?.valid) {
                        true -> StatusTone.Healthy to stringResource(R.string.dash_audit_verified)
                        false -> StatusTone.Destructive to stringResource(R.string.dash_audit_tampered)
                        null -> StatusTone.Neutral to stringResource(R.string.dash_audit_unverified)
                    }

                    FlowRow(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalArrangement = Arrangement.spacedBy(Dimens.Space1)
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.padding(end = Dimens.Space1)
                        ) {
                            Icon(
                                imageVector = Icons.Filled.Security,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.secondary,
                                modifier = Modifier.size(Dimens.IconMedium)
                            )
                            Spacer(Modifier.width(Dimens.Space1))
                            Text(
                                text = stringResource(R.string.dash_audit_title),
                                style = MaterialTheme.typography.labelLarge,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        StatusChip(label = auditTone.second, tone = auditTone.first)
                    }

                    Text(
                        text = auditHeadline,
                        style = MaterialTheme.typography.titleMedium
                    )

                    if (audit != null) {
                        Text(
                            text = stringResource(
                                R.string.dash_audit_stats_fmt,
                                audit.checkedCount,
                                audit.lastSeq
                            ),
                            style = ProxyBridgeTextStyles.NumericBody,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        audit.lastEntryHash?.takeIf { it.isNotBlank() }?.let { hash ->
                            HandleText(
                                label = stringResource(R.string.dash_audit_hash_label),
                                value = hash
                            )
                        }
                    } else {
                        Text(
                            text = stringResource(R.string.dash_audit_helper),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }

                    FilledTonalButton(
                        onClick = onVerifyAudit,
                        enabled = !isBusy,
                        modifier = Modifier
                            .fillMaxWidth()
                            .defaultMinSize(minHeight = Dimens.MinTouchTarget)
                    ) {
                        Text(stringResource(R.string.dash_audit_action_verify))
                    }
                }
            }

            VpnDiagnosticCard(proxies = proxies)
        }

        Text(
            text = stringResource(R.string.dash_scope_caption),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(top = Dimens.SpaceHalf)
        )
    }
}

@Preview(showBackground = true)
@Composable
private fun DashboardLockedLightPreview() {
    ProxyBridgeTheme(darkTheme = false) {
        DashboardScreen(
            state = ProxyBridgeUiState(
                hasLoadedInitial = true,
                status = StatusSummary(
                    dbPath = "/data/user/0/app/proxybridge.db",
                    vaultPath = "/data/user/0/app/vault.enc",
                    vaultInitialized = true,
                    vaultUnlocked = false,
                    activeProfile = "default",
                    providerCount = 2,
                    proxyCount = 4,
                    pendingApprovals = 1,
                    pendingJournal = 0
                ),
                approvals = listOf(
                    ApprovalSummary(
                        approvalId = "apr_demo_01",
                        action = "proxy.create",
                        scope = "write",
                        targetRef = "prv_ur",
                        paramsHash = "abcdef0123456789abcdef0123456789abcdef01",
                        requestedBy = "mcp:agent",
                        status = "pending",
                        createdAt = "2026-12-08T10:00:00Z",
                        expiresAt = "2026-12-08T10:15:00Z"
                    )
                ),
                auditVerify = AuditVerifyResult(
                    valid = true,
                    checkedCount = 12,
                    lastSeq = 12,
                    lastEntryHash = "8f4b21c0deadbeef1234567890abcdef99887766"
                )
            ),
            onUnlockVault = {},
            onLockVault = {},
            onVerifyAudit = {},
            onNavigateToApprovals = {}
        )
    }
}
