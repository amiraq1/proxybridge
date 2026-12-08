package com.amiraq1.proxybridge.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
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
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.Button
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import com.amiraq1.proxybridge.R
import com.amiraq1.proxybridge.model.AuditVerifyResult
import com.amiraq1.proxybridge.model.StatusSummary
import com.amiraq1.proxybridge.ui.ProxyBridgeUiState
import com.amiraq1.proxybridge.ui.components.EmptyState
import com.amiraq1.proxybridge.ui.components.KpiTile
import com.amiraq1.proxybridge.ui.components.StatusChip
import com.amiraq1.proxybridge.ui.components.StatusTone
import com.amiraq1.proxybridge.ui.theme.Dimens
import com.amiraq1.proxybridge.ui.theme.ProxyBridgeTextStyles
import com.amiraq1.proxybridge.ui.truncateParamsHash

sealed interface DashboardUiState {
    data object Loading : DashboardUiState
    data object Empty : DashboardUiState
    data class Content(
        val status: StatusSummary,
        val activeProvidersCount: Int,
        val activeProxiesCount: Int,
        val pendingApprovalsCount: Int,
        val auditVerify: AuditVerifyResult?,
        val canNavigateToApprovals: Boolean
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
    val pendingCount = status.pendingApprovals.coerceAtLeast(
        state.approvals.count { it.status == "pending" }
    )
    return DashboardUiState.Content(
        status = status,
        activeProvidersCount = status.providerCount,
        activeProxiesCount = status.proxyCount,
        pendingApprovalsCount = pendingCount,
        auditVerify = state.auditVerify,
        canNavigateToApprovals = canNavigateToApprovals(pendingCount)
    )
}

@Composable
fun DashboardScreen(
    state: ProxyBridgeUiState,
    onUnlockVault: () -> Unit,
    onLockVault: () -> Unit,
    onVerifyAudit: () -> Unit,
    onNavigateToApprovals: () -> Unit,
    modifier: Modifier = Modifier
) {
    when (val ui = toDashboardUiState(state)) {
        DashboardUiState.Loading -> {
            Column(
                modifier = modifier
                    .fillMaxSize()
                    .padding(horizontal = Dimens.ScreenHorizontal, vertical = Dimens.ScreenVertical)
            ) {
                Text(
                    text = stringResource(R.string.dash_vault_title),
                    style = MaterialTheme.typography.titleMedium
                )
            }
        }

        DashboardUiState.Empty -> {
            EmptyState(
                icon = Icons.Filled.Shield,
                title = stringResource(R.string.dash_empty_title),
                helper = stringResource(R.string.dash_empty_helper),
                modifier = modifier
            )
        }

        is DashboardUiState.Error -> {
            EmptyState(
                icon = Icons.Filled.ErrorOutline,
                title = ui.message,
                helper = stringResource(R.string.dash_empty_helper),
                modifier = modifier
            )
        }

        is DashboardUiState.Content -> {
            DashboardContent(
                ui = ui,
                isBusy = state.isBusy,
                onUnlockVault = onUnlockVault,
                onLockVault = onLockVault,
                onVerifyAudit = onVerifyAudit,
                onNavigateToApprovals = onNavigateToApprovals,
                modifier = modifier
            )
        }
    }
}

@Composable
private fun DashboardContent(
    ui: DashboardUiState.Content,
    isBusy: Boolean,
    onUnlockVault: () -> Unit,
    onLockVault: () -> Unit,
    onVerifyAudit: () -> Unit,
    onNavigateToApprovals: () -> Unit,
    modifier: Modifier = Modifier
) {
    val status = ui.status
    val vaultChip = when {
        !status.vaultInitialized -> StatusTone.Degraded to stringResource(R.string.dash_vault_uninitialized)
        status.vaultUnlocked -> StatusTone.Healthy to stringResource(R.string.dash_vault_unlocked)
        else -> StatusTone.Pending to stringResource(R.string.dash_vault_locked)
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = Dimens.ScreenHorizontal, vertical = Dimens.ScreenVertical),
        verticalArrangement = Arrangement.spacedBy(Dimens.CardGap)
    ) {
        ElevatedCard(
            modifier = Modifier.fillMaxWidth(),
            shape = Dimens.CardShape,
            colors = CardDefaults.elevatedCardColors(
                containerColor = MaterialTheme.colorScheme.surfaceContainerHigh
            )
        ) {
            Column(
                modifier = Modifier.padding(Dimens.CardPadding),
                verticalArrangement = Arrangement.spacedBy(Dimens.Space1Half)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(
                            imageVector = if (status.vaultUnlocked) Icons.Filled.Shield else Icons.Filled.Lock,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(Dimens.IconLarge)
                        )
                        Spacer(Modifier.width(Dimens.Space1))
                        Column {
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
                    StatusChip(
                        label = vaultChip.second,
                        tone = vaultChip.first
                    )
                }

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

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(Dimens.CardGap)
        ) {
            KpiTile(
                label = stringResource(R.string.dash_kpi_providers),
                countText = ui.activeProvidersCount.toString(),
                modifier = Modifier.weight(1f)
            )
            KpiTile(
                label = stringResource(R.string.dash_kpi_proxies),
                countText = ui.activeProxiesCount.toString(),
                modifier = Modifier.weight(1f)
            )
            KpiTile(
                label = stringResource(R.string.dash_kpi_approvals),
                countText = ui.pendingApprovalsCount.toString(),
                tone = if (ui.canNavigateToApprovals) StatusTone.Pending else StatusTone.Neutral,
                enabled = ui.canNavigateToApprovals,
                onClick = onNavigateToApprovals,
                modifier = Modifier.weight(1f)
            )
        }

        OutlinedCard(
            modifier = Modifier.fillMaxWidth(),
            shape = Dimens.CardShape
        ) {
            Column(
                modifier = Modifier.padding(Dimens.CardPadding),
                verticalArrangement = Arrangement.spacedBy(Dimens.Space1Half)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.weight(1f)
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
                            style = MaterialTheme.typography.titleMedium
                        )
                    }
                    val auditTone = when (ui.auditVerify?.valid) {
                        true -> StatusTone.Healthy to stringResource(R.string.dash_audit_verified)
                        false -> StatusTone.Destructive to stringResource(R.string.dash_audit_tampered)
                        null -> StatusTone.Neutral to stringResource(R.string.dash_audit_unverified)
                    }
                    StatusChip(label = auditTone.second, tone = auditTone.first)
                }

                val audit = ui.auditVerify
                if (audit != null) {
                    Text(
                        text = stringResource(
                            R.string.dash_audit_stats_fmt,
                            audit.checkedCount,
                            audit.lastSeq
                        ),
                        style = ProxyBridgeTextStyles.NumericBody
                    )
                    audit.lastEntryHash?.takeIf { it.isNotBlank() }?.let { hash ->
                        Text(
                            text = stringResource(R.string.dash_audit_hash_fmt, truncateParamsHash(hash)),
                            style = ProxyBridgeTextStyles.MonospaceMeta,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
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
    }
}
