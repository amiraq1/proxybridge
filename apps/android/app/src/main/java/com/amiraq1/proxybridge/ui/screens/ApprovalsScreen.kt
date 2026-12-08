package com.amiraq1.proxybridge.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ErrorOutline
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import com.amiraq1.proxybridge.R
import com.amiraq1.proxybridge.model.ApprovalSummary
import com.amiraq1.proxybridge.ui.ProxyBridgeUiState
import com.amiraq1.proxybridge.ui.components.EmptyState
import com.amiraq1.proxybridge.ui.components.StatusChip
import com.amiraq1.proxybridge.ui.components.StatusTone
import com.amiraq1.proxybridge.ui.theme.Dimens
import com.amiraq1.proxybridge.ui.theme.ProxyBridgeTextStyles
import com.amiraq1.proxybridge.ui.theme.extendedColors
import com.amiraq1.proxybridge.ui.truncateParamsHash
import java.util.Locale

enum class ApprovalFilter {
    Pending,
    All
}

sealed interface ApprovalsUiState {
    data object Loading : ApprovalsUiState
    data class Empty(val filter: ApprovalFilter, val totalCount: Int, val pendingCount: Int) : ApprovalsUiState
    data class Content(
        val approvals: List<ApprovalSummary>,
        val filter: ApprovalFilter,
        val totalCount: Int,
        val pendingCount: Int
    ) : ApprovalsUiState

    data class Error(val message: String) : ApprovalsUiState
}

fun filterApprovals(
    approvals: List<ApprovalSummary>,
    filter: ApprovalFilter
): List<ApprovalSummary> = when (filter) {
    ApprovalFilter.Pending -> approvals.filter { it.status == "pending" }
    ApprovalFilter.All -> approvals
}

fun toApprovalsUiState(
    state: ProxyBridgeUiState,
    filter: ApprovalFilter
): ApprovalsUiState {
    if (!state.hasLoadedInitial && state.approvals.isEmpty() && state.isBusy) {
        return ApprovalsUiState.Loading
    }
    if (state.approvals.isEmpty() && state.errorMessage != null) {
        return ApprovalsUiState.Error(state.errorMessage)
    }
    val pendingCount = state.approvals.count { it.status == "pending" }
    val filtered = filterApprovals(state.approvals, filter)
    if (filtered.isEmpty()) {
        return ApprovalsUiState.Empty(
            filter = filter,
            totalCount = state.approvals.size,
            pendingCount = pendingCount
        )
    }
    return ApprovalsUiState.Content(
        approvals = filtered,
        filter = filter,
        totalCount = state.approvals.size,
        pendingCount = pendingCount
    )
}

@Composable
fun ApprovalsScreen(
    state: ProxyBridgeUiState,
    onApproveWithBiometrics: (approvalId: String) -> Unit,
    onRejectWithBiometrics: (approvalId: String) -> Unit,
    modifier: Modifier = Modifier
) {
    var filter by rememberSaveable { mutableStateOf(ApprovalFilter.Pending) }
    var lastActionTapMs by remember { mutableLongStateOf(0L) }

    val pendingCount = state.approvals.count { it.status == "pending" }
    val ui = toApprovalsUiState(state, filter)

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(horizontal = Dimens.ScreenHorizontal, vertical = Dimens.ScreenVertical),
        verticalArrangement = Arrangement.spacedBy(Dimens.CardGap)
    ) {
        Row(horizontalArrangement = Arrangement.spacedBy(Dimens.ChipGap)) {
            FilterChip(
                selected = filter == ApprovalFilter.Pending,
                onClick = { filter = ApprovalFilter.Pending },
                label = {
                    Text(
                        text = stringResource(R.string.appr_filter_pending_fmt, pendingCount),
                        style = ProxyBridgeTextStyles.NumericBody
                    )
                }
            )
            FilterChip(
                selected = filter == ApprovalFilter.All,
                onClick = { filter = ApprovalFilter.All },
                label = {
                    Text(
                        text = stringResource(R.string.appr_filter_all_fmt, state.approvals.size),
                        style = ProxyBridgeTextStyles.NumericBody
                    )
                }
            )
        }

        when (ui) {
            ApprovalsUiState.Loading -> {
                Text(
                    text = stringResource(R.string.nav_approvals),
                    style = MaterialTheme.typography.titleMedium
                )
            }

            is ApprovalsUiState.Error -> {
                EmptyState(
                    icon = Icons.Filled.ErrorOutline,
                    title = ui.message,
                    helper = stringResource(R.string.appr_empty_pending_helper)
                )
            }

            is ApprovalsUiState.Empty -> {
                EmptyState(
                    icon = Icons.Filled.VerifiedUser,
                    title = stringResource(
                        if (ui.filter == ApprovalFilter.Pending) {
                            R.string.appr_empty_pending_title
                        } else {
                            R.string.appr_empty_all_title
                        }
                    ),
                    helper = stringResource(
                        if (ui.filter == ApprovalFilter.Pending) {
                            R.string.appr_empty_pending_helper
                        } else {
                            R.string.appr_empty_all_helper
                        }
                    )
                )
            }

            is ApprovalsUiState.Content -> {
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(bottom = Dimens.Space2),
                    verticalArrangement = Arrangement.spacedBy(Dimens.CardGap)
                ) {
                    items(ui.approvals, key = { it.approvalId }) { item ->
                        ApprovalCard(
                            item = item,
                            actionsEnabled = !state.isBusy,
                            onApprove = {
                                val now = System.currentTimeMillis()
                                if (!state.isBusy && now - lastActionTapMs >= 600L) {
                                    lastActionTapMs = now
                                    onApproveWithBiometrics(item.approvalId)
                                }
                            },
                            onDeny = {
                                val now = System.currentTimeMillis()
                                if (!state.isBusy && now - lastActionTapMs >= 600L) {
                                    lastActionTapMs = now
                                    onRejectWithBiometrics(item.approvalId)
                                }
                            }
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun ApprovalCard(
    item: ApprovalSummary,
    actionsEnabled: Boolean,
    onApprove: () -> Unit,
    onDeny: () -> Unit
) {
    val isDestructive = item.scope.equals("destructive", ignoreCase = true)
    val scopeTone = if (isDestructive) StatusTone.Destructive else StatusTone.Pending
    val statusTone = when (item.status.lowercase(Locale.ROOT)) {
        "pending" -> StatusTone.Pending
        "approved" -> StatusTone.Healthy
        "denied" -> StatusTone.Destructive
        "expired" -> StatusTone.Degraded
        else -> StatusTone.Neutral
    }
    val ext = MaterialTheme.extendedColors

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = Dimens.CardShape,
        colors = CardDefaults.cardColors(
            containerColor = if (isDestructive && item.status == "pending") {
                ext.destructive.container.copy(alpha = 0.35f)
            } else {
                MaterialTheme.colorScheme.surfaceContainer
            }
        )
    ) {
        Column(
            modifier = Modifier.padding(Dimens.CardPadding),
            verticalArrangement = Arrangement.spacedBy(Dimens.Space1)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = item.action,
                    style = MaterialTheme.typography.titleMedium,
                    modifier = Modifier.weight(1f)
                )
                Row(horizontalArrangement = Arrangement.spacedBy(Dimens.ChipGap)) {
                    StatusChip(
                        label = stringResource(
                            if (isDestructive) R.string.appr_scope_destructive else R.string.appr_scope_write
                        ),
                        tone = scopeTone
                    )
                    StatusChip(label = item.status, tone = statusTone)
                }
            }

            Text(
                text = stringResource(R.string.appr_id_fmt, item.approvalId),
                style = ProxyBridgeTextStyles.MonospaceMeta,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Text(
                text = stringResource(R.string.appr_target_actor_fmt, item.targetRef, item.requestedBy),
                style = MaterialTheme.typography.bodySmall
            )
            Text(
                text = stringResource(
                    R.string.label_params_hash_fmt,
                    truncateParamsHash(item.paramsHash)
                ),
                style = ProxyBridgeTextStyles.MonospaceMeta
            )
            Text(
                text = stringResource(R.string.label_expires_at_fmt, item.expiresAt),
                style = ProxyBridgeTextStyles.MonospaceMeta,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            if (item.status == "pending") {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(Dimens.RowGap)
                ) {
                    val approveColors = if (isDestructive) {
                        ButtonDefaults.buttonColors(
                            containerColor = ext.destructive.container,
                            contentColor = ext.destructive.onContainer
                        )
                    } else {
                        ButtonDefaults.buttonColors()
                    }
                    Button(
                        onClick = onApprove,
                        enabled = actionsEnabled,
                        colors = approveColors,
                        modifier = Modifier
                            .weight(1f)
                            .defaultMinSize(minHeight = Dimens.MinTouchTarget)
                    ) {
                        Icon(Icons.Filled.Check, contentDescription = null)
                        Spacer(Modifier.width(Dimens.SpaceHalf))
                        Text(stringResource(R.string.appr_action_approve))
                    }
                    OutlinedButton(
                        onClick = onDeny,
                        enabled = actionsEnabled,
                        modifier = Modifier
                            .weight(1f)
                            .defaultMinSize(minHeight = Dimens.MinTouchTarget)
                    ) {
                        Icon(Icons.Filled.Close, contentDescription = null)
                        Spacer(Modifier.width(Dimens.SpaceHalf))
                        Text(stringResource(R.string.appr_action_deny))
                    }
                }
            }
        }
    }
}
