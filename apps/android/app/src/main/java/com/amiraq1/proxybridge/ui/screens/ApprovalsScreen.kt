package com.amiraq1.proxybridge.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ErrorOutline
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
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
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.tooling.preview.Preview
import com.amiraq1.proxybridge.R
import com.amiraq1.proxybridge.model.ApprovalSummary
import com.amiraq1.proxybridge.ui.ProxyBridgeUiState
import com.amiraq1.proxybridge.ui.components.EmptyState
import com.amiraq1.proxybridge.ui.components.HandleText
import com.amiraq1.proxybridge.ui.components.ProxyBridgeCard
import com.amiraq1.proxybridge.ui.components.StatusChip
import com.amiraq1.proxybridge.ui.components.StatusTone
import com.amiraq1.proxybridge.ui.formatOperatorTimestamp
import com.amiraq1.proxybridge.ui.humanizeAction
import com.amiraq1.proxybridge.ui.theme.Dimens
import com.amiraq1.proxybridge.ui.theme.ProxyBridgeTextStyles
import com.amiraq1.proxybridge.ui.theme.ProxyBridgeTheme
import com.amiraq1.proxybridge.ui.truncateHandle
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
                ProxyBridgeCard {
                    Text(
                        text = stringResource(R.string.nav_approvals),
                        style = MaterialTheme.typography.titleMedium
                    )
                }
            }

            is ApprovalsUiState.Error -> {
                EmptyState(
                    icon = Icons.Filled.ErrorOutline,
                    title = ui.message,
                    helper = stringResource(R.string.appr_empty_pending_helper)
                )
            }

            is ApprovalsUiState.Empty -> {
                val showHistoryButton = ui.filter == ApprovalFilter.Pending && ui.totalCount > 0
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
                    ),
                    actionLabel = if (showHistoryButton) stringResource(R.string.appr_empty_action_show_all) else null,
                    onAction = if (showHistoryButton) ({ filter = ApprovalFilter.All }) else null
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
                            onReject = {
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

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ApprovalCard(
    item: ApprovalSummary,
    actionsEnabled: Boolean,
    onApprove: () -> Unit,
    onReject: () -> Unit
) {
    val isPending = item.status.equals("pending", ignoreCase = true)
    val isDestructive = item.scope.equals("destructive", ignoreCase = true)
    val scopeTone = if (isDestructive) StatusTone.Destructive else StatusTone.Pending
    val statusTone = when (item.status.lowercase(Locale.ROOT)) {
        "pending" -> StatusTone.Pending
        "approved" -> StatusTone.Healthy
        "denied" -> StatusTone.Destructive
        "expired" -> StatusTone.Degraded
        else -> StatusTone.Neutral
    }
    val cardTone = when {
        isPending && isDestructive -> StatusTone.Destructive
        isPending -> StatusTone.Pending
        else -> null
    }

    ProxyBridgeCard(tone = cardTone) {
        Column(verticalArrangement = Arrangement.spacedBy(Dimens.Space1)) {
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalArrangement = Arrangement.spacedBy(Dimens.ChipGap)
            ) {
                Text(
                    text = humanizeAction(item.action),
                    style = MaterialTheme.typography.titleMedium,
                    modifier = Modifier.padding(end = Dimens.Space1)
                )
                Row(horizontalArrangement = Arrangement.spacedBy(Dimens.ChipGap)) {
                    StatusChip(
                        label = stringResource(
                            if (isDestructive) R.string.appr_scope_destructive else R.string.appr_scope_write
                        ),
                        tone = scopeTone,
                        icon = if (isDestructive) Icons.Filled.Warning else null
                    )
                    StatusChip(label = item.status, tone = statusTone)
                }
            }

            Text(
                text = stringResource(R.string.appr_target_fmt, truncateHandle(item.targetRef)),
                style = MaterialTheme.typography.bodyMedium
            )
            Text(
                text = stringResource(R.string.appr_requester_fmt, item.requestedBy),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Text(
                text = stringResource(
                    R.string.appr_expires_fmt,
                    formatOperatorTimestamp(item.expiresAt)
                ),
                style = ProxyBridgeTextStyles.MonospaceMeta,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(Dimens.ChipGap),
                verticalArrangement = Arrangement.spacedBy(Dimens.SpaceHalf)
            ) {
                HandleText(
                    label = stringResource(R.string.appr_id_label),
                    value = item.approvalId
                )
                HandleText(
                    label = stringResource(R.string.appr_hash_label),
                    value = item.paramsHash
                )
            }

            if (isPending) {
                Text(
                    text = stringResource(R.string.appr_next_step_pending),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                // FlowRow wraps cleanly at 1.3x font scale on narrow phones without button clipping.
                FlowRow(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = Dimens.SpaceHalf),
                    horizontalArrangement = Arrangement.spacedBy(Dimens.RowGap),
                    verticalArrangement = Arrangement.spacedBy(Dimens.Space1)
                ) {
                    val approveColors = if (isDestructive) {
                        ButtonDefaults.buttonColors(
                            containerColor = MaterialTheme.colorScheme.error,
                            contentColor = MaterialTheme.colorScheme.onError
                        )
                    } else {
                        ButtonDefaults.buttonColors()
                    }
                    Button(
                        onClick = onApprove,
                        enabled = actionsEnabled,
                        colors = approveColors,
                        modifier = Modifier.defaultMinSize(minHeight = Dimens.MinTouchTarget)
                    ) {
                        Icon(
                            Icons.Filled.Check,
                            contentDescription = null,
                            modifier = Modifier.size(Dimens.IconSmall)
                        )
                        Spacer(Modifier.width(Dimens.SpaceHalf))
                        Text(stringResource(R.string.appr_action_approve))
                    }
                    OutlinedButton(
                        onClick = onReject,
                        enabled = actionsEnabled,
                        border = BorderStroke(Dimens.BorderWidth, MaterialTheme.colorScheme.outline),
                        colors = ButtonDefaults.outlinedButtonColors(
                            contentColor = MaterialTheme.colorScheme.onSurface
                        ),
                        modifier = Modifier.defaultMinSize(minHeight = Dimens.MinTouchTarget)
                    ) {
                        Icon(
                            Icons.Filled.Close,
                            contentDescription = null,
                            modifier = Modifier.size(Dimens.IconSmall)
                        )
                        Spacer(Modifier.width(Dimens.SpaceHalf))
                        Text(stringResource(R.string.appr_action_deny))
                    }
                }
            }
        }
    }
}

@Preview(showBackground = true)
@Composable
private fun ApprovalsMixedScopePreview() {
    ProxyBridgeTheme {
        ApprovalsScreen(
            state = ProxyBridgeUiState(
                hasLoadedInitial = true,
                approvals = listOf(
                    ApprovalSummary(
                        approvalId = "apr_0195a8f29b417d9c",
                        action = "proxy.delete",
                        scope = "destructive",
                        targetRef = "px_0195a8f29b417d9c",
                        paramsHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                        requestedBy = "mcp:agent",
                        status = "pending",
                        createdAt = "2026-12-08T10:00:00Z",
                        expiresAt = "2026-12-08T10:15:00Z"
                    ),
                    ApprovalSummary(
                        approvalId = "apr_0195a8f20002",
                        action = "proxy.create",
                        scope = "write",
                        targetRef = "prv_ur_01",
                        paramsHash = "abcdef0123456789abcdef0123456789abcdef01",
                        requestedBy = "mcp:agent",
                        status = "pending",
                        createdAt = "2026-12-08T10:01:00Z",
                        expiresAt = "2026-12-08T10:16:00Z"
                    )
                )
            ),
            onApproveWithBiometrics = {},
            onRejectWithBiometrics = {}
        )
    }
}
