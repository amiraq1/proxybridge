package com.amiraq1.proxybridge.ui

import androidx.annotation.StringRes
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.PlainTooltip
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TooltipBox
import androidx.compose.material3.TooltipDefaults
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.rememberTooltipState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.amiraq1.proxybridge.R
import com.amiraq1.proxybridge.ui.components.LoadingBar
import com.amiraq1.proxybridge.ui.theme.Dimens
import com.amiraq1.proxybridge.ui.theme.ProxyBridgeTextStyles

enum class NavDestination(
    @StringRes val barLabelRes: Int,
    @StringRes val titleRes: Int,
    val icon: ImageVector
) {
    Dashboard(R.string.nav_dashboard, R.string.nav_dashboard, Icons.Filled.Home),
    Providers(R.string.nav_providers, R.string.nav_providers, Icons.Filled.Public),
    Proxies(R.string.nav_proxies, R.string.nav_proxies, Icons.Filled.Hub),
    Diagnostics(R.string.nav_diag_short, R.string.nav_diagnostics, Icons.Filled.Speed),
    Approvals(R.string.nav_approvals, R.string.nav_approvals, Icons.Filled.VerifiedUser)
}

@Composable
fun ProxyBridgeShell(
    state: ProxyBridgeUiState,
    currentTab: NavDestination,
    onSelectTab: (NavDestination) -> Unit,
    onRefresh: () -> Unit,
    externalFeedback: String?,
    onFeedbackConsumed: () -> Unit,
    onConfirmActiveChallenge: () -> Unit,
    onDeferActiveChallenge: () -> Unit,
    content: @Composable (NavDestination) -> Unit
) {
    val snackbarHostState = remember { SnackbarHostState() }
    var showScopeDialog by rememberSaveable { mutableStateOf(false) }

    LaunchedEffect(state.bannerMessage, state.errorMessage, externalFeedback) {
        val rawMsg = externalFeedback ?: state.errorMessage ?: state.bannerMessage
        if (rawMsg != null) {
            snackbarHostState.showSnackbar(sanitizeFeedbackMessage(rawMsg))
            onFeedbackConsumed()
        }
    }

    val pendingCount = state.status?.pendingApprovals ?: state.approvals.count { it.status == "pending" }

    Scaffold(
        topBar = {
            ProxyBridgeTopBar(
                title = stringResource(currentTab.titleRes),
                isRefreshing = state.isRefreshing,
                isBusy = state.isBusy,
                onRefresh = onRefresh,
                onOpenScopeInfo = { showScopeDialog = true }
            )
        },
        snackbarHost = { SnackbarHost(snackbarHostState) },
        bottomBar = {
            ProxyBridgeBottomBar(
                currentTab = currentTab,
                pendingCount = pendingCount,
                onSelectTab = onSelectTab
            )
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
        ) {
            LoadingBar(visible = state.isBusy)
            content(currentTab)
        }
    }

    if (showScopeDialog) {
        SecurityScopeDialog(onDismiss = { showScopeDialog = false })
    }

    state.activeChallenge?.let { challenge ->
        PendingChallengeDialog(
            challenge = challenge,
            onConfirmBiometric = onConfirmActiveChallenge,
            onDefer = onDeferActiveChallenge
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ProxyBridgeTopBar(
    title: String,
    isRefreshing: Boolean,
    isBusy: Boolean,
    onRefresh: () -> Unit,
    onOpenScopeInfo: () -> Unit
) {
    val refreshLabel = stringResource(R.string.action_refresh)
    val scopeLabel = stringResource(R.string.action_security_scope)

    TopAppBar(
        title = {
            Text(
                text = title,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        },
        actions = {
            TooltipBox(
                positionProvider = TooltipDefaults.rememberPlainTooltipPositionProvider(),
                tooltip = { PlainTooltip { Text(refreshLabel) } },
                state = rememberTooltipState()
            ) {
                IconButton(
                    onClick = onRefresh,
                    enabled = !isBusy && !isRefreshing,
                    modifier = Modifier.defaultMinSize(
                        minWidth = Dimens.MinTouchTarget,
                        minHeight = Dimens.MinTouchTarget
                    )
                ) {
                    if (isRefreshing) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(Dimens.ProgressSpinnerSmall),
                            strokeWidth = 2.dp
                        )
                    } else {
                        Icon(
                            imageVector = Icons.Filled.Refresh,
                            contentDescription = refreshLabel
                        )
                    }
                }
            }

            TooltipBox(
                positionProvider = TooltipDefaults.rememberPlainTooltipPositionProvider(),
                tooltip = { PlainTooltip { Text(scopeLabel) } },
                state = rememberTooltipState()
            ) {
                IconButton(
                    onClick = onOpenScopeInfo,
                    modifier = Modifier.defaultMinSize(
                        minWidth = Dimens.MinTouchTarget,
                        minHeight = Dimens.MinTouchTarget
                    )
                ) {
                    Icon(
                        imageVector = Icons.Filled.Info,
                        contentDescription = scopeLabel
                    )
                }
            }
        }
    )
}

@Composable
private fun ProxyBridgeBottomBar(
    currentTab: NavDestination,
    pendingCount: Int,
    onSelectTab: (NavDestination) -> Unit
) {
    NavigationBar {
        NavDestination.entries.forEach { dest ->
            val shortLabel = stringResource(dest.barLabelRes)
            val fullTitle = stringResource(dest.titleRes)
            NavigationBarItem(
                selected = currentTab == dest,
                onClick = { onSelectTab(dest) },
                modifier = Modifier
                    .testTag("nav_${dest.name.lowercase()}")
                    .semantics { contentDescription = fullTitle },
                icon = {
                    if (dest == NavDestination.Approvals && pendingCount > 0) {
                        BadgedBox(badge = { Badge { Text(pendingCount.toString()) } }) {
                            Icon(dest.icon, contentDescription = null)
                        }
                    } else {
                        Icon(dest.icon, contentDescription = null)
                    }
                },
                label = {
                    Text(
                        text = shortLabel,
                        maxLines = 1,
                        softWrap = false,
                        overflow = TextOverflow.Ellipsis,
                        style = MaterialTheme.typography.labelSmall.copy(
                            fontSize = Dimens.NavLabelSize
                        ),
                        modifier = Modifier.testTag("nav_label_${dest.name.lowercase()}")
                    )
                }
            )
        }
    }
}

@Composable
private fun SecurityScopeDialog(onDismiss: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        shape = Dimens.DialogShape,
        title = { Text(stringResource(R.string.dialog_scope_title)) },
        text = {
            Column {
                Text(
                    text = stringResource(R.string.scope_note_heading),
                    style = MaterialTheme.typography.titleMedium
                )
                Text(
                    text = stringResource(R.string.scope_note_body),
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.padding(top = Dimens.Space1)
                )
            }
        },
        confirmButton = {
            TextButton(
                onClick = onDismiss,
                modifier = Modifier.defaultMinSize(minHeight = Dimens.MinTouchTarget)
            ) {
                Text(stringResource(R.string.action_close))
            }
        }
    )
}

@Composable
private fun PendingChallengeDialog(
    challenge: PendingChallengeOperation,
    onConfirmBiometric: () -> Unit,
    onDefer: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDefer,
        shape = Dimens.DialogShape,
        title = { Text(stringResource(R.string.dialog_biometric_approval_title)) },
        text = {
            Column {
                Text(challenge.description, style = MaterialTheme.typography.bodyMedium)
                Text(
                    text = stringResource(
                        R.string.label_action_scope_fmt,
                        challenge.approval.action,
                        challenge.approval.scope
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(top = Dimens.Space1)
                )
                Text(
                    text = stringResource(
                        R.string.label_params_hash_fmt,
                        truncateParamsHash(challenge.approval.paramsHash)
                    ),
                    style = ProxyBridgeTextStyles.MonospaceMeta
                )
                Text(
                    text = stringResource(R.string.label_expires_at_fmt, challenge.approval.expiresAt),
                    style = ProxyBridgeTextStyles.MonospaceMeta
                )
            }
        },
        confirmButton = {
            Button(
                onClick = onConfirmBiometric,
                modifier = Modifier.defaultMinSize(minHeight = Dimens.MinTouchTarget)
            ) {
                Text(stringResource(R.string.action_confirm_biometrics))
            }
        },
        dismissButton = {
            TextButton(
                onClick = onDefer,
                modifier = Modifier.defaultMinSize(minHeight = Dimens.MinTouchTarget)
            ) {
                Text(stringResource(R.string.action_defer_approvals))
            }
        }
    )
}
