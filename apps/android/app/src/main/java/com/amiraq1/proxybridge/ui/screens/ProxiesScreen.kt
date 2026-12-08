package com.amiraq1.proxybridge.ui.screens

import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.ErrorOutline
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import com.amiraq1.proxybridge.R
import com.amiraq1.proxybridge.model.ProviderSummary
import com.amiraq1.proxybridge.model.ProxySummary
import com.amiraq1.proxybridge.model.ProxyTestResult
import com.amiraq1.proxybridge.ui.ProxyBridgeUiState
import com.amiraq1.proxybridge.ui.components.ConfirmDialog
import com.amiraq1.proxybridge.ui.components.EmptyState
import com.amiraq1.proxybridge.ui.components.ProtocolPill
import com.amiraq1.proxybridge.ui.components.StatusChip
import com.amiraq1.proxybridge.ui.components.StatusTone
import com.amiraq1.proxybridge.ui.theme.Dimens
import com.amiraq1.proxybridge.ui.theme.ProxyBridgeTextStyles
import java.util.Locale

enum class ProxyProviderFilter(val kindKey: String?) {
    All(null),
    URnetwork("urnetwork"),
    Standard("standard"),
    WireGuard("wireguard")
}

sealed interface ProxiesUiState {
    data object Loading : ProxiesUiState
    data class Empty(val selectedFilter: ProxyProviderFilter, val hasAnyProxies: Boolean) : ProxiesUiState
    data class Content(
        val proxies: List<ProxySummary>,
        val selectedFilter: ProxyProviderFilter,
        val lastTestResult: ProxyTestResult?
    ) : ProxiesUiState

    data class Error(val message: String) : ProxiesUiState
}

fun filterProxies(
    proxies: List<ProxySummary>,
    providers: List<ProviderSummary>,
    filter: ProxyProviderFilter
): List<ProxySummary> {
    val active = proxies.filter { it.status != "deleted" }
    val targetKind = filter.kindKey ?: return active
    val kindByProviderId = providers.associate { it.id to it.kind.lowercase(Locale.ROOT) }
    return active.filter { px ->
        val kind = kindByProviderId[px.providerId]
        if (kind != null) {
            kind == targetKind
        } else if (targetKind == "wireguard") {
            px.protocol.equals("wireguard", ignoreCase = true)
        } else {
            false
        }
    }
}

fun toProxiesUiState(
    state: ProxyBridgeUiState,
    filter: ProxyProviderFilter
): ProxiesUiState {
    val activeAll = state.proxies.filter { it.status != "deleted" }
    if (!state.hasLoadedInitial && activeAll.isEmpty() && state.isBusy) {
        return ProxiesUiState.Loading
    }
    if (activeAll.isEmpty() && state.errorMessage != null) {
        return ProxiesUiState.Error(state.errorMessage)
    }
    val filtered = filterProxies(state.proxies, state.providers, filter)
    if (filtered.isEmpty()) {
        return ProxiesUiState.Empty(selectedFilter = filter, hasAnyProxies = activeAll.isNotEmpty())
    }
    return ProxiesUiState.Content(
        proxies = filtered,
        selectedFilter = filter,
        lastTestResult = state.lastProxyTest
    )
}

@Composable
fun ProxiesScreen(
    state: ProxyBridgeUiState,
    onCreateHTTPSProxy: (providerId: String, label: String, locationCode: String, uniqueExit: Boolean) -> Unit,
    onImportStandardProxy: (providerId: String, label: String, proxyUrl: String) -> Unit,
    onImportWireGuardProfile: (providerId: String, label: String, confText: String) -> Unit,
    onTestProxy: (proxyId: String) -> Unit,
    onDeleteProxy: (proxyId: String) -> Unit,
    modifier: Modifier = Modifier
) {
    var selectedFilter by rememberSaveable { mutableStateOf(ProxyProviderFilter.All) }
    var showCreateDialog by rememberSaveable { mutableStateOf(false) }
    var showImportDialog by rememberSaveable { mutableStateOf(false) }
    var pendingDeleteProxyId by rememberSaveable { mutableStateOf<String?>(null) }

    val providers = state.providers
    val ui = toProxiesUiState(state, selectedFilter)

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(horizontal = Dimens.ScreenHorizontal, vertical = Dimens.ScreenVertical),
        verticalArrangement = Arrangement.spacedBy(Dimens.CardGap)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(Dimens.RowGap)
        ) {
            Button(
                onClick = { showCreateDialog = true },
                enabled = !state.isBusy && providers.any { it.kind.equals("urnetwork", ignoreCase = true) },
                modifier = Modifier.defaultMinSize(minHeight = Dimens.MinTouchTarget)
            ) {
                Icon(Icons.Filled.Add, contentDescription = null)
                Spacer(Modifier.width(Dimens.SpaceHalf))
                Text(stringResource(R.string.proxy_action_create_https))
            }
            OutlinedButton(
                onClick = { showImportDialog = true },
                enabled = !state.isBusy && providers.any {
                    it.kind.equals("standard", ignoreCase = true) ||
                        it.kind.equals("wireguard", ignoreCase = true)
                },
                modifier = Modifier.defaultMinSize(minHeight = Dimens.MinTouchTarget)
            ) {
                Text(stringResource(R.string.proxy_action_import))
            }
        }

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(Dimens.ChipGap)
        ) {
            listOf(
                ProxyProviderFilter.All to stringResource(R.string.proxy_filter_all),
                ProxyProviderFilter.URnetwork to stringResource(R.string.prov_kind_urnetwork),
                ProxyProviderFilter.Standard to stringResource(R.string.prov_kind_standard),
                ProxyProviderFilter.WireGuard to stringResource(R.string.prov_kind_wireguard)
            ).forEach { (filter, label) ->
                FilterChip(
                    selected = selectedFilter == filter,
                    onClick = { selectedFilter = filter },
                    label = { Text(label) }
                )
            }
        }

        when (ui) {
            ProxiesUiState.Loading -> {
                Text(
                    text = stringResource(R.string.nav_proxies),
                    style = MaterialTheme.typography.titleMedium
                )
            }

            is ProxiesUiState.Error -> {
                EmptyState(
                    icon = Icons.Filled.ErrorOutline,
                    title = ui.message,
                    helper = stringResource(R.string.proxy_empty_all_helper)
                )
            }

            is ProxiesUiState.Empty -> {
                EmptyState(
                    icon = Icons.Filled.Hub,
                    title = stringResource(
                        if (ui.hasAnyProxies) R.string.proxy_empty_filtered_title else R.string.proxy_empty_all_title
                    ),
                    helper = stringResource(
                        if (ui.hasAnyProxies) R.string.proxy_empty_filtered_helper else R.string.proxy_empty_all_helper
                    )
                )
            }

            is ProxiesUiState.Content -> {
                ui.lastTestResult?.let { test ->
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        shape = Dimens.CardShape,
                        colors = CardDefaults.cardColors(
                            containerColor = MaterialTheme.colorScheme.surfaceContainerHigh
                        )
                    ) {
                        Column(
                            modifier = Modifier.padding(Dimens.CardPadding),
                            verticalArrangement = Arrangement.spacedBy(Dimens.SpaceHalf)
                        ) {
                            Text(
                                text = stringResource(R.string.proxy_last_test_title_fmt, test.proxyId),
                                style = MaterialTheme.typography.labelLarge
                            )
                            Text(
                                text = stringResource(
                                    R.string.proxy_last_test_metrics_fmt,
                                    test.reachable,
                                    test.latencyMs,
                                    test.exitIp ?: stringResource(R.string.proxy_not_available)
                                ),
                                style = ProxyBridgeTextStyles.NumericBody
                            )
                        }
                    }
                }

                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(bottom = Dimens.Space2),
                    verticalArrangement = Arrangement.spacedBy(Dimens.CardGap)
                ) {
                    items(ui.proxies, key = { it.proxyId }) { proxy ->
                        ProxyCard(
                            proxy = proxy,
                            isBusy = state.isBusy,
                            onTest = { onTestProxy(proxy.proxyId) },
                            onDeleteRequest = { pendingDeleteProxyId = proxy.proxyId }
                        )
                    }
                }
            }
        }
    }

    if (showCreateDialog) {
        val urProviders = providers.filter { it.kind.equals("urnetwork", ignoreCase = true) }
        CreateHTTPSProxyDialog(
            providers = urProviders,
            onDismiss = { showCreateDialog = false },
            onCreate = { provId, label, loc, unique ->
                showCreateDialog = false
                onCreateHTTPSProxy(provId, label, loc, unique)
            }
        )
    }

    if (showImportDialog) {
        val importProviders = providers.filter {
            it.kind.equals("standard", ignoreCase = true) ||
                it.kind.equals("wireguard", ignoreCase = true)
        }
        ImportResourceDialog(
            providers = importProviders,
            onDismiss = { showImportDialog = false },
            onImportStandard = { provId, label, url ->
                showImportDialog = false
                onImportStandardProxy(provId, label, url)
            },
            onImportWireGuard = { provId, label, conf ->
                showImportDialog = false
                onImportWireGuardProfile(provId, label, conf)
            }
        )
    }

    pendingDeleteProxyId?.let { targetId ->
        ConfirmDialog(
            title = stringResource(R.string.proxy_delete_dialog_title),
            message = stringResource(R.string.proxy_delete_dialog_msg_fmt, targetId),
            confirmLabel = stringResource(R.string.proxy_action_request_delete),
            dismissLabel = stringResource(R.string.action_cancel),
            isDestructive = true,
            onConfirm = {
                pendingDeleteProxyId = null
                onDeleteProxy(targetId)
            },
            onDismiss = { pendingDeleteProxyId = null }
        )
    }
}

@Composable
private fun ProxyCard(
    proxy: ProxySummary,
    isBusy: Boolean,
    onTest: () -> Unit,
    onDeleteRequest: () -> Unit
) {
    val statusTone = when (proxy.status.lowercase(Locale.ROOT)) {
        "active" -> StatusTone.Healthy
        "provisioning" -> StatusTone.Pending
        "error", "drifted" -> StatusTone.Destructive
        else -> StatusTone.Neutral
    }

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = Dimens.CardShape,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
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
                ProtocolPill(protocol = proxy.protocol)
                StatusChip(label = proxy.status, tone = statusTone)
            }

            Text(
                text = proxy.label?.ifBlank { proxy.proxyId } ?: proxy.proxyId,
                style = MaterialTheme.typography.titleMedium
            )
            Text(
                text = stringResource(R.string.proxy_meta_fmt, proxy.proxyId, proxy.correlationTag),
                style = ProxyBridgeTextStyles.MonospaceMeta,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            proxy.locationCode?.takeIf { it.isNotBlank() }?.let { loc ->
                Text(
                    text = stringResource(R.string.proxy_location_fmt, loc),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                if (!proxy.protocol.equals("wireguard", ignoreCase = true)) {
                    FilledTonalButton(
                        onClick = onTest,
                        enabled = !isBusy,
                        modifier = Modifier.defaultMinSize(minHeight = Dimens.MinTouchTarget)
                    ) {
                        Icon(Icons.Filled.PlayArrow, contentDescription = null)
                        Spacer(Modifier.width(Dimens.SpaceHalf))
                        Text(stringResource(R.string.proxy_action_test))
                    }
                } else {
                    Spacer(Modifier.width(Dimens.Space1))
                }

                IconButton(
                    onClick = onDeleteRequest,
                    enabled = !isBusy,
                    modifier = Modifier.defaultMinSize(
                        minWidth = Dimens.MinTouchTarget,
                        minHeight = Dimens.MinTouchTarget
                    )
                ) {
                    Icon(
                        imageVector = Icons.Filled.Delete,
                        contentDescription = stringResource(R.string.cd_delete_proxy_fmt, proxy.proxyId),
                        tint = MaterialTheme.colorScheme.error
                    )
                }
            }
        }
    }
}

@Composable
private fun CreateHTTPSProxyDialog(
    providers: List<ProviderSummary>,
    onDismiss: () -> Unit,
    onCreate: (providerId: String, label: String, locationCode: String, uniqueExit: Boolean) -> Unit
) {
    var selectedProviderId by remember { mutableStateOf(providers.firstOrNull()?.id.orEmpty()) }
    var label by remember { mutableStateOf("") }
    var location by remember { mutableStateOf("") }
    var uniqueExit by remember { mutableStateOf(false) }

    AlertDialog(
        onDismissRequest = onDismiss,
        shape = Dimens.DialogShape,
        title = { Text(stringResource(R.string.proxy_create_dialog_title)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(Dimens.Space1)) {
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(Dimens.ChipGap)
                ) {
                    providers.forEach { p ->
                        FilterChip(
                            selected = selectedProviderId == p.id,
                            onClick = { selectedProviderId = p.id },
                            label = { Text(p.displayName) }
                        )
                    }
                }
                OutlinedTextField(
                    value = label,
                    onValueChange = { label = it },
                    label = { Text(stringResource(R.string.proxy_field_label)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = location,
                    onValueChange = { location = it },
                    label = { Text(stringResource(R.string.proxy_field_location)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.defaultMinSize(minHeight = Dimens.MinTouchTarget)
                ) {
                    Checkbox(checked = uniqueExit, onCheckedChange = { uniqueExit = it })
                    Text(stringResource(R.string.proxy_field_unique_exit))
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { onCreate(selectedProviderId, label.trim(), location.trim(), uniqueExit) },
                enabled = selectedProviderId.isNotBlank() && label.isNotBlank(),
                modifier = Modifier.defaultMinSize(minHeight = Dimens.MinTouchTarget)
            ) {
                Text(stringResource(R.string.proxy_action_create))
            }
        },
        dismissButton = {
            TextButton(
                onClick = onDismiss,
                modifier = Modifier.defaultMinSize(minHeight = Dimens.MinTouchTarget)
            ) {
                Text(stringResource(R.string.action_cancel))
            }
        }
    )
}

@Composable
private fun ImportResourceDialog(
    providers: List<ProviderSummary>,
    onDismiss: () -> Unit,
    onImportStandard: (providerId: String, label: String, proxyUrl: String) -> Unit,
    onImportWireGuard: (providerId: String, label: String, confText: String) -> Unit
) {
    var selectedProviderId by remember { mutableStateOf(providers.firstOrNull()?.id.orEmpty()) }
    var label by remember { mutableStateOf("") }
    var payload by remember { mutableStateOf("") }
    var secretVisible by remember { mutableStateOf(false) }

    val selectedProvider = providers.firstOrNull { it.id == selectedProviderId } ?: providers.firstOrNull()
    val isWg = selectedProvider?.kind.equals("wireguard", ignoreCase = true)

    AlertDialog(
        onDismissRequest = {
            payload = ""
            onDismiss()
        },
        shape = Dimens.DialogShape,
        title = { Text(stringResource(R.string.proxy_import_dialog_title)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(Dimens.Space1)) {
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(Dimens.ChipGap)
                ) {
                    providers.forEach { p ->
                        FilterChip(
                            selected = selectedProvider?.id == p.id,
                            onClick = { selectedProviderId = p.id },
                            label = {
                                Text(
                                    stringResource(
                                        R.string.proxy_import_provider_chip_fmt,
                                        p.displayName,
                                        p.kind
                                    )
                                )
                            }
                        )
                    }
                }
                OutlinedTextField(
                    value = label,
                    onValueChange = { label = it },
                    label = { Text(stringResource(R.string.proxy_field_label)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = payload,
                    onValueChange = { payload = it },
                    label = {
                        Text(
                            stringResource(
                                if (isWg) R.string.proxy_field_wg_conf else R.string.proxy_field_std_url
                            )
                        )
                    },
                    visualTransformation = if (secretVisible) {
                        VisualTransformation.None
                    } else {
                        PasswordVisualTransformation()
                    },
                    trailingIcon = {
                        IconButton(
                            onClick = { secretVisible = !secretVisible },
                            modifier = Modifier.defaultMinSize(
                                minWidth = Dimens.MinTouchTarget,
                                minHeight = Dimens.MinTouchTarget
                            )
                        ) {
                            Icon(
                                imageVector = if (secretVisible) Icons.Filled.VisibilityOff else Icons.Filled.Visibility,
                                contentDescription = stringResource(
                                    if (secretVisible) R.string.cd_hide_secret else R.string.cd_show_secret
                                )
                            )
                        }
                    },
                    minLines = if (isWg) 4 else 1,
                    modifier = Modifier.fillMaxWidth()
                )
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    val p = selectedProvider ?: return@Button
                    val secretPayload = payload
                    payload = ""
                    if (p.kind.equals("wireguard", ignoreCase = true)) {
                        onImportWireGuard(p.id, label.trim(), secretPayload)
                    } else {
                        onImportStandard(p.id, label.trim(), secretPayload.trim())
                    }
                },
                enabled = selectedProvider != null && label.isNotBlank() && payload.isNotBlank(),
                modifier = Modifier.defaultMinSize(minHeight = Dimens.MinTouchTarget)
            ) {
                Text(stringResource(R.string.proxy_action_import_confirm))
            }
        },
        dismissButton = {
            TextButton(
                onClick = {
                    payload = ""
                    onDismiss()
                },
                modifier = Modifier.defaultMinSize(minHeight = Dimens.MinTouchTarget)
            ) {
                Text(stringResource(R.string.action_cancel))
            }
        }
    )
}
