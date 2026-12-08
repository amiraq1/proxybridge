package com.amiraq1.proxybridge.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.ErrorOutline
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.tooling.preview.Preview
import com.amiraq1.proxybridge.R
import com.amiraq1.proxybridge.model.ProviderSummary
import com.amiraq1.proxybridge.ui.ProxyBridgeUiState
import com.amiraq1.proxybridge.ui.components.EmptyState
import com.amiraq1.proxybridge.ui.components.HandleText
import com.amiraq1.proxybridge.ui.components.ProtocolPill
import com.amiraq1.proxybridge.ui.components.ProxyBridgeCard
import com.amiraq1.proxybridge.ui.components.StatusChip
import com.amiraq1.proxybridge.ui.components.StatusTone
import com.amiraq1.proxybridge.ui.theme.Dimens
import com.amiraq1.proxybridge.ui.theme.ProxyBridgeTheme
import java.util.Locale

sealed interface ProvidersUiState {
    data object Loading : ProvidersUiState
    data object Empty : ProvidersUiState
    data class Content(val providers: List<ProviderSummary>) : ProvidersUiState
    data class Error(val message: String) : ProvidersUiState
}

fun toProvidersUiState(state: ProxyBridgeUiState): ProvidersUiState {
    if (!state.hasLoadedInitial && state.providers.isEmpty() && state.isBusy) {
        return ProvidersUiState.Loading
    }
    if (state.providers.isEmpty() && state.errorMessage != null) {
        return ProvidersUiState.Error(state.errorMessage)
    }
    if (state.providers.isEmpty()) {
        return ProvidersUiState.Empty
    }
    return ProvidersUiState.Content(state.providers)
}

fun isProviderInputValid(kind: String, displayName: String, token: String): Boolean {
    if (displayName.isBlank()) return false
    if (kind == "urnetwork" && token.isBlank()) return false
    return true
}

@Composable
fun ProvidersScreen(
    state: ProxyBridgeUiState,
    onAddURnetwork: (displayName: String, token: String) -> Unit,
    onAddLocalProvider: (kind: String, displayName: String) -> Unit,
    modifier: Modifier = Modifier
) {
    var showAddSheet by rememberSaveable { mutableStateOf(false) }
    val listState = rememberLazyListState()
    val fabExpanded by remember {
        derivedStateOf {
            listState.firstVisibleItemIndex == 0 && listState.firstVisibleItemScrollOffset < 20
        }
    }

    Box(modifier = modifier.fillMaxSize()) {
        when (val ui = toProvidersUiState(state)) {
            ProvidersUiState.Loading -> {
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(horizontal = Dimens.ScreenHorizontal, vertical = Dimens.ScreenVertical)
                ) {
                    ProxyBridgeCard {
                        Text(
                            text = stringResource(R.string.nav_providers),
                            style = MaterialTheme.typography.titleMedium
                        )
                    }
                }
            }

            ProvidersUiState.Empty -> {
                EmptyState(
                    icon = Icons.Filled.Public,
                    title = stringResource(R.string.prov_empty_title),
                    helper = stringResource(R.string.prov_empty_helper),
                    actionLabel = stringResource(R.string.prov_action_add),
                    onAction = { if (!state.isBusy) showAddSheet = true }
                )
            }

            is ProvidersUiState.Error -> {
                EmptyState(
                    icon = Icons.Filled.ErrorOutline,
                    title = ui.message,
                    helper = stringResource(R.string.prov_empty_helper),
                    actionLabel = stringResource(R.string.prov_action_add),
                    onAction = { if (!state.isBusy) showAddSheet = true }
                )
            }

            is ProvidersUiState.Content -> {
                LazyColumn(
                    state = listState,
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(
                        start = Dimens.ScreenHorizontal,
                        end = Dimens.ScreenHorizontal,
                        top = Dimens.ScreenVertical,
                        bottom = Dimens.Space4 + Dimens.Space4
                    ),
                    verticalArrangement = Arrangement.spacedBy(Dimens.CardGap)
                ) {
                    items(ui.providers, key = { it.id }) { provider ->
                        ProviderCard(provider = provider)
                    }
                }
            }
        }

        ExtendedFloatingActionButton(
            onClick = { if (!state.isBusy) showAddSheet = true },
            expanded = fabExpanded,
            containerColor = MaterialTheme.colorScheme.primary,
            contentColor = MaterialTheme.colorScheme.onPrimary,
            icon = { Icon(Icons.Filled.Add, contentDescription = null) },
            text = { Text(stringResource(R.string.prov_action_add)) },
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .padding(Dimens.Space2)
        )
    }

    if (showAddSheet) {
        AddProviderBottomSheet(
            isBusy = state.isBusy,
            onDismiss = { showAddSheet = false },
            onSubmitURnetwork = { name, token ->
                showAddSheet = false
                onAddURnetwork(name, token)
            },
            onSubmitLocal = { kind, name ->
                showAddSheet = false
                onAddLocalProvider(kind, name)
            }
        )
    }
}

private sealed interface CapabilityBadge {
    data class Proto(val protocol: String) : CapabilityBadge
    data class Cap(val label: String) : CapabilityBadge
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ProviderCard(provider: ProviderSummary) {
    val kindLabel = when (provider.kind.lowercase(Locale.ROOT)) {
        "urnetwork" -> stringResource(R.string.prov_kind_urnetwork)
        "standard" -> stringResource(R.string.prov_kind_standard)
        "wireguard" -> stringResource(R.string.prov_kind_wireguard)
        else -> provider.kind
    }
    val statusTone = when (provider.status.lowercase(Locale.ROOT)) {
        "active" -> StatusTone.Healthy
        "error" -> StatusTone.Destructive
        else -> StatusTone.Neutral
    }

    var capsExpanded by rememberSaveable(provider.id) { mutableStateOf(false) }

    val capabilityItems = buildProviderCapabilityBadges(provider.capabilities)
    val collapsedLimit = 3
    val hasOverflow = capabilityItems.size > collapsedLimit
    val visibleItems = if (capsExpanded || !hasOverflow) {
        capabilityItems
    } else {
        capabilityItems.take(collapsedLimit)
    }

    ProxyBridgeCard {
        Column(verticalArrangement = Arrangement.spacedBy(Dimens.Space1)) {
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalArrangement = Arrangement.spacedBy(Dimens.ChipGap)
            ) {
                Text(
                    text = provider.displayName,
                    style = MaterialTheme.typography.titleMedium,
                    modifier = Modifier.padding(end = Dimens.Space1)
                )
                Row(horizontalArrangement = Arrangement.spacedBy(Dimens.ChipGap)) {
                    StatusChip(label = kindLabel, tone = StatusTone.Neutral)
                    StatusChip(label = provider.status, tone = statusTone)
                }
            }

            HandleText(
                label = stringResource(R.string.prov_id_label),
                value = provider.id
            )

            if (capabilityItems.isNotEmpty()) {
                Text(
                    text = stringResource(R.string.prov_caps_heading),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(top = Dimens.SpaceHalf)
                )
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(Dimens.ChipGap),
                    verticalArrangement = Arrangement.spacedBy(Dimens.ChipGap)
                ) {
                    visibleItems.forEach { badge ->
                        when (badge) {
                            is CapabilityBadge.Proto -> ProtocolPill(protocol = badge.protocol)
                            is CapabilityBadge.Cap -> StatusChip(label = badge.label, tone = StatusTone.Neutral)
                        }
                    }
                    if (hasOverflow) {
                        val overflowCount = capabilityItems.size - collapsedLimit
                        val overflowCd = if (capsExpanded) {
                            stringResource(R.string.prov_cap_show_less)
                        } else {
                            stringResource(R.string.cd_prov_cap_expand_fmt, overflowCount)
                        }
                        Surface(
                            shape = Dimens.PillShape,
                            color = MaterialTheme.colorScheme.surfaceVariant,
                            contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                            border = BorderStroke(Dimens.BorderWidth, MaterialTheme.colorScheme.outlineVariant),
                            modifier = Modifier
                                .clip(Dimens.PillShape)
                                .clickable(role = Role.Button) { capsExpanded = !capsExpanded }
                                .semantics { contentDescription = overflowCd }
                        ) {
                            Text(
                                text = if (capsExpanded) {
                                    stringResource(R.string.prov_cap_show_less)
                                } else {
                                    stringResource(R.string.prov_cap_more_fmt, overflowCount)
                                },
                                style = MaterialTheme.typography.labelMedium,
                                modifier = Modifier.padding(
                                    horizontal = Dimens.Space1,
                                    vertical = Dimens.SpaceHalf
                                )
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun buildProviderCapabilityBadges(caps: Map<String, Boolean>): List<CapabilityBadge> {
    if (caps.isEmpty()) return emptyList()
    val orderedKeys = listOf(
        "hosted_proxy.protocol.https",
        "hosted_proxy.protocol.socks5",
        "hosted_proxy.protocol.http",
        "wireguard.profile",
        "hosted_proxy.protocol.wireguard",
        "profile.import",
        "profile.redacted_export",
        "hosted_proxy.create",
        "hosted_proxy.delete",
        "hosted_proxy.unique_exit",
        "operator.auth",
        "operator.client.list",
        "operator.client.delete",
        "usage.read",
        "reconcile.correlation_tag"
    )
    val items = mutableListOf<CapabilityBadge>()
    val consumed = mutableSetOf<String>()
    orderedKeys.forEach { key ->
        if (caps[key] == true) {
            consumed.add(key)
            val badge = when (key) {
                "hosted_proxy.protocol.https" -> CapabilityBadge.Proto("https")
                "hosted_proxy.protocol.socks5" -> CapabilityBadge.Proto("socks5")
                "hosted_proxy.protocol.http" -> CapabilityBadge.Proto("http")
                "wireguard.profile" -> CapabilityBadge.Proto("wireguard")
                "hosted_proxy.protocol.wireguard" -> CapabilityBadge.Cap(stringResource(R.string.prov_cap_wg_hosted))
                "profile.import" -> CapabilityBadge.Cap(stringResource(R.string.prov_cap_import))
                "profile.redacted_export" -> CapabilityBadge.Cap(stringResource(R.string.prov_cap_redacted_export))
                "hosted_proxy.create" -> CapabilityBadge.Cap(stringResource(R.string.prov_cap_proxy_create))
                "hosted_proxy.delete" -> CapabilityBadge.Cap(stringResource(R.string.prov_cap_proxy_delete))
                "hosted_proxy.unique_exit" -> CapabilityBadge.Cap(stringResource(R.string.prov_cap_unique_exit))
                "operator.auth" -> CapabilityBadge.Cap(stringResource(R.string.prov_cap_operator_auth))
                "operator.client.list" -> CapabilityBadge.Cap(stringResource(R.string.prov_cap_client_list))
                "operator.client.delete" -> CapabilityBadge.Cap(stringResource(R.string.prov_cap_client_delete))
                "usage.read" -> CapabilityBadge.Cap(stringResource(R.string.prov_cap_usage))
                "reconcile.correlation_tag" -> CapabilityBadge.Cap(stringResource(R.string.prov_cap_corr_tag))
                else -> CapabilityBadge.Cap(key)
            }
            items.add(badge)
        }
    }
    caps.entries
        .filter { it.value && it.key !in consumed }
        .sortedBy { it.key }
        .forEach { items.add(CapabilityBadge.Cap(it.key)) }
    return items
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AddProviderBottomSheet(
    isBusy: Boolean,
    onDismiss: () -> Unit,
    onSubmitURnetwork: (displayName: String, token: String) -> Unit,
    onSubmitLocal: (kind: String, displayName: String) -> Unit
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var selectedKind by rememberSaveable { mutableStateOf("urnetwork") }
    var displayName by remember { mutableStateOf("") }
    var token by remember { mutableStateOf("") }
    var tokenVisible by remember { mutableStateOf(false) }
    var touched by remember { mutableStateOf(false) }

    DisposableEffect(Unit) {
        onDispose { token = "" }
    }

    val nameInvalid = touched && displayName.isBlank()
    val tokenInvalid = touched && selectedKind == "urnetwork" && token.isBlank()
    val valid = isProviderInputValid(selectedKind, displayName, token)

    ModalBottomSheet(
        onDismissRequest = {
            token = ""
            onDismiss()
        },
        sheetState = sheetState,
        shape = Dimens.DialogShape
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(
                    start = Dimens.ScreenHorizontal,
                    end = Dimens.ScreenHorizontal,
                    bottom = Dimens.Space3
                ),
            verticalArrangement = Arrangement.spacedBy(Dimens.Space1Half)
        ) {
            Text(
                text = stringResource(R.string.prov_sheet_title),
                style = MaterialTheme.typography.headlineSmall
            )

            val kindOptions = listOf(
                "urnetwork" to stringResource(R.string.prov_kind_urnetwork),
                "standard" to stringResource(R.string.prov_kind_standard),
                "wireguard" to stringResource(R.string.prov_kind_wireguard)
            )
            SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                kindOptions.forEachIndexed { index, (kind, label) ->
                    SegmentedButton(
                        selected = selectedKind == kind,
                        onClick = {
                            if (selectedKind != kind) {
                                token = ""
                                selectedKind = kind
                            }
                        },
                        shape = SegmentedButtonDefaults.itemShape(
                            index = index,
                            count = kindOptions.size
                        ),
                        label = { Text(label, maxLines = 1) }
                    )
                }
            }

            OutlinedTextField(
                value = displayName,
                onValueChange = {
                    touched = true
                    displayName = it
                },
                label = { Text(stringResource(R.string.prov_field_name)) },
                isError = nameInvalid,
                supportingText = if (nameInvalid) {
                    { Text(stringResource(R.string.prov_validation_name)) }
                } else {
                    null
                },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )

            if (selectedKind == "urnetwork") {
                OutlinedTextField(
                    value = token,
                    onValueChange = {
                        touched = true
                        token = it
                    },
                    label = { Text(stringResource(R.string.prov_field_token)) },
                    visualTransformation = if (tokenVisible) VisualTransformation.None else PasswordVisualTransformation(),
                    trailingIcon = {
                        IconButton(
                            onClick = { tokenVisible = !tokenVisible },
                            modifier = Modifier.defaultMinSize(
                                minWidth = Dimens.MinTouchTarget,
                                minHeight = Dimens.MinTouchTarget
                            )
                        ) {
                            Icon(
                                imageVector = if (tokenVisible) Icons.Filled.VisibilityOff else Icons.Filled.Visibility,
                                contentDescription = stringResource(
                                    if (tokenVisible) R.string.cd_hide_secret else R.string.cd_show_secret
                                )
                            )
                        }
                    },
                    isError = tokenInvalid,
                    supportingText = if (tokenInvalid) {
                        { Text(stringResource(R.string.prov_validation_token)) }
                    } else {
                        { Text(stringResource(R.string.prov_token_helper)) }
                    },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
            } else {
                val localKindLabel = when (selectedKind) {
                    "standard" -> stringResource(R.string.prov_kind_standard)
                    "wireguard" -> stringResource(R.string.prov_kind_wireguard)
                    else -> selectedKind
                }
                Text(
                    text = stringResource(R.string.prov_local_helper_fmt, localKindLabel),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(Dimens.RowGap, Alignment.End)
            ) {
                TextButton(
                    onClick = {
                        token = ""
                        onDismiss()
                    },
                    modifier = Modifier.defaultMinSize(minHeight = Dimens.MinTouchTarget)
                ) {
                    Text(stringResource(R.string.action_cancel))
                }
                Button(
                    onClick = {
                        touched = true
                        if (!valid) return@Button
                        val cleanName = displayName.trim()
                        if (selectedKind == "urnetwork") {
                            val secretToken = token
                            token = ""
                            onSubmitURnetwork(cleanName, secretToken)
                        } else {
                            onSubmitLocal(selectedKind, cleanName)
                        }
                    },
                    enabled = valid && !isBusy,
                    modifier = Modifier.defaultMinSize(minHeight = Dimens.MinTouchTarget)
                ) {
                    Text(stringResource(R.string.action_submit))
                }
            }
        }
    }
}

@Preview(showBackground = true)
@Composable
private fun ProvidersContentPreview() {
    ProxyBridgeTheme {
        ProvidersScreen(
            state = ProxyBridgeUiState(
                hasLoadedInitial = true,
                providers = listOf(
                    ProviderSummary(
                        id = "prv_0195a8f29b417d9c",
                        kind = "urnetwork",
                        displayName = "Primary URnetwork",
                        status = "active",
                        capabilities = mapOf(
                            "hosted_proxy.protocol.https" to true,
                            "hosted_proxy.protocol.socks5" to true,
                            "hosted_proxy.create" to true,
                            "hosted_proxy.delete" to true,
                            "operator.client.list" to true,
                            "reconcile.correlation_tag" to true
                        )
                    ),
                    ProviderSummary(
                        id = "prv_wg_edge_02",
                        kind = "wireguard",
                        displayName = "Edge Configs",
                        status = "active",
                        capabilities = mapOf(
                            "wireguard.profile" to true,
                            "profile.import" to true,
                            "profile.redacted_export" to true
                        )
                    )
                )
            ),
            onAddURnetwork = { _, _ -> },
            onAddLocalProvider = { _, _ -> }
        )
    }
}
