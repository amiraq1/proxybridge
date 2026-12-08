package com.amiraq1.proxybridge.ui.screens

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
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.derivedStateOf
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
import com.amiraq1.proxybridge.ui.ProxyBridgeUiState
import com.amiraq1.proxybridge.ui.components.EmptyState
import com.amiraq1.proxybridge.ui.components.ProtocolPill
import com.amiraq1.proxybridge.ui.components.StatusChip
import com.amiraq1.proxybridge.ui.components.StatusTone
import com.amiraq1.proxybridge.ui.theme.Dimens
import com.amiraq1.proxybridge.ui.theme.ProxyBridgeTextStyles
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
                    Text(
                        text = stringResource(R.string.nav_providers),
                        style = MaterialTheme.typography.titleMedium
                    )
                }
            }

            ProvidersUiState.Empty -> {
                EmptyState(
                    icon = Icons.Filled.Public,
                    title = stringResource(R.string.prov_empty_title),
                    helper = stringResource(R.string.prov_empty_helper)
                )
            }

            is ProvidersUiState.Error -> {
                EmptyState(
                    icon = Icons.Filled.ErrorOutline,
                    title = ui.message,
                    helper = stringResource(R.string.prov_empty_helper)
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
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = provider.displayName,
                        style = MaterialTheme.typography.titleMedium
                    )
                    Text(
                        text = stringResource(R.string.prov_id_fmt, provider.id),
                        style = ProxyBridgeTextStyles.MonospaceMeta,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(Dimens.ChipGap)) {
                    StatusChip(label = kindLabel, tone = StatusTone.Neutral)
                    StatusChip(label = provider.status, tone = statusTone)
                }
            }

            val caps = provider.capabilities
            val badges = buildList {
                if (caps["hosted_proxy.protocol.https"] == true) add("https")
                if (caps["hosted_proxy.protocol.socks5"] == true) add("socks5")
                if (caps["hosted_proxy.protocol.http"] == true) add("http")
                if (caps["wireguard.profile"] == true || caps["hosted_proxy.protocol.wireguard"] == true) {
                    add("wireguard")
                }
            }
            if (badges.isNotEmpty() || caps["profile.import"] == true) {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(Dimens.ChipGap),
                    verticalArrangement = Arrangement.spacedBy(Dimens.ChipGap)
                ) {
                    badges.forEach { proto -> ProtocolPill(protocol = proto) }
                    if (caps["profile.import"] == true) {
                        StatusChip(
                            label = stringResource(R.string.prov_cap_import),
                            tone = StatusTone.Healthy
                        )
                    }
                }
            }
        }
    }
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

    val nameInvalid = touched && displayName.isBlank()
    val tokenInvalid = touched && selectedKind == "urnetwork" && token.isBlank()
    val valid = isProviderInputValid(selectedKind, displayName, token)

    ModalBottomSheet(
        onDismissRequest = {
            token = ""
            onDismiss()
        },
        sheetState = sheetState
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

            Row(horizontalArrangement = Arrangement.spacedBy(Dimens.ChipGap)) {
                listOf(
                    "urnetwork" to stringResource(R.string.prov_kind_urnetwork),
                    "standard" to stringResource(R.string.prov_kind_standard),
                    "wireguard" to stringResource(R.string.prov_kind_wireguard)
                ).forEach { (kind, label) ->
                    FilterChip(
                        selected = selectedKind == kind,
                        onClick = { selectedKind = kind },
                        label = { Text(label) }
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
                Text(
                    text = stringResource(R.string.prov_local_helper_fmt, selectedKind),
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
