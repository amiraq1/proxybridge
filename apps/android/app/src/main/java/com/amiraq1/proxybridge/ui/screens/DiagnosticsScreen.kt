package com.amiraq1.proxybridge.ui.screens

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ErrorOutline
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import com.amiraq1.proxybridge.R
import com.amiraq1.proxybridge.model.DiagnosticsHistoryItem
import com.amiraq1.proxybridge.model.DiagnosticsReport
import com.amiraq1.proxybridge.model.ProxySummary
import com.amiraq1.proxybridge.ui.ProxyBridgeUiState
import com.amiraq1.proxybridge.ui.components.EmptyState
import com.amiraq1.proxybridge.ui.components.StatusChip
import com.amiraq1.proxybridge.ui.components.StatusTone
import com.amiraq1.proxybridge.ui.theme.Dimens
import com.amiraq1.proxybridge.ui.theme.ProxyBridgeTextStyles
import java.util.Locale

sealed interface DiagnosticsUiState {
    data object Loading : DiagnosticsUiState
    data object Empty : DiagnosticsUiState
    data class Content(
        val lastReport: DiagnosticsReport?,
        val history: List<DiagnosticsHistoryItem>
    ) : DiagnosticsUiState

    data class Error(
        val message: String,
        val lastReport: DiagnosticsReport?,
        val history: List<DiagnosticsHistoryItem>
    ) : DiagnosticsUiState
}

fun diagnosticsStatusTone(status: String): StatusTone =
    when (status.trim().lowercase(Locale.ROOT)) {
        "healthy" -> StatusTone.Healthy
        "degraded" -> StatusTone.Degraded
        else -> StatusTone.Destructive
    }

fun toDiagnosticsUiState(state: ProxyBridgeUiState): DiagnosticsUiState {
    if (!state.hasLoadedInitial && state.lastDiagnostics == null && state.diagnosticsHistory.isEmpty() && state.isBusy) {
        return DiagnosticsUiState.Loading
    }
    if (state.lastDiagnostics == null && state.diagnosticsHistory.isEmpty() && state.errorMessage != null) {
        return DiagnosticsUiState.Error(state.errorMessage, null, emptyList())
    }
    if (state.lastDiagnostics == null && state.diagnosticsHistory.isEmpty()) {
        return DiagnosticsUiState.Empty
    }
    return DiagnosticsUiState.Content(
        lastReport = state.lastDiagnostics,
        history = state.diagnosticsHistory
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DiagnosticsScreen(
    state: ProxyBridgeUiState,
    onRunDiagnostics: (proxyId: String, samples: Long, compareDirect: Boolean) -> Unit,
    modifier: Modifier = Modifier
) {
    val activeProxies = state.proxies.filter {
        it.status != "deleted" && !it.protocol.equals("wireguard", ignoreCase = true)
    }

    var useProxyTarget by rememberSaveable { mutableStateOf(false) }
    var selectedProxyId by rememberSaveable { mutableStateOf("") }
    var compareDirect by rememberSaveable { mutableStateOf(true) }
    var samples by rememberSaveable { mutableLongStateOf(3L) }

    val effectiveProxyId = when {
        !useProxyTarget -> ""
        activeProxies.any { it.proxyId == selectedProxyId } -> selectedProxyId
        else -> activeProxies.firstOrNull()?.proxyId.orEmpty()
    }
    val canRun = !state.isBusy && (!useProxyTarget || effectiveProxyId.isNotBlank())
    val ui = toDiagnosticsUiState(state)

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = Dimens.ScreenHorizontal, vertical = Dimens.ScreenVertical),
        verticalArrangement = Arrangement.spacedBy(Dimens.CardGap)
    ) {
        item(key = "controls") {
            DiagnosticsControlsCard(
                activeProxies = activeProxies,
                useProxyTarget = useProxyTarget,
                effectiveProxyId = effectiveProxyId,
                samples = samples,
                compareDirect = compareDirect,
                canRun = canRun,
                onSelectTargetMode = { proxyMode ->
                    useProxyTarget = proxyMode
                    if (proxyMode && selectedProxyId.isBlank()) {
                        selectedProxyId = activeProxies.firstOrNull()?.proxyId.orEmpty()
                    }
                },
                onSelectProxy = { selectedProxyId = it },
                onSelectSamples = { samples = it },
                onToggleCompareDirect = { compareDirect = it },
                onRun = { onRunDiagnostics(effectiveProxyId, samples, compareDirect) }
            )
        }

        when (ui) {
            DiagnosticsUiState.Loading -> {
                item(key = "loading") {
                    Text(
                        text = stringResource(R.string.nav_diagnostics),
                        style = MaterialTheme.typography.titleMedium
                    )
                }
            }

            is DiagnosticsUiState.Error -> {
                item(key = "error") {
                    EmptyState(
                        icon = Icons.Filled.ErrorOutline,
                        title = ui.message,
                        helper = stringResource(R.string.diag_empty_helper)
                    )
                }
            }

            DiagnosticsUiState.Empty -> {
                item(key = "empty") {
                    EmptyState(
                        icon = Icons.Filled.Speed,
                        title = stringResource(R.string.diag_empty_title),
                        helper = stringResource(R.string.diag_empty_helper)
                    )
                }
            }

            is DiagnosticsUiState.Content -> {
                ui.lastReport?.let { rep ->
                    item(key = "latest_${rep.runId}") {
                        LatestDiagnosticsCard(report = rep)
                    }
                }

                if (ui.history.isNotEmpty()) {
                    item(key = "history_header") {
                        Text(
                            text = stringResource(R.string.diag_history_heading),
                            style = MaterialTheme.typography.titleMedium
                        )
                    }
                    items(ui.history, key = { it.id }) { item ->
                        DiagnosticsHistoryCard(item = item)
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun DiagnosticsControlsCard(
    activeProxies: List<ProxySummary>,
    useProxyTarget: Boolean,
    effectiveProxyId: String,
    samples: Long,
    compareDirect: Boolean,
    canRun: Boolean,
    onSelectTargetMode: (Boolean) -> Unit,
    onSelectProxy: (String) -> Unit,
    onSelectSamples: (Long) -> Unit,
    onToggleCompareDirect: (Boolean) -> Unit,
    onRun: () -> Unit
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = Dimens.CardShape,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
    ) {
        Column(
            modifier = Modifier.padding(Dimens.CardPadding),
            verticalArrangement = Arrangement.spacedBy(Dimens.Space1Half)
        ) {
            Text(
                text = stringResource(R.string.diag_target_label),
                style = MaterialTheme.typography.labelLarge
            )

            val targetOptions = listOf(
                false to stringResource(R.string.diag_target_direct),
                true to stringResource(R.string.diag_target_proxy)
            )
            SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                targetOptions.forEachIndexed { index, (isProxy, label) ->
                    SegmentedButton(
                        selected = useProxyTarget == isProxy,
                        onClick = { onSelectTargetMode(isProxy) },
                        shape = SegmentedButtonDefaults.itemShape(index = index, count = targetOptions.size),
                        label = { Text(label) }
                    )
                }
            }

            if (useProxyTarget) {
                if (activeProxies.isEmpty()) {
                    Text(
                        text = stringResource(R.string.diag_no_proxy_available),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error
                    )
                } else {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(Dimens.ChipGap)
                    ) {
                        activeProxies.forEach { px ->
                            FilterChip(
                                selected = effectiveProxyId == px.proxyId,
                                onClick = { onSelectProxy(px.proxyId) },
                                label = { Text(px.label?.ifBlank { px.proxyId } ?: px.proxyId) }
                            )
                        }
                    }
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.defaultMinSize(minHeight = Dimens.MinTouchTarget)
                    ) {
                        Checkbox(checked = compareDirect, onCheckedChange = onToggleCompareDirect)
                        Text(
                            text = stringResource(R.string.diag_compare_direct),
                            style = MaterialTheme.typography.bodyMedium
                        )
                    }
                }
            }

            Text(
                text = stringResource(R.string.diag_samples_label),
                style = MaterialTheme.typography.labelLarge
            )

            val sampleCounts = listOf(1L, 3L, 5L)
            SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                sampleCounts.forEachIndexed { index, count ->
                    SegmentedButton(
                        selected = samples == count,
                        onClick = { onSelectSamples(count) },
                        shape = SegmentedButtonDefaults.itemShape(index = index, count = sampleCounts.size),
                        label = {
                            Text(
                                text = stringResource(R.string.diag_samples_opt_fmt, count),
                                style = ProxyBridgeTextStyles.NumericBody
                            )
                        }
                    )
                }
            }

            Button(
                onClick = onRun,
                enabled = canRun,
                modifier = Modifier
                    .fillMaxWidth()
                    .defaultMinSize(minHeight = Dimens.MinTouchTarget)
            ) {
                Text(
                    stringResource(
                        if (useProxyTarget) R.string.diag_action_run_proxy else R.string.diag_action_run_direct
                    )
                )
            }
        }
    }
}

@Composable
private fun LatestDiagnosticsCard(report: DiagnosticsReport) {
    val na = stringResource(R.string.proxy_not_available)
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = Dimens.CardShape,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerHigh)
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
                    text = stringResource(
                        R.string.diag_latest_title_fmt,
                        report.mode.uppercase(Locale.ROOT)
                    ),
                    style = MaterialTheme.typography.titleMedium
                )
                StatusChip(
                    label = report.status,
                    tone = diagnosticsStatusTone(report.status)
                )
            }

            Text(
                text = stringResource(
                    R.string.diag_latency_fmt,
                    report.minMs,
                    report.avgMs,
                    report.maxMs,
                    report.jitterMs
                ),
                style = ProxyBridgeTextStyles.NumericBody
            )
            Text(
                text = stringResource(
                    R.string.diag_samples_rate_fmt,
                    report.samplesSucceeded,
                    report.samplesRequested,
                    (report.successRate * 100).toInt()
                ),
                style = ProxyBridgeTextStyles.NumericBody
            )
            Text(
                text = stringResource(
                    R.string.diag_exit_ips_fmt,
                    report.exitIp ?: na,
                    report.directExitIp ?: na,
                    report.directVsProxyDiff?.toString() ?: na
                ),
                style = ProxyBridgeTextStyles.MonospaceMeta,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            report.dns?.let { dns ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(Dimens.ChipGap),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    StatusChip(
                        label = stringResource(if (dns.success) R.string.diag_dns_ok else R.string.diag_dns_failed),
                        tone = if (dns.success) StatusTone.Healthy else StatusTone.Destructive
                    )
                    Text(
                        text = stringResource(
                            R.string.diag_dns_details_fmt,
                            dns.hostname,
                            dns.latencyMs,
                            dns.resolvedAddrs.joinToString(",").ifBlank { na }
                        ),
                        style = ProxyBridgeTextStyles.MonospaceMeta,
                        modifier = Modifier.weight(1f)
                    )
                }
            }

            report.errorSummary?.takeIf { it.isNotBlank() }?.let { err ->
                Text(
                    text = err,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
            }
        }
    }
}

@Composable
private fun DiagnosticsHistoryCard(item: DiagnosticsHistoryItem) {
    val na = stringResource(R.string.proxy_not_available)
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = Dimens.CardShape,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(Dimens.CardPadding),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(Dimens.SpaceHalf)
            ) {
                Text(
                    text = stringResource(
                        R.string.diag_history_meta_fmt,
                        item.mode.uppercase(Locale.ROOT),
                        item.latencyAvgMs,
                        (item.successRate * 100).toInt()
                    ),
                    style = ProxyBridgeTextStyles.NumericBody
                )
                Text(
                    text = stringResource(
                        R.string.diag_history_sub_fmt,
                        item.proxyId?.ifBlank { stringResource(R.string.diag_target_direct) }
                            ?: stringResource(R.string.diag_target_direct),
                        item.exitIp ?: na
                    ),
                    style = ProxyBridgeTextStyles.MonospaceMeta,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            StatusChip(
                label = item.status,
                tone = diagnosticsStatusTone(item.status)
            )
        }
    }
}
