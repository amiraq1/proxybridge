package com.amiraq1.proxybridge.ui.screens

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
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Error
import androidx.compose.material.icons.filled.ErrorOutline
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExposedDropdownMenuBox
import androidx.compose.material3.ExposedDropdownMenuDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.MenuAnchorType
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import com.amiraq1.proxybridge.R
import com.amiraq1.proxybridge.model.DNSCheckResult
import com.amiraq1.proxybridge.model.DiagnosticsHistoryItem
import com.amiraq1.proxybridge.model.DiagnosticsReport
import com.amiraq1.proxybridge.model.ProxySummary
import com.amiraq1.proxybridge.ui.ProxyBridgeUiState
import com.amiraq1.proxybridge.ui.components.EmptyState
import com.amiraq1.proxybridge.ui.components.HandleText
import com.amiraq1.proxybridge.ui.components.ProxyBridgeCard
import com.amiraq1.proxybridge.ui.components.SectionHeader
import com.amiraq1.proxybridge.ui.components.SegmentedOption
import com.amiraq1.proxybridge.ui.components.SegmentedOptionRow
import com.amiraq1.proxybridge.ui.components.StatusChip
import com.amiraq1.proxybridge.ui.components.StatusTone
import com.amiraq1.proxybridge.ui.formatOperatorTimestamp
import com.amiraq1.proxybridge.ui.theme.Dimens
import com.amiraq1.proxybridge.ui.theme.ProxyBridgeTextStyles
import com.amiraq1.proxybridge.ui.theme.ProxyBridgeTheme
import com.amiraq1.proxybridge.ui.truncateHandle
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
    var selectedProxyId by rememberSaveable(state.selectedProxyId) {
        mutableStateOf(state.selectedProxyId.orEmpty())
    }
    var compareDirect by rememberSaveable { mutableStateOf(true) }
    var samples by rememberSaveable { mutableLongStateOf(3L) }

    val effectiveProxyId = when {
        !useProxyTarget -> ""
        activeProxies.any { it.proxyId == selectedProxyId } -> selectedProxyId
        else -> activeProxies.firstOrNull()?.proxyId.orEmpty()
    }
    val canRun = !state.isRunningDiagnostics && !state.isInitializing && (!useProxyTarget || effectiveProxyId.isNotBlank())
    val ui = toDiagnosticsUiState(state)

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = Dimens.ScreenHorizontal, vertical = Dimens.ScreenVertical),
        verticalArrangement = Arrangement.spacedBy(Dimens.CardGap)
    ) {
        // Summary first: show running / latest / empty / error status before controls.
        if (state.isRunningDiagnostics) {
            item(key = "running_banner") {
                ProxyBridgeCard(prominent = true, tone = StatusTone.Pending) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(Dimens.Space1Half)
                    ) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(Dimens.ProgressSpinnerSmall),
                            strokeWidth = 2.dp
                        )
                        Text(
                            text = stringResource(R.string.diag_state_testing),
                            style = MaterialTheme.typography.titleSmall
                        )
                    }
                }
            }
        }

        when (ui) {
            DiagnosticsUiState.Loading -> {
                item(key = "loading") {
                    ProxyBridgeCard {
                        Text(
                            text = stringResource(R.string.nav_diagnostics),
                            style = MaterialTheme.typography.titleMedium
                        )
                    }
                }
            }

            is DiagnosticsUiState.Error -> {
                item(key = "error") {
                    EmptyState(
                        icon = Icons.Filled.ErrorOutline,
                        title = ui.message,
                        helper = stringResource(R.string.diag_empty_helper),
                        actionLabel = if (canRun) stringResource(R.string.action_retry) else null,
                        onAction = if (canRun) ({ onRunDiagnostics(effectiveProxyId, samples, compareDirect) }) else null
                    )
                }
            }

            DiagnosticsUiState.Empty -> {
                if (!state.isRunningDiagnostics) {
                    item(key = "empty") {
                        ProxyBridgeCard {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = stringResource(R.string.diag_empty_title),
                                    style = MaterialTheme.typography.titleMedium,
                                    modifier = Modifier.weight(1f)
                                )
                                StatusChip(
                                    label = stringResource(R.string.diag_empty_title),
                                    tone = StatusTone.Neutral,
                                    icon = Icons.Filled.Speed
                                )
                            }
                            Text(
                                text = stringResource(R.string.diag_empty_helper),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.padding(top = Dimens.Space1)
                            )
                        }
                    }
                }
            }

            is DiagnosticsUiState.Content -> {
                ui.lastReport?.let { rep ->
                    item(key = "latest_${rep.runId}") {
                        LatestDiagnosticsCard(report = rep)
                    }
                }
            }
        }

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

        if (ui is DiagnosticsUiState.Content && ui.history.isNotEmpty()) {
            item(key = "history_header") {
                SectionHeader(title = stringResource(R.string.diag_history_heading))
            }
            items(ui.history, key = { it.id }) { item ->
                DiagnosticsHistoryCard(item = item)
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
    var proxyDropdownExpanded by rememberSaveable { mutableStateOf(false) }
    val selectedProxy = activeProxies.firstOrNull { it.proxyId == effectiveProxyId }

    ProxyBridgeCard(prominent = true) {
        Column(verticalArrangement = Arrangement.spacedBy(Dimens.Space1Half)) {
            Text(
                text = stringResource(R.string.diag_target_label),
                style = MaterialTheme.typography.labelLarge
            )

            SegmentedOptionRow(
                options = listOf(
                    SegmentedOption(false, stringResource(R.string.diag_target_direct)),
                    SegmentedOption(true, stringResource(R.string.diag_target_proxy))
                ),
                selectedValue = useProxyTarget,
                onSelect = onSelectTargetMode
            )

            if (useProxyTarget) {
                if (activeProxies.isEmpty()) {
                    Text(
                        text = stringResource(R.string.diag_no_proxy_available),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error
                    )
                } else {
                    val selectedDisplay = selectedProxy?.let { formatProxyOption(it) }.orEmpty()
                    Text(
                        text = stringResource(
                            R.string.diag_proxy_picker_label_fmt,
                            activeProxies.size
                        ),
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    ExposedDropdownMenuBox(
                        expanded = proxyDropdownExpanded,
                        onExpandedChange = { proxyDropdownExpanded = !proxyDropdownExpanded }
                    ) {
                        OutlinedTextField(
                            value = selectedDisplay,
                            onValueChange = {},
                            readOnly = true,
                            trailingIcon = {
                                ExposedDropdownMenuDefaults.TrailingIcon(expanded = proxyDropdownExpanded)
                            },
                            singleLine = true,
                            modifier = Modifier
                                .menuAnchor(MenuAnchorType.PrimaryNotEditable)
                                .fillMaxWidth()
                                .testTag("diag_proxy_picker")
                        )
                        ExposedDropdownMenu(
                            expanded = proxyDropdownExpanded,
                            onDismissRequest = { proxyDropdownExpanded = false }
                        ) {
                            activeProxies.forEach { px ->
                                DropdownMenuItem(
                                    text = {
                                        Text(
                                            text = formatProxyOption(px),
                                            style = MaterialTheme.typography.bodyMedium,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    },
                                    onClick = {
                                        onSelectProxy(px.proxyId)
                                        proxyDropdownExpanded = false
                                    }
                                )
                            }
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

            SegmentedOptionRow(
                options = listOf(1L, 3L, 5L).map { count ->
                    SegmentedOption(
                        value = count,
                        label = stringResource(R.string.diag_samples_opt_fmt, count),
                        isNumeric = true
                    )
                },
                selectedValue = samples,
                onSelect = onSelectSamples
            )

            Button(
                onClick = onRun,
                enabled = canRun,
                modifier = Modifier
                    .fillMaxWidth()
                    .defaultMinSize(minHeight = Dimens.MinTouchTarget)
                    .testTag("diag_run_button")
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
private fun formatProxyOption(proxy: ProxySummary): String {
    val label = proxy.label?.ifBlank { null } ?: truncateHandle(proxy.proxyId)
    return stringResource(
        R.string.diag_proxy_option_fmt,
        label,
        proxy.protocol.uppercase(Locale.ROOT),
        truncateHandle(proxy.proxyId)
    )
}

@Composable
private fun diagnosticsStatusLabel(status: String): String =
    when (status.trim().lowercase(Locale.ROOT)) {
        "healthy" -> stringResource(R.string.diag_state_passed)
        "degraded" -> stringResource(R.string.diag_state_degraded)
        else -> stringResource(R.string.diag_state_failed)
    }

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun LatestDiagnosticsCard(report: DiagnosticsReport) {
    val na = stringResource(R.string.proxy_not_available)
    var detailsExpanded by rememberSaveable(report.runId) { mutableStateOf(false) }

    ProxyBridgeCard(prominent = true) {
        Column(verticalArrangement = Arrangement.spacedBy(Dimens.Space1Half)) {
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
                    label = diagnosticsStatusLabel(report.status),
                    tone = diagnosticsStatusTone(report.status)
                )
            }

            // Readable headline summary: avg latency, success rate, exit vs direct.
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(Dimens.Space2),
                verticalArrangement = Arrangement.spacedBy(Dimens.Space1)
            ) {
                SummaryStat(
                    label = stringResource(R.string.diag_stat_avg),
                    value = stringResource(R.string.proxy_latency_ms_fmt, report.avgMs)
                )
                SummaryStat(
                    label = stringResource(R.string.diag_stat_rate),
                    value = "${(report.successRate * 100).toInt()}%"
                )
                SummaryStat(
                    label = stringResource(R.string.diag_stat_exit),
                    value = report.exitIp?.ifBlank { null } ?: na
                )
                report.directExitIp?.takeIf { it.isNotBlank() }?.let { directIp ->
                    SummaryStat(
                        label = stringResource(R.string.diag_stat_direct),
                        value = directIp
                    )
                }
            }

            report.directVsProxyDiff?.let { diff ->
                StatusChip(
                    label = stringResource(
                        if (diff) R.string.diag_diff_isolated else R.string.diag_diff_same
                    ),
                    tone = if (diff) StatusTone.Healthy else StatusTone.Degraded
                )
            }

            report.errorSummary?.takeIf { it.isNotBlank() }?.let { err ->
                Text(
                    text = err,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
            }

            TextButton(
                onClick = { detailsExpanded = !detailsExpanded },
                modifier = Modifier.defaultMinSize(minHeight = Dimens.MinTouchTarget)
            ) {
                Text(
                    text = stringResource(
                        if (detailsExpanded) R.string.diag_details_hide else R.string.diag_details_show
                    )
                )
                Spacer(Modifier.width(Dimens.SpaceHalf))
                Icon(
                    imageVector = if (detailsExpanded) Icons.Filled.ExpandLess else Icons.Filled.ExpandMore,
                    contentDescription = null,
                    modifier = Modifier.size(Dimens.IconSmall)
                )
            }

            if (detailsExpanded) {
                HorizontalDivider(
                    thickness = Dimens.BorderWidth,
                    color = MaterialTheme.colorScheme.outlineVariant
                )
                Column(verticalArrangement = Arrangement.spacedBy(Dimens.Space1)) {
                    HandleText(
                        label = stringResource(R.string.diag_run_id_label),
                        value = report.runId
                    )
                    report.proxyId?.takeIf { it.isNotBlank() }?.let { pxId ->
                        HandleText(
                            label = stringResource(R.string.proxy_id_label),
                            value = pxId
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
                        style = ProxyBridgeTextStyles.MonospaceMeta,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Text(
                        text = stringResource(
                            R.string.diag_samples_rate_fmt,
                            report.samplesSucceeded,
                            report.samplesRequested,
                            (report.successRate * 100).toInt()
                        ),
                        style = ProxyBridgeTextStyles.MonospaceMeta,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    report.dns?.let { dns ->
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(Dimens.ChipGap),
                            verticalArrangement = Arrangement.Center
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
                                style = ProxyBridgeTextStyles.MonospaceMeta
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SummaryStat(label: String, value: String) {
    Column(verticalArrangement = Arrangement.spacedBy(Dimens.SpaceHalf)) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Text(
            text = value,
            style = ProxyBridgeTextStyles.MonospaceMeta
        )
    }
}

@Composable
private fun DiagnosticsHistoryCard(item: DiagnosticsHistoryItem) {
    val na = stringResource(R.string.proxy_not_available)
    var expanded by rememberSaveable(item.id) { mutableStateOf(false) }
    val timestampText = formatOperatorTimestamp(item.createdAt)

    ProxyBridgeCard(onClick = { expanded = !expanded }) {
        Column(verticalArrangement = Arrangement.spacedBy(Dimens.Space1)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .padding(end = Dimens.Space1),
                    verticalArrangement = Arrangement.spacedBy(Dimens.SpaceHalf)
                ) {
                    Text(
                        text = stringResource(
                            R.string.diag_history_summary_fmt,
                            item.mode.uppercase(Locale.ROOT),
                            item.latencyAvgMs,
                            (item.successRate * 100).toInt()
                        ),
                        style = ProxyBridgeTextStyles.MonospaceMeta
                    )
                    if (timestampText.isNotBlank()) {
                        Text(
                            text = timestampText,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
                StatusChip(
                    label = diagnosticsStatusLabel(item.status),
                    tone = diagnosticsStatusTone(item.status)
                )
            }

            if (expanded) {
                HorizontalDivider(
                    thickness = Dimens.BorderWidth,
                    color = MaterialTheme.colorScheme.outlineVariant
                )
                Text(
                    text = stringResource(
                        R.string.diag_history_details_fmt,
                        item.proxyId?.ifBlank { stringResource(R.string.diag_target_direct) }
                            ?: stringResource(R.string.diag_target_direct),
                        item.exitIp ?: na
                    ),
                    style = ProxyBridgeTextStyles.MonospaceMeta,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                item.errorSummary?.takeIf { it.isNotBlank() }?.let { err ->
                    Text(
                        text = err,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error
                    )
                }
            }
        }
    }
}

@Preview(showBackground = true)
@Composable
private fun DiagnosticsManyProxiesPreview() {
    val manyProxies = (1..5).map { idx ->
        ProxySummary(
            proxyId = "px_0195a8f2000$idx",
            providerId = "prv_ur",
            track = "hosted_proxy",
            correlationTag = "pb_$idx",
            protocol = if (idx % 2 == 0) "socks5" else "https",
            label = "Node-$idx",
            status = "active"
        )
    }
    ProxyBridgeTheme {
        DiagnosticsScreen(
            state = ProxyBridgeUiState(
                hasLoadedInitial = true,
                proxies = manyProxies,
                lastDiagnostics = DiagnosticsReport(
                    runId = "diag_0195a8f29b41",
                    mode = "proxy",
                    proxyId = "px_0195a8f20001",
                    status = "healthy",
                    samplesRequested = 3,
                    samplesSucceeded = 3,
                    successRate = 1.0,
                    minMs = 18,
                    avgMs = 24,
                    maxMs = 31,
                    jitterMs = 6,
                    exitIp = "203.0.113.42",
                    directExitIp = "198.51.100.1",
                    directVsProxyDiff = true,
                    dns = DNSCheckResult(
                        hostname = "example.com",
                        resolvedAddrs = listOf("93.184.216.34"),
                        success = true,
                        latencyMs = 11
                    )
                ),
                diagnosticsHistory = listOf(
                    DiagnosticsHistoryItem(
                        id = "h_1",
                        proxyId = "px_0195a8f20001",
                        mode = "proxy",
                        status = "healthy",
                        latencyAvgMs = 24,
                        successRate = 1.0,
                        exitIp = "203.0.113.42",
                        createdAt = "2026-12-08T10:12:00Z"
                    )
                )
            ),
            onRunDiagnostics = { _, _, _ -> }
        )
    }
}
