package com.amiraq1.proxybridge.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.amiraq1.proxybridge.model.DiagnosticsHistoryItem
import com.amiraq1.proxybridge.model.DiagnosticsReport
import com.amiraq1.proxybridge.model.ProxySummary

@Composable
fun DiagnosticsScreen(
    proxies: List<ProxySummary>,
    lastReport: DiagnosticsReport?,
    history: List<DiagnosticsHistoryItem>,
    isBusy: Boolean,
    onRunDiagnostics: (proxyId: String, samples: Long, compareDirect: Boolean) -> Unit,
    modifier: Modifier = Modifier
) {
    val activeProxies = proxies.filter { it.status != "deleted" && it.protocol != "wireguard" }
    var selectedProxyId by remember { mutableStateOf("") }
    var compareDirect by remember { mutableStateOf(true) }
    var samples by remember { mutableStateOf(3L) }

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text(
            text = "Diagnostics",
            style = MaterialTheme.typography.headlineSmall,
            fontWeight = FontWeight.SemiBold
        )

        Card(modifier = Modifier.fillMaxWidth()) {
            Column(
                modifier = Modifier.padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text("Target", style = MaterialTheme.typography.labelLarge)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = selectedProxyId.isBlank(),
                        onClick = { selectedProxyId = "" },
                        label = { Text("Direct") }
                    )
                    activeProxies.take(3).forEach { px ->
                        FilterChip(
                            selected = selectedProxyId == px.proxyId,
                            onClick = { selectedProxyId = px.proxyId },
                            label = { Text(px.label?.ifBlank { px.proxyId } ?: px.proxyId) }
                        )
                    }
                }

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf(1L, 3L, 5L).forEach { count ->
                        FilterChip(
                            selected = samples == count,
                            onClick = { samples = count },
                            label = { Text("$count samples") }
                        )
                    }
                }

                if (selectedProxyId.isNotBlank()) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(checked = compareDirect, onCheckedChange = { compareDirect = it })
                        Text("Compare direct vs proxied exit IP")
                    }
                }

                Button(
                    onClick = { onRunDiagnostics(selectedProxyId, samples, compareDirect) },
                    enabled = !isBusy
                ) {
                    Text(if (selectedProxyId.isBlank()) "Run Direct Check" else "Run Proxy Check")
                }
            }
        }

        lastReport?.let { rep ->
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Text(
                        text = "Latest Result (${rep.mode.uppercase()} • ${rep.status.uppercase()})",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "min=${rep.minMs}ms avg=${rep.avgMs}ms max=${rep.maxMs}ms jitter=${rep.jitterMs}ms",
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace
                    )
                    Text(
                        text = "samples=${rep.samplesSucceeded}/${rep.samplesRequested} (${(rep.successRate * 100).toInt()}%)",
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace
                    )
                    Text(
                        text = "exit_ip=${rep.exitIp ?: "n/a"} | direct_ip=${rep.directExitIp ?: "n/a"} | diff=${rep.directVsProxyDiff ?: "n/a"}",
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace
                    )
                    rep.dns?.let { dns ->
                        Text(
                            text = "dns(${dns.hostname}): success=${dns.success} (${dns.latencyMs}ms) addrs=${dns.resolvedAddrs.joinToString(",")}",
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace
                        )
                    }
                    rep.errorSummary?.takeIf { it.isNotBlank() }?.let { err ->
                        Text(
                            text = "error: $err",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error
                        )
                    }
                }
            }
        }

        Text(
            text = "Recent History",
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.SemiBold
        )

        if (history.isEmpty()) {
            Text("No diagnostics history recorded yet.", style = MaterialTheme.typography.bodySmall)
        } else {
            LazyColumn(
                verticalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.fillMaxSize()
            ) {
                items(history, key = { it.id }) { item ->
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Column(modifier = Modifier.padding(12.dp)) {
                            Text(
                                text = "${item.mode.uppercase()} • ${item.status} • avg ${item.latencyAvgMs} ms",
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.Medium
                            )
                            Text(
                                text = "proxy=${item.proxyId?.ifBlank { "direct" } ?: "direct"} | exit=${item.exitIp ?: "n/a"}",
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                    }
                }
            }
        }
    }
}
