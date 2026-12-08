package com.amiraq1.proxybridge.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.amiraq1.proxybridge.model.ProviderSummary
import com.amiraq1.proxybridge.model.ProxySummary
import com.amiraq1.proxybridge.model.ProxyTestResult

@Composable
fun ProxiesScreen(
    providers: List<ProviderSummary>,
    proxies: List<ProxySummary>,
    lastTestResult: ProxyTestResult?,
    isBusy: Boolean,
    onCreateHTTPSProxy: (providerId: String, label: String, locationCode: String, uniqueExit: Boolean) -> Unit,
    onImportStandardProxy: (providerId: String, label: String, proxyUrl: String) -> Unit,
    onImportWireGuardProfile: (providerId: String, label: String, confText: String) -> Unit,
    onTestProxy: (proxyId: String) -> Unit,
    onDeleteProxy: (proxyId: String) -> Unit,
    modifier: Modifier = Modifier
) {
    var showCreateDialog by remember { mutableStateOf(false) }
    var showImportDialog by remember { mutableStateOf(false) }
    var pendingDeleteProxy by remember { mutableStateOf<ProxySummary?>(null) }

    val activeProxies = proxies.filter { it.status != "deleted" }

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text(
            text = "Proxies & Profiles",
            style = MaterialTheme.typography.headlineSmall,
            fontWeight = FontWeight.SemiBold
        )

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(
                onClick = { showCreateDialog = true },
                enabled = !isBusy && providers.any { it.kind == "urnetwork" }
            ) {
                Icon(Icons.Filled.Add, contentDescription = null)
                Spacer(Modifier.width(4.dp))
                Text("Create HTTPS")
            }
            OutlinedButton(
                onClick = { showImportDialog = true },
                enabled = !isBusy && providers.any { it.kind == "standard" || it.kind == "wireguard" }
            ) {
                Text("Import Standard/WG")
            }
        }

        lastTestResult?.let { test ->
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp)) {
                    Text(
                        text = "Last Connectivity Test: ${test.proxyId}",
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "reachable=${test.reachable} • latency=${test.latencyMs} ms • exit_ip=${test.exitIp ?: "n/a"}",
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace
                    )
                }
            }
        }

        if (activeProxies.isEmpty()) {
            Card(modifier = Modifier.fillMaxWidth()) {
                Text(
                    text = "No active proxy handles. Create an HTTPS proxy or import a Standard / WireGuard profile.",
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.padding(16.dp)
                )
            }
        } else {
            LazyColumn(
                verticalArrangement = Arrangement.spacedBy(10.dp),
                modifier = Modifier.fillMaxSize()
            ) {
                items(activeProxies, key = { it.proxyId }) { proxy ->
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Column(
                            modifier = Modifier.padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(
                                    text = proxy.label?.ifBlank { proxy.proxyId } ?: proxy.proxyId,
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.SemiBold
                                )
                                Text(
                                    text = "${proxy.protocol.uppercase()} • ${proxy.status}",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.primary
                                )
                            }
                            Text(
                                text = "proxy_id: ${proxy.proxyId} | tag: ${proxy.correlationTag}",
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace
                            )
                            proxy.locationCode?.takeIf { it.isNotBlank() }?.let { loc ->
                                Text(text = "location: $loc", style = MaterialTheme.typography.bodySmall)
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                if (proxy.protocol != "wireguard") {
                                    OutlinedButton(
                                        onClick = { onTestProxy(proxy.proxyId) },
                                        enabled = !isBusy
                                    ) {
                                        Icon(Icons.Filled.PlayArrow, contentDescription = null)
                                        Spacer(Modifier.width(4.dp))
                                        Text("Test")
                                    }
                                }
                                OutlinedButton(
                                    onClick = { pendingDeleteProxy = proxy },
                                    enabled = !isBusy
                                ) {
                                    Icon(Icons.Filled.Delete, contentDescription = null)
                                    Spacer(Modifier.width(4.dp))
                                    Text("Delete")
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (showCreateDialog) {
        val urProviders = providers.filter { it.kind == "urnetwork" }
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
        val importProviders = providers.filter { it.kind == "standard" || it.kind == "wireguard" }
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

    pendingDeleteProxy?.let { target ->
        AlertDialog(
            onDismissRequest = { pendingDeleteProxy = null },
            title = { Text("Delete Proxy") },
            text = {
                Text("Request destructive deletion of ${target.proxyId}? This will create a pending_approval item requiring biometric confirmation.")
            },
            confirmButton = {
                Button(onClick = {
                    val id = target.proxyId
                    pendingDeleteProxy = null
                    onDeleteProxy(id)
                }) {
                    Text("Request Delete")
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingDeleteProxy = null }) {
                    Text("Cancel")
                }
            }
        )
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
        title = { Text("Create HTTPS Proxy") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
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
                    label = { Text("Label") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = location,
                    onValueChange = { location = it },
                    label = { Text("Location Code (optional)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = uniqueExit, onCheckedChange = { uniqueExit = it })
                    Text("Unique Exit (Pro plan)")
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { onCreate(selectedProviderId, label.trim(), location.trim(), uniqueExit) },
                enabled = selectedProviderId.isNotBlank() && label.isNotBlank()
            ) {
                Text("Create")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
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
    var selectedProvider by remember { mutableStateOf(providers.firstOrNull()) }
    var label by remember { mutableStateOf("") }
    var payload by remember { mutableStateOf("") }

    AlertDialog(
        onDismissRequest = {
            payload = ""
            onDismiss()
        },
        title = { Text("Import Proxy or WireGuard") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    providers.forEach { p ->
                        FilterChip(
                            selected = selectedProvider?.id == p.id,
                            onClick = { selectedProvider = p },
                            label = { Text("${p.displayName} (${p.kind})") }
                        )
                    }
                }
                OutlinedTextField(
                    value = label,
                    onValueChange = { label = it },
                    label = { Text("Label") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                val isWg = selectedProvider?.kind == "wireguard"
                OutlinedTextField(
                    value = payload,
                    onValueChange = { payload = it },
                    label = { Text(if (isWg) "WireGuard .conf contents" else "Proxy URL (https://user:pass@host:port)") },
                    visualTransformation = if (isWg) androidx.compose.ui.text.input.VisualTransformation.None else PasswordVisualTransformation(),
                    minLines = if (isWg) 4 else 1,
                    modifier = Modifier.fillMaxWidth()
                )
            }
        },
        confirmButton = {
            val prov = selectedProvider
            Button(
                onClick = {
                    val p = prov ?: return@Button
                    val secretPayload = payload
                    payload = ""
                    if (p.kind == "wireguard") {
                        onImportWireGuard(p.id, label.trim(), secretPayload)
                    } else {
                        onImportStandard(p.id, label.trim(), secretPayload.trim())
                    }
                },
                enabled = prov != null && label.isNotBlank() && payload.isNotBlank()
            ) {
                Text("Import")
            }
        },
        dismissButton = {
            TextButton(onClick = {
                payload = ""
                onDismiss()
            }) { Text("Cancel") }
        }
    )
}
