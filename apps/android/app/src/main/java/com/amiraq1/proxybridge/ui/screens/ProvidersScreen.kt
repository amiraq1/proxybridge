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
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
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

@Composable
fun ProvidersScreen(
    providers: List<ProviderSummary>,
    isBusy: Boolean,
    onAddURnetwork: (displayName: String, token: String) -> Unit,
    onAddLocalProvider: (kind: String, displayName: String) -> Unit,
    modifier: Modifier = Modifier
) {
    var showAddDialog by remember { mutableStateOf(false) }

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "Providers",
                style = MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.SemiBold
            )
            Button(onClick = { showAddDialog = true }, enabled = !isBusy) {
                Icon(Icons.Filled.Add, contentDescription = null)
                Spacer(Modifier.width(6.dp))
                Text("Add Provider")
            }
        }

        if (providers.isEmpty()) {
            Card(modifier = Modifier.fillMaxWidth()) {
                Text(
                    text = "No providers configured yet. Add URnetwork, Standard, or WireGuard.",
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.padding(16.dp)
                )
            }
        } else {
            LazyColumn(
                verticalArrangement = Arrangement.spacedBy(10.dp),
                modifier = Modifier.fillMaxSize()
            ) {
                items(providers, key = { it.id }) { provider ->
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Column(
                            modifier = Modifier.padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(
                                    text = provider.displayName,
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.SemiBold
                                )
                                Text(
                                    text = "${provider.kind} • ${provider.status}",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.primary
                                )
                            }
                            Text(
                                text = "id: ${provider.id}",
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace
                            )
                            val enabledCaps = provider.capabilities.filterValues { it }.keys.sorted()
                            if (enabledCaps.isNotEmpty()) {
                                Text(
                                    text = "caps: ${enabledCaps.take(5).joinToString(", ")}${if (enabledCaps.size > 5) " (+${enabledCaps.size - 5})" else ""}",
                                    style = MaterialTheme.typography.bodySmall
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    if (showAddDialog) {
        AddProviderDialog(
            onDismiss = { showAddDialog = false },
            onSubmitURnetwork = { name, token ->
                showAddDialog = false
                onAddURnetwork(name, token)
            },
            onSubmitLocal = { kind, name ->
                showAddDialog = false
                onAddLocalProvider(kind, name)
            }
        )
    }
}

@Composable
private fun AddProviderDialog(
    onDismiss: () -> Unit,
    onSubmitURnetwork: (displayName: String, token: String) -> Unit,
    onSubmitLocal: (kind: String, displayName: String) -> Unit
) {
    var selectedKind by remember { mutableStateOf("urnetwork") }
    var displayName by remember { mutableStateOf("") }
    var token by remember { mutableStateOf("") }

    AlertDialog(
        onDismissRequest = {
            token = ""
            onDismiss()
        },
        title = { Text("Add Proxy Provider") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf("urnetwork", "standard", "wireguard").forEach { kind ->
                        FilterChip(
                            selected = selectedKind == kind,
                            onClick = { selectedKind = kind },
                            label = { Text(kind) }
                        )
                    }
                }
                OutlinedTextField(
                    value = displayName,
                    onValueChange = { displayName = it },
                    label = { Text("Display Name") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                if (selectedKind == "urnetwork") {
                    OutlinedTextField(
                        value = token,
                        onValueChange = { token = it },
                        label = { Text("URnetwork API Key / JWT") },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Text(
                        text = "Token is sealed in Go SecretVault and cleared from Kotlin memory immediately.",
                        style = MaterialTheme.typography.bodySmall
                    )
                } else {
                    Text(
                        text = "Registers local $selectedKind provider; import endpoints or .conf profiles from Proxies tab.",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    val cleanName = displayName.trim()
                    if (selectedKind == "urnetwork") {
                        val submittedToken = token
                        token = ""
                        onSubmitURnetwork(cleanName, submittedToken)
                    } else {
                        onSubmitLocal(selectedKind, cleanName)
                    }
                },
                enabled = displayName.isNotBlank() && (selectedKind != "urnetwork" || token.isNotBlank())
            ) {
                Text("Submit")
            }
        },
        dismissButton = {
            TextButton(onClick = {
                token = ""
                onDismiss()
            }) {
                Text("Cancel")
            }
        }
    )
}
