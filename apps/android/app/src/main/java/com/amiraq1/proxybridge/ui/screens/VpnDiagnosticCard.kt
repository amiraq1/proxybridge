package com.amiraq1.proxybridge.ui.screens

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.content.ContextCompat
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.amiraq1.proxybridge.model.ProxySummary
import com.amiraq1.proxybridge.ui.truncateHandle
import com.amiraq1.proxybridge.vpn.VpnController
import com.amiraq1.proxybridge.vpn.VpnFailureReason
import com.amiraq1.proxybridge.vpn.VpnSessionManager
import com.amiraq1.proxybridge.vpn.VpnState

/** Device testing: real proxy sessions and an explicit no-traffic diagnostic. */
@Composable
fun VpnDiagnosticCard(
    proxies: List<ProxySummary>,
    sessionManager: VpnSessionManager = VpnSessionManager.shared,
    controller: VpnController = remember { VpnController(sessionManager) },
) {
    val context = LocalContext.current
    val status by sessionManager.status.collectAsState()

    val ids = proxies.filter { it.status != "deleted" && it.proxyId.isNotBlank() }.map { it.proxyId }
    var expanded by remember { mutableStateOf(false) }
    var stopFailed by remember { mutableStateOf(false) }

    fun startApproved() {
        val config = sessionManager.takeApprovedConfig(ids) ?: return
        try {
            controller.connect(context, config)
        } catch (_: RuntimeException) {
            sessionManager.onFailed(VpnFailureReason.START_REQUEST_FAILED)
        }
    }

    val consentLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        val granted = result.resultCode == Activity.RESULT_OK
        controller.onConsentResult(granted)
        if (granted) startApproved()
    }

    fun requestConsent() {
        if (sessionManager.status.value.state != VpnState.REQUESTING_PERMISSION) return
        try {
            val intent = controller.prepareIntent(context)
            if (intent == null) startApproved() else consentLauncher.launch(intent)
        } catch (_: RuntimeException) {
            sessionManager.onFailed(VpnFailureReason.START_REQUEST_FAILED)
        }
    }

    val notificationLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { requestConsent() } // Notification denial does not deny VPN consent.

    fun connect(id: String) {
        expanded = false
        stopFailed = false
        if (!sessionManager.onPermissionRequested(id)) return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            try {
                notificationLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            } catch (_: RuntimeException) {
                sessionManager.onFailed(VpnFailureReason.START_REQUEST_FAILED)
            }
        } else requestConsent()
    }

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 8.dp),
        tonalElevation = 2.dp,
        shape = MaterialTheme.shapes.medium,
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                text = when (val id = status.proxyId) {
                    null -> "VPN"
                    "" -> "VPN diagnostic · no traffic forwarding"
                    else -> "VPN · ${truncateHandle(id)}"
                },
                style = MaterialTheme.typography.titleSmall,
            )
            Text(
                text = "State: ${status.state}" +
                    (status.failureReason?.let { " · $it" } ?: ""),
                style = MaterialTheme.typography.bodyMedium,
            )
            if (status.isActive) {
                if (stopFailed) Text("Could not request VPN stop. Try again.")
                OutlinedButton(onClick = {
                    try {
                        controller.disconnect(context)
                        stopFailed = false
                    } catch (_: RuntimeException) {
                        stopFailed = true
                    }
                }) { Text("Stop VPN") }
            } else if (status.state != VpnState.REQUESTING_PERMISSION && status.state != VpnState.STOPPING) {
                if (ids.isEmpty()) Text("Add a proxy in Proxies to connect.")
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Box {
                        Button(onClick = { expanded = true }, enabled = ids.isNotEmpty()) {
                            Text("Connect VPN…")
                        }
                        DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
                            ids.forEach { id ->
                                DropdownMenuItem(
                                    text = { Text(truncateHandle(id)) },
                                    onClick = { connect(id) },
                                )
                            }
                        }
                    }
                    OutlinedButton(onClick = { connect("") }) { Text("Diagnostic (no traffic)") }
                }
            }
        }
    }
}
