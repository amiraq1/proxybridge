package com.amiraq1.proxybridge.ui.screens

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.content.ContextCompat
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.amiraq1.proxybridge.vpn.VpnController
import com.amiraq1.proxybridge.vpn.VpnSessionManager
import com.amiraq1.proxybridge.vpn.VpnState

/**
 * TEMPORARY diagnostic card (PR-02 device testing only).
 *
 * Starts/stops the VPN service lifecycle with the NoOp engine and a
 * diagnostic-safe route. It forwards NO traffic and is not a product
 * VPN UI; the real VPN screen is PR-07. Remove this card then.
 */
@Composable
fun VpnDiagnosticCard(
    sessionManager: VpnSessionManager = VpnSessionManager.shared,
    controller: VpnController = remember { VpnController(sessionManager) },
) {
    val context = LocalContext.current
    val status by sessionManager.status.collectAsState()

    val notificationLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { /* Denied is acceptable: service still runs, notification may be hidden. */ }

    val consentLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        val granted = result.resultCode == Activity.RESULT_OK
        controller.onConsentResult(granted)
        if (granted) controller.connect(context)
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
                text = "VPN diagnostic (PR-02, no traffic forwarding)",
                style = MaterialTheme.typography.titleSmall,
            )
            Text(
                text = "State: ${status.state}" +
                    (status.failureReason?.let { " · $it" } ?: ""),
                style = MaterialTheme.typography.bodyMedium,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                            ContextCompat.checkSelfPermission(
                                context,
                                Manifest.permission.POST_NOTIFICATIONS,
                            ) != PackageManager.PERMISSION_GRANTED
                        ) {
                            notificationLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                        }
                        val consent = controller.prepareIntent(context)
                        if (consent != null) {
                            consentLauncher.launch(consent)
                        } else {
                            controller.connect(context)
                        }
                    },
                    enabled = status.state == VpnState.DISCONNECTED ||
                        status.state == VpnState.FAILED ||
                        status.state == VpnState.REVOKED,
                ) {
                    Text("Connect")
                }
                OutlinedButton(
                    onClick = { controller.disconnect(context) },
                    enabled = status.isActive,
                ) {
                    Text("Disconnect")
                }
            }
        }
    }
}
