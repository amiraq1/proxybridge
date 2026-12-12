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
import com.amiraq1.proxybridge.model.ProxySummary
import com.amiraq1.proxybridge.ui.truncateHandle
import androidx.compose.ui.res.stringResource
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.amiraq1.proxybridge.R
import com.amiraq1.proxybridge.ui.components.ProxyBridgeCard
import com.amiraq1.proxybridge.ui.components.StatusChip
import com.amiraq1.proxybridge.ui.components.StatusTone
import com.amiraq1.proxybridge.ui.theme.Dimens
import com.amiraq1.proxybridge.vpn.VpnController
import com.amiraq1.proxybridge.vpn.VpnFailureReason
import com.amiraq1.proxybridge.vpn.VpnSessionManager
import com.amiraq1.proxybridge.vpn.VpnState

/** Device testing: real proxy sessions and an explicit no-traffic diagnostic. */
@Composable
fun VpnDiagnosticCard(
    proxies: List<ProxySummary> = emptyList(),
    sessionManager: VpnSessionManager = VpnSessionManager.shared,
    controller: VpnController = remember { VpnController(sessionManager) },
) {
    val context = LocalContext.current
    val status by sessionManager.status.collectAsStateWithLifecycle()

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

    val (stateLabel, stateTone) = vpnStateLabelAndTone(status.state)

    ProxyBridgeCard {
        Column(
            verticalArrangement = Arrangement.spacedBy(Dimens.Space1),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    text = when (val id = status.proxyId) {
                        null -> stringResource(R.string.vpn_diag_title)
                        "" -> stringResource(R.string.vpn_diag_title)
                        else -> "VPN · ${truncateHandle(id)}"
                    },
                    style = MaterialTheme.typography.titleSmall,
                    modifier = Modifier.weight(1f),
                )
                StatusChip(label = stateLabel, tone = stateTone)
            }
            status.failureReason?.let { reason ->
                Text(
                    text = reason.name,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error,
                )
            }
            if (status.isActive) {
                if (stopFailed) {
                    Text(
                        text = "Could not request VPN stop. Try again.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
                OutlinedButton(onClick = {
                    try {
                        controller.disconnect(context)
                        stopFailed = false
                    } catch (_: RuntimeException) {
                        stopFailed = true
                    }
                }) { Text(stringResource(R.string.vpn_diag_disconnect)) }
            } else if (status.state != VpnState.REQUESTING_PERMISSION && status.state != VpnState.STOPPING) {
                Row(horizontalArrangement = Arrangement.spacedBy(Dimens.Space1)) {
                    Box {
                        Button(onClick = { expanded = true }, enabled = ids.isNotEmpty()) {
                            Text(stringResource(R.string.vpn_diag_connect))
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
                    OutlinedButton(onClick = { connect("") }) {
                        Text(stringResource(R.string.vpn_diag_connect))
                    }
                }
            }
        }
    }
}

@Composable
fun vpnStateLabelAndTone(state: VpnState): Pair<String, StatusTone> = when (state) {
    VpnState.DISCONNECTED -> stringResource(R.string.dash_vpn_disconnected) to StatusTone.Neutral
    VpnState.REQUESTING_PERMISSION,
    VpnState.CONNECTING -> stringResource(R.string.dash_vpn_connecting) to StatusTone.Pending
    VpnState.CONNECTED -> stringResource(R.string.dash_vpn_connected) to StatusTone.Healthy
    VpnState.RECONNECTING -> stringResource(R.string.dash_vpn_reconnecting) to StatusTone.Pending
    VpnState.STOPPING -> stringResource(R.string.dash_vpn_stopping) to StatusTone.Pending
    VpnState.FAILED -> stringResource(R.string.dash_vpn_failed) to StatusTone.Destructive
    VpnState.REVOKED -> stringResource(R.string.dash_vpn_revoked) to StatusTone.Degraded
}
