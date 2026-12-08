package com.amiraq1.proxybridge.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Http
import androidx.compose.material.icons.filled.Lan
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import com.amiraq1.proxybridge.ui.theme.Dimens
import java.util.Locale

@Composable
fun ProtocolPill(
    protocol: String,
    modifier: Modifier = Modifier
) {
    val normalized = protocol.trim().lowercase(Locale.ROOT)
    val icon: ImageVector = when (normalized) {
        "https" -> Icons.Filled.Shield
        "http" -> Icons.Filled.Http
        "socks5" -> Icons.Filled.Lan
        "wireguard" -> Icons.Filled.VpnKey
        else -> Icons.Filled.Lan
    }

    Surface(
        modifier = modifier,
        shape = Dimens.PillShape,
        color = MaterialTheme.colorScheme.primaryContainer,
        contentColor = MaterialTheme.colorScheme.onPrimaryContainer
    ) {
        Row(
            modifier = Modifier.padding(horizontal = Dimens.Space1Half, vertical = Dimens.SpaceHalf),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(Dimens.SpaceHalf)
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                modifier = Modifier.size(Dimens.IconSmall)
            )
            Text(
                text = normalized.uppercase(Locale.ROOT),
                style = MaterialTheme.typography.labelMedium,
                maxLines = 1
            )
        }
    }
}
