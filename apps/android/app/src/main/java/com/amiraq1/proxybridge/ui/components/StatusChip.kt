package com.amiraq1.proxybridge.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Error
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import com.amiraq1.proxybridge.ui.theme.Dimens
import com.amiraq1.proxybridge.ui.theme.extendedColors

enum class StatusTone {
    Healthy,
    Degraded,
    Destructive,
    Pending,
    Neutral
}

@Composable
fun StatusChip(
    label: String,
    tone: StatusTone,
    modifier: Modifier = Modifier,
    icon: ImageVector? = null
) {
    val (container, content, defaultIcon) = resolveToneVisuals(tone)
    val resolvedIcon = icon ?: defaultIcon

    Surface(
        modifier = modifier,
        shape = Dimens.PillShape,
        color = container,
        contentColor = content
    ) {
        Row(
            modifier = Modifier.padding(horizontal = Dimens.Space1Half, vertical = Dimens.SpaceHalf),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(Dimens.SpaceHalf)
        ) {
            Icon(
                imageVector = resolvedIcon,
                contentDescription = null,
                modifier = Modifier.size(Dimens.IconSmall)
            )
            Text(
                text = label,
                style = MaterialTheme.typography.labelMedium,
                maxLines = 1
            )
        }
    }
}

@Composable
private fun resolveToneVisuals(tone: StatusTone): Triple<Color, Color, ImageVector> {
    val ext = MaterialTheme.extendedColors
    return when (tone) {
        StatusTone.Healthy -> Triple(ext.healthy.container, ext.healthy.onContainer, Icons.Filled.CheckCircle)
        StatusTone.Degraded -> Triple(ext.degraded.container, ext.degraded.onContainer, Icons.Filled.Warning)
        StatusTone.Destructive -> Triple(ext.destructive.container, ext.destructive.onContainer, Icons.Filled.Error)
        StatusTone.Pending -> Triple(ext.pending.container, ext.pending.onContainer, Icons.Filled.Lock)
        StatusTone.Neutral -> Triple(
            MaterialTheme.colorScheme.surfaceVariant,
            MaterialTheme.colorScheme.onSurfaceVariant,
            Icons.Filled.Info
        )
    }
}
