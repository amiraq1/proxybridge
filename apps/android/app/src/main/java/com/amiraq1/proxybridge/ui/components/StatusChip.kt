package com.amiraq1.proxybridge.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Error
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Schedule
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
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.tooling.preview.Preview
import com.amiraq1.proxybridge.ui.theme.Dimens
import com.amiraq1.proxybridge.ui.theme.ProxyBridgeTheme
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
    val (container, content, borderColor, defaultIcon) = resolveToneVisuals(tone)
    val resolvedIcon = icon ?: defaultIcon

    Surface(
        modifier = modifier.semantics(mergeDescendants = true) {},
        shape = Dimens.PillShape,
        color = container,
        contentColor = content,
        border = BorderStroke(Dimens.BorderWidth, borderColor)
    ) {
        Row(
            modifier = Modifier.padding(horizontal = Dimens.Space1, vertical = Dimens.SpaceHalf),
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

private data class ToneVisuals(
    val container: Color,
    val content: Color,
    val border: Color,
    val icon: ImageVector
)

@Composable
private fun resolveToneVisuals(tone: StatusTone): ToneVisuals {
    val ext = MaterialTheme.extendedColors
    return when (tone) {
        StatusTone.Healthy -> ToneVisuals(
            container = ext.healthy.container,
            content = ext.healthy.onContainer,
            border = ext.healthy.accent.copy(alpha = 0.45f),
            icon = Icons.Filled.CheckCircle
        )
        StatusTone.Degraded -> ToneVisuals(
            container = ext.degraded.container,
            content = ext.degraded.onContainer,
            border = ext.degraded.accent.copy(alpha = 0.45f),
            icon = Icons.Filled.Warning
        )
        StatusTone.Destructive -> ToneVisuals(
            container = ext.destructive.container,
            content = ext.destructive.onContainer,
            border = ext.destructive.accent.copy(alpha = 0.55f),
            icon = Icons.Filled.Error
        )
        StatusTone.Pending -> ToneVisuals(
            container = ext.pending.container,
            content = ext.pending.onContainer,
            border = ext.pending.accent.copy(alpha = 0.50f),
            icon = Icons.Filled.Schedule
        )
        StatusTone.Neutral -> ToneVisuals(
            container = MaterialTheme.colorScheme.surfaceVariant,
            content = MaterialTheme.colorScheme.onSurfaceVariant,
            border = MaterialTheme.colorScheme.outlineVariant,
            icon = Icons.Filled.Info
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Preview(showBackground = true)
@Composable
private fun StatusChipAllTonesLightPreview() {
    ProxyBridgeTheme(darkTheme = false) {
        FlowRow(
            modifier = Modifier.padding(Dimens.Space2),
            horizontalArrangement = Arrangement.spacedBy(Dimens.ChipGap),
            verticalArrangement = Arrangement.spacedBy(Dimens.ChipGap)
        ) {
            StatusChip(label = "Unlocked", tone = StatusTone.Healthy)
            StatusChip(label = "Locked", tone = StatusTone.Neutral, icon = Icons.Filled.Lock)
            StatusChip(label = "Pending approval", tone = StatusTone.Pending)
            StatusChip(label = "Degraded", tone = StatusTone.Degraded)
            StatusChip(label = "Mismatch", tone = StatusTone.Destructive)
        }
    }
}
