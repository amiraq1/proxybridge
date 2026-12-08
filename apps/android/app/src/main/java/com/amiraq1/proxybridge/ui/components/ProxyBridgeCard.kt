package com.amiraq1.proxybridge.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import com.amiraq1.proxybridge.ui.theme.Dimens
import com.amiraq1.proxybridge.ui.theme.ProxyBridgeTheme
import com.amiraq1.proxybridge.ui.theme.extendedColors

/**
 * Single canonical card container for the ProxyBridge Operator UI: subtle elevation via
 * surface tone and a hairline border, avoiding heavy shadows or gradients.
 */
@Composable
fun ProxyBridgeCard(
    modifier: Modifier = Modifier,
    prominent: Boolean = false,
    tone: StatusTone? = null,
    contentPadding: PaddingValues = PaddingValues(Dimens.CardPadding),
    onClick: (() -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit
) {
    val ext = MaterialTheme.extendedColors
    val containerColor: Color = when {
        tone == StatusTone.Destructive -> ext.destructive.container.copy(alpha = 0.28f)
        tone == StatusTone.Pending || tone == StatusTone.Degraded -> ext.pending.container.copy(alpha = 0.24f)
        tone == StatusTone.Healthy -> ext.healthy.container.copy(alpha = 0.22f)
        prominent -> MaterialTheme.colorScheme.surfaceContainerHigh
        else -> MaterialTheme.colorScheme.surfaceContainer
    }
    val borderColor: Color = when (tone) {
        StatusTone.Destructive -> ext.destructive.accent.copy(alpha = 0.65f)
        StatusTone.Pending, StatusTone.Degraded -> ext.pending.accent.copy(alpha = 0.55f)
        StatusTone.Healthy -> ext.healthy.accent.copy(alpha = 0.50f)
        StatusTone.Neutral, null -> MaterialTheme.colorScheme.outlineVariant
    }

    val colors = CardDefaults.cardColors(
        containerColor = containerColor,
        contentColor = MaterialTheme.colorScheme.onSurface
    )
    val border = BorderStroke(Dimens.BorderWidth, borderColor)
    val elevation = CardDefaults.cardElevation(defaultElevation = 0.dp)

    if (onClick != null) {
        Card(
            onClick = onClick,
            modifier = modifier.fillMaxWidth(),
            shape = Dimens.CardShape,
            colors = colors,
            border = border,
            elevation = elevation
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(contentPadding),
                content = content
            )
        }
    } else {
        Card(
            modifier = modifier.fillMaxWidth(),
            shape = Dimens.CardShape,
            colors = colors,
            border = border,
            elevation = elevation
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(contentPadding),
                content = content
            )
        }
    }
}

@Preview(showBackground = true)
@Composable
private fun ProxyBridgeCardPreview() {
    ProxyBridgeTheme(darkTheme = false) {
        ProxyBridgeCard(modifier = Modifier.padding(Dimens.Space2)) {
            Text(text = "Operator console card", style = MaterialTheme.typography.titleMedium)
            Text(
                text = "Quiet surface with 1dp outlineVariant hairline.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Preview(showBackground = true)
@Composable
private fun ProxyBridgeCardDarkDestructivePreview() {
    ProxyBridgeTheme(darkTheme = true) {
        ProxyBridgeCard(
            modifier = Modifier.padding(Dimens.Space2),
            tone = StatusTone.Destructive
        ) {
            Text(text = "Destructive scope", style = MaterialTheme.typography.titleMedium)
            Text(
                text = "Highlighted only when operator confirmation is destructive.",
                style = MaterialTheme.typography.bodySmall
            )
        }
    }
}
