package com.amiraq1.proxybridge.ui.components

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import com.amiraq1.proxybridge.ui.theme.Dimens
import com.amiraq1.proxybridge.ui.theme.ProxyBridgeTextStyles
import com.amiraq1.proxybridge.ui.theme.extendedColors

@Composable
fun KpiTile(
    label: String,
    countText: String,
    modifier: Modifier = Modifier,
    tone: StatusTone = StatusTone.Neutral,
    enabled: Boolean = false,
    onClick: (() -> Unit)? = null
) {
    val ext = MaterialTheme.extendedColors
    val containerColor = when (tone) {
        StatusTone.Pending -> ext.pending.container
        StatusTone.Healthy -> ext.healthy.container
        StatusTone.Degraded -> ext.degraded.container
        StatusTone.Destructive -> ext.destructive.container
        StatusTone.Neutral -> MaterialTheme.colorScheme.surfaceContainer
    }
    val contentColor = when (tone) {
        StatusTone.Pending -> ext.pending.onContainer
        StatusTone.Healthy -> ext.healthy.onContainer
        StatusTone.Degraded -> ext.degraded.onContainer
        StatusTone.Destructive -> ext.destructive.onContainer
        StatusTone.Neutral -> MaterialTheme.colorScheme.onSurface
    }

    val isClickable = enabled && onClick != null
    val interactionModifier = if (isClickable) {
        Modifier
            .clip(Dimens.CardShape)
            .clickable(role = Role.Button, onClick = onClick!!)
    } else {
        Modifier
    }

    Card(
        modifier = modifier
            .defaultMinSize(minHeight = Dimens.MinTouchTarget)
            .semantics(mergeDescendants = true) {
                contentDescription = "$label: $countText"
            }
            .then(interactionModifier),
        shape = Dimens.CardShape,
        colors = CardDefaults.cardColors(
            containerColor = containerColor,
            contentColor = contentColor
        )
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(Dimens.Space1Half),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(Dimens.SpaceHalf)
        ) {
            Text(
                text = countText,
                style = ProxyBridgeTextStyles.NumericHeadline,
                maxLines = 1
            )
            Text(
                text = label,
                style = MaterialTheme.typography.labelMedium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}
