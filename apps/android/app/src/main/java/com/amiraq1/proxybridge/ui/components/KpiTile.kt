package com.amiraq1.proxybridge.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.tooling.preview.Preview
import com.amiraq1.proxybridge.ui.theme.Dimens
import com.amiraq1.proxybridge.ui.theme.ProxyBridgeTextStyles
import com.amiraq1.proxybridge.ui.theme.ProxyBridgeTheme

@Composable
fun MetricTile(
    label: String,
    value: String,
    modifier: Modifier = Modifier,
    caption: String? = null,
    tone: StatusTone? = null,
    enabled: Boolean = false,
    onClick: (() -> Unit)? = null
) {
    ProxyBridgeCard(
        modifier = modifier
            .defaultMinSize(minHeight = Dimens.MinTouchTarget)
            .semantics(mergeDescendants = true) {},
        tone = tone,
        contentPadding = PaddingValues(Dimens.CompactPadding),
        onClick = if (enabled && onClick != null) onClick else null
    ) {
        Column(
            modifier = Modifier.fillMaxWidth(),
            horizontalAlignment = Alignment.Start,
            verticalArrangement = Arrangement.spacedBy(Dimens.SpaceHalf)
        ) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = value,
                style = ProxyBridgeTextStyles.NumericHeadline,
                maxLines = 1
            )
            if (!caption.isNullOrBlank()) {
                Text(
                    text = caption,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

@Composable
fun KpiTile(
    label: String,
    countText: String,
    modifier: Modifier = Modifier,
    tone: StatusTone = StatusTone.Neutral,
    enabled: Boolean = false,
    onClick: (() -> Unit)? = null,
    caption: String? = null
) {
    MetricTile(
        label = label,
        value = countText,
        modifier = modifier,
        caption = caption,
        tone = if (tone == StatusTone.Neutral) null else tone,
        enabled = enabled,
        onClick = onClick
    )
}

@Preview(showBackground = true)
@Composable
private fun MetricTilePreview() {
    ProxyBridgeTheme {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(Dimens.Space2),
            horizontalArrangement = Arrangement.spacedBy(Dimens.CardGap)
        ) {
            MetricTile(
                label = "Providers",
                value = "2",
                caption = "default",
                modifier = Modifier.weight(1f)
            )
            MetricTile(
                label = "Proxies",
                value = "5",
                caption = "active",
                modifier = Modifier.weight(1f)
            )
            MetricTile(
                label = "Journal",
                value = "1",
                caption = "pending",
                tone = StatusTone.Pending,
                modifier = Modifier.weight(1f)
            )
        }
    }
}
