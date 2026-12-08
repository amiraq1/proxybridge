package com.amiraq1.proxybridge.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ErrorOutline
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.tooling.preview.Preview
import com.amiraq1.proxybridge.R
import com.amiraq1.proxybridge.ui.theme.Dimens
import com.amiraq1.proxybridge.ui.theme.ProxyBridgeTheme
import com.amiraq1.proxybridge.ui.theme.extendedColors

/**
 * Distinct inline error surface, separated cleanly from transient success Snackbars.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun InlineErrorBanner(
    message: String,
    modifier: Modifier = Modifier,
    actionLabel: String? = null,
    onAction: (() -> Unit)? = null,
    onDismiss: (() -> Unit)? = null
) {
    val ext = MaterialTheme.extendedColors
    Surface(
        modifier = modifier
            .fillMaxWidth()
            .semantics { liveRegion = LiveRegionMode.Polite },
        shape = Dimens.CardShape,
        color = ext.destructive.container,
        contentColor = ext.destructive.onContainer,
        border = BorderStroke(Dimens.BorderWidth, ext.destructive.accent.copy(alpha = 0.65f))
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = Dimens.Space1Half, vertical = Dimens.Space1)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.Top
            ) {
                Icon(
                    imageVector = Icons.Filled.ErrorOutline,
                    contentDescription = null,
                    modifier = Modifier
                        .padding(top = Dimens.SpaceHalf)
                        .size(Dimens.IconMedium)
                )
                Spacer(Modifier.width(Dimens.Space1))
                Text(
                    text = message,
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.weight(1f)
                )
                if (onDismiss != null) {
                    IconButton(
                        onClick = onDismiss,
                        modifier = Modifier.defaultMinSize(
                            minWidth = Dimens.MinTouchTarget,
                            minHeight = Dimens.MinTouchTarget
                        )
                    ) {
                        Icon(
                            imageVector = Icons.Filled.Close,
                            contentDescription = stringResource(R.string.cd_dismiss_error)
                        )
                    }
                }
            }
            if (!actionLabel.isNullOrBlank() && onAction != null) {
                FlowRow(horizontalArrangement = Arrangement.End, modifier = Modifier.fillMaxWidth()) {
                    TextButton(
                        onClick = onAction,
                        colors = ButtonDefaults.textButtonColors(contentColor = ext.destructive.onContainer),
                        modifier = Modifier.defaultMinSize(minHeight = Dimens.MinTouchTarget)
                    ) {
                        Text(actionLabel)
                    }
                }
            }
        }
    }
}

/**
 * Dedicated attention/warning container (never error color unless explicitly destructive).
 */
@Composable
fun InlineWarningBanner(
    title: String,
    message: String,
    modifier: Modifier = Modifier,
    isDestructive: Boolean = false,
    actionLabel: String? = null,
    onAction: (() -> Unit)? = null
) {
    val ext = MaterialTheme.extendedColors
    val token = if (isDestructive) ext.destructive else ext.pending
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = Dimens.CardShape,
        color = token.container,
        contentColor = token.onContainer,
        border = BorderStroke(Dimens.BorderWidth, token.accent.copy(alpha = 0.65f))
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(Dimens.CardPadding),
            verticalArrangement = Arrangement.spacedBy(Dimens.Space1)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    imageVector = Icons.Filled.Warning,
                    contentDescription = null,
                    modifier = Modifier.size(Dimens.IconMedium)
                )
                Spacer(Modifier.width(Dimens.Space1))
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleMedium,
                    modifier = Modifier.weight(1f)
                )
            }
            Text(
                text = message,
                style = MaterialTheme.typography.bodyMedium
            )
            if (!actionLabel.isNullOrBlank() && onAction != null) {
                TextButton(
                    onClick = onAction,
                    colors = ButtonDefaults.textButtonColors(contentColor = token.onContainer),
                    modifier = Modifier
                        .align(Alignment.End)
                        .defaultMinSize(minHeight = Dimens.MinTouchTarget)
                ) {
                    Text(actionLabel)
                }
            }
        }
    }
}

@Preview(showBackground = true)
@Composable
private fun InlineBannersLightPreview() {
    ProxyBridgeTheme(darkTheme = false) {
        Column(
            modifier = Modifier.padding(Dimens.Space2),
            verticalArrangement = Arrangement.spacedBy(Dimens.Space1Half)
        ) {
            InlineErrorBanner(
                message = "VAULT_LOCKED: Unlock vault before provisioning.",
                actionLabel = "Retry",
                onAction = {},
                onDismiss = {}
            )
            InlineWarningBanner(
                title = "1 approval waiting",
                message = "An out-of-band confirmation requires your review.",
                actionLabel = "Review Approvals",
                onAction = {}
            )
        }
    }
}
