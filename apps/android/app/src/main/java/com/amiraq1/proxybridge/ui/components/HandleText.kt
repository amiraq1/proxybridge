package com.amiraq1.proxybridge.ui.components

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.UnfoldMore
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.tooling.preview.Preview
import com.amiraq1.proxybridge.R
import com.amiraq1.proxybridge.ui.theme.Dimens
import com.amiraq1.proxybridge.ui.theme.ProxyBridgeTextStyles
import com.amiraq1.proxybridge.ui.theme.ProxyBridgeTheme
import com.amiraq1.proxybridge.ui.truncateHandle

/**
 * Displays a non-secret operator identifier or digest (proxy_id, approval_id, provider_id,
 * correlation_tag, params_hash, or audit entry_hash) middle-truncated in monospace, with a
 * tap-to-inspect details sheet/dialog and safe clipboard copy. NEVER pass secret material.
 */
@Composable
fun HandleText(
    value: String,
    modifier: Modifier = Modifier,
    label: String? = null,
    headChars: Int = 8,
    tailChars: Int = 4,
    copyable: Boolean = true
) {
    val clean = value.trim()
    val truncated = truncateHandle(clean, head = headChars, tail = tailChars)
    var showDetails by remember(clean) { mutableStateOf(false) }
    var copied by remember(clean) { mutableStateOf(false) }
    val clipboard = LocalClipboardManager.current

    val accessibleText = buildString {
        if (!label.isNullOrBlank()) {
            append(label)
            append(": ")
        }
        append(truncated)
        if (copyable && clean.isNotBlank()) {
            append(". ")
            append(stringResource(R.string.cd_handle_tap_inspect))
        }
    }

    Surface(
        modifier = modifier
            .defaultMinSize(minHeight = if (copyable) Dimens.MinTouchTarget else Dimens.SpaceHalf)
            .clip(Dimens.CardShape)
            .then(
                if (copyable && clean.isNotBlank()) {
                    Modifier.clickable(
                        role = Role.Button,
                        onClick = {
                            copied = false
                            showDetails = true
                        }
                    )
                } else {
                    Modifier
                }
            )
            .semantics(mergeDescendants = true) {
                contentDescription = accessibleText
            },
        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
        shape = Dimens.CardShape
    ) {
        Row(
            modifier = Modifier.padding(horizontal = Dimens.Space1, vertical = Dimens.SpaceHalf),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(Dimens.SpaceHalf)
        ) {
            if (!label.isNullOrBlank()) {
                Text(
                    text = label,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1
                )
            }
            Text(
                text = truncated,
                style = ProxyBridgeTextStyles.MonospaceMeta,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f, fill = false)
            )
            if (copyable && clean.isNotBlank()) {
                Icon(
                    imageVector = Icons.Filled.UnfoldMore,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(Dimens.IconSmall)
                )
            }
        }
    }

    if (showDetails) {
        AlertDialog(
            onDismissRequest = { showDetails = false },
            shape = Dimens.DialogShape,
            title = {
                Text(
                    text = label ?: stringResource(R.string.handle_details_title),
                    style = MaterialTheme.typography.titleMedium
                )
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(Dimens.Space1)) {
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceVariant,
                        shape = Dimens.CardShape,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = clean,
                            style = ProxyBridgeTextStyles.MonospaceMeta,
                            modifier = Modifier.padding(Dimens.Space1Half)
                        )
                    }
                    Text(
                        text = stringResource(R.string.handle_non_secret_note),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        clipboard.setText(AnnotatedString(clean))
                        copied = true
                    },
                    modifier = Modifier.defaultMinSize(minHeight = Dimens.MinTouchTarget)
                ) {
                    Icon(
                        imageVector = if (copied) Icons.Filled.Check else Icons.Filled.ContentCopy,
                        contentDescription = null,
                        modifier = Modifier.size(Dimens.IconSmall)
                    )
                    Spacer(Modifier.width(Dimens.SpaceHalf))
                    Text(
                        stringResource(
                            if (copied) R.string.action_copied else R.string.action_copy_handle
                        )
                    )
                }
            },
            dismissButton = {
                TextButton(
                    onClick = { showDetails = false },
                    modifier = Modifier.defaultMinSize(minHeight = Dimens.MinTouchTarget)
                ) {
                    Text(stringResource(R.string.action_close))
                }
            }
        )
    }
}

@Preview(showBackground = true)
@Composable
private fun HandleTextPreview() {
    ProxyBridgeTheme(darkTheme = false) {
        Column(
            modifier = Modifier.padding(Dimens.Space2),
            verticalArrangement = Arrangement.spacedBy(Dimens.Space1)
        ) {
            HandleText(
                label = "proxy_id",
                value = "px_0195a8f29b417d9c8e12a34f"
            )
            HandleText(
                label = "params_hash",
                value = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            )
        }
    }
}
