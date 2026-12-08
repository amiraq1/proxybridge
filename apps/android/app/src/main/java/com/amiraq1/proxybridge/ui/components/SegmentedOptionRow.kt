package com.amiraq1.proxybridge.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import com.amiraq1.proxybridge.ui.theme.Dimens
import com.amiraq1.proxybridge.ui.theme.ProxyBridgeTextStyles
import com.amiraq1.proxybridge.ui.theme.ProxyBridgeTheme

data class SegmentedOption<T>(
    val value: T,
    val label: String,
    val isNumeric: Boolean = false
)

/**
 * Calm Operator single-choice segmented selector using unified 12dp geometry,
 * 48dp minimum touch targets, and explicit radio-group semantics without layout z-index jitter.
 */
@Composable
fun <T> SegmentedOptionRow(
    options: List<SegmentedOption<T>>,
    selectedValue: T,
    onSelect: (T) -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true
) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = Dimens.PillShape,
        color = MaterialTheme.colorScheme.surfaceContainerLow,
        border = BorderStroke(Dimens.BorderWidth, MaterialTheme.colorScheme.outlineVariant)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .selectableGroup()
                .padding(Dimens.SpaceHalf),
            horizontalArrangement = Arrangement.spacedBy(Dimens.SpaceHalf),
            verticalAlignment = Alignment.CenterVertically
        ) {
            val innerShape = RoundedCornerShape(8.dp)
            options.forEach { option ->
                val selected = option.value == selectedValue
                val containerColor = if (selected) {
                    MaterialTheme.colorScheme.primaryContainer
                } else {
                    Color.Transparent
                }
                val contentColor = if (selected) {
                    MaterialTheme.colorScheme.onPrimaryContainer
                } else {
                    MaterialTheme.colorScheme.onSurfaceVariant
                }
                val textStyle: TextStyle = if (option.isNumeric) {
                    ProxyBridgeTextStyles.NumericBody
                } else {
                    MaterialTheme.typography.labelLarge
                }.copy(
                    fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium
                )

                Surface(
                    shape = innerShape,
                    color = containerColor,
                    contentColor = contentColor,
                    modifier = Modifier
                        .weight(1f)
                        .defaultMinSize(minHeight = Dimens.MinTouchTarget)
                        .clip(innerShape)
                        .selectable(
                            selected = selected,
                            enabled = enabled,
                            role = Role.RadioButton,
                            onClick = { onSelect(option.value) }
                        )
                ) {
                    Box(
                        contentAlignment = Alignment.Center,
                        modifier = Modifier.padding(
                            horizontal = Dimens.Space1,
                            vertical = Dimens.Space1
                        )
                    ) {
                        Text(
                            text = option.label,
                            style = textStyle,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
        }
    }
}

@Preview(showBackground = true)
@Composable
private fun SegmentedOptionRowPreview() {
    ProxyBridgeTheme(darkTheme = false) {
        SegmentedOptionRow(
            options = listOf(
                SegmentedOption(false, "Direct"),
                SegmentedOption(true, "Proxy")
            ),
            selectedValue = true,
            onSelect = {},
            modifier = Modifier.padding(Dimens.Space2)
        )
    }
}
