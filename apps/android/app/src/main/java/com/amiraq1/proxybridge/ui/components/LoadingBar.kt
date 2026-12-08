package com.amiraq1.proxybridge.ui.components

import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

/**
 * Calm, non-jumping 2dp activity bar at the top edge of the operator viewport.
 */
@Composable
fun LoadingBar(
    visible: Boolean,
    modifier: Modifier = Modifier
) {
    if (visible) {
        LinearProgressIndicator(
            modifier = modifier
                .fillMaxWidth()
                .height(2.dp),
            color = MaterialTheme.colorScheme.primary,
            trackColor = MaterialTheme.colorScheme.surfaceVariant
        )
    } else {
        Spacer(
            modifier = modifier
                .fillMaxWidth()
                .height(2.dp)
        )
    }
}
