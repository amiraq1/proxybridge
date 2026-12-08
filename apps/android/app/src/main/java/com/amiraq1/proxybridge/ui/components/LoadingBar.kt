package com.amiraq1.proxybridge.ui.components

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier

@Composable
fun LoadingBar(
    visible: Boolean,
    modifier: Modifier = Modifier
) {
    if (visible) {
        LinearProgressIndicator(modifier = modifier.fillMaxWidth())
    }
}
