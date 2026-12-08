package com.amiraq1.proxybridge.ui.theme

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext

private val LightColors = lightColorScheme(
    primary = Color(0xFF0F5C99),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFD2E4FF),
    onPrimaryContainer = Color(0xFF001D36),
    secondary = Color(0xFF1F6F5B),
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFA7F2D9),
    onSecondaryContainer = Color(0xFF002118),
    error = Color(0xFFBA1A1A),
    surface = Color(0xFFF8FAFD),
    surfaceVariant = Color(0xFFE3E8F0)
)

private val DarkColors = darkColorScheme(
    primary = Color(0xFF9FCAFF),
    onPrimary = Color(0xFF003258),
    primaryContainer = Color(0xFF00497D),
    onPrimaryContainer = Color(0xFFD2E4FF),
    secondary = Color(0xFF8BD6BE),
    onSecondary = Color(0xFF00382B),
    secondaryContainer = Color(0xFF005140),
    onSecondaryContainer = Color(0xFFA7F2D9),
    error = Color(0xFFFFB4AB),
    surface = Color(0xFF101418),
    surfaceVariant = Color(0xFF1E242B)
)

@Composable
fun ProxyBridgeTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    val context = LocalContext.current
    val colorScheme = when {
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
            if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        }
        darkTheme -> DarkColors
        else -> LightColors
    }

    MaterialTheme(
        colorScheme = colorScheme,
        content = content
    )
}
