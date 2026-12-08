package com.amiraq1.proxybridge.ui.theme

import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color

@Immutable
data class SemanticColorToken(
    val accent: Color,
    val container: Color,
    val onContainer: Color
)

@Immutable
data class ExtendedColors(
    val healthy: SemanticColorToken,
    val degraded: SemanticColorToken,
    val destructive: SemanticColorToken,
    val pending: SemanticColorToken
)

val DarkColorSchemeFallback = darkColorScheme(
    primary = Color(0xFF4DD0E1),
    onPrimary = Color(0xFF00363D),
    primaryContainer = Color(0xFF004F58),
    onPrimaryContainer = Color(0xFF97F0FF),
    secondary = Color(0xFF5EEAD4),
    onSecondary = Color(0xFF00382F),
    secondaryContainer = Color(0xFF0F4C42),
    onSecondaryContainer = Color(0xFFA7F3D0),
    tertiary = Color(0xFFC4B5FD),
    onTertiary = Color(0xFF2E1F54),
    background = Color(0xFF0B1117),
    onBackground = Color(0xFFE2E8F0),
    surface = Color(0xFF0F1720),
    onSurface = Color(0xFFE2E8F0),
    surfaceVariant = Color(0xFF1A2430),
    onSurfaceVariant = Color(0xFFB6C2D2),
    surfaceContainerLow = Color(0xFF121C26),
    surfaceContainer = Color(0xFF16202B),
    surfaceContainerHigh = Color(0xFF1E2A37),
    outline = Color(0xFF475569),
    outlineVariant = Color(0xFF283545),
    error = Color(0xFFFFB4AB),
    onError = Color(0xFF690005),
    errorContainer = Color(0xFF5C1116),
    onErrorContainer = Color(0xFFFFDAD6)
)

val LightColorSchemeFallback = lightColorScheme(
    primary = Color(0xFF006874),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFF97F0FF),
    onPrimaryContainer = Color(0xFF001F24),
    secondary = Color(0xFF006A60),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFA7F3E7),
    onSecondaryContainer = Color(0xFF00201C),
    tertiary = Color(0xFF5B3FA8),
    onTertiary = Color(0xFFFFFFFF),
    background = Color(0xFFF5F8FB),
    onBackground = Color(0xFF0F172A),
    surface = Color(0xFFF8FAFC),
    onSurface = Color(0xFF0F172A),
    surfaceVariant = Color(0xFFE2E8F0),
    onSurfaceVariant = Color(0xFF334155),
    surfaceContainerLow = Color(0xFFF1F5F9),
    surfaceContainer = Color(0xFFEAF0F6),
    surfaceContainerHigh = Color(0xFFE2E8F0),
    outline = Color(0xFF64748B),
    outlineVariant = Color(0xFFCBD5E1),
    error = Color(0xFFBA1A1A),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFFDAD6),
    onErrorContainer = Color(0xFF5F0A10)
)

val DarkExtendedColors = ExtendedColors(
    healthy = SemanticColorToken(
        accent = Color(0xFF4ADE80),
        container = Color(0xFF0F3A28),
        onContainer = Color(0xFFB7F7D4)
    ),
    degraded = SemanticColorToken(
        accent = Color(0xFFFBBF24),
        container = Color(0xFF442C00),
        onContainer = Color(0xFFFFE08A)
    ),
    destructive = SemanticColorToken(
        accent = Color(0xFFF87171),
        container = Color(0xFF5C1116),
        onContainer = Color(0xFFFFDAD6)
    ),
    pending = SemanticColorToken(
        accent = Color(0xFFC4B5FD),
        container = Color(0xFF2E1F54),
        onContainer = Color(0xFFEADDFF)
    )
)

val LightExtendedColors = ExtendedColors(
    healthy = SemanticColorToken(
        accent = Color(0xFF15803D),
        container = Color(0xFFD3F5E1),
        onContainer = Color(0xFF073822)
    ),
    degraded = SemanticColorToken(
        accent = Color(0xFFB45309),
        container = Color(0xFFFFEDBF),
        onContainer = Color(0xFF3B2500)
    ),
    destructive = SemanticColorToken(
        accent = Color(0xFFB91C1C),
        container = Color(0xFFFFDAD6),
        onContainer = Color(0xFF5F0A10)
    ),
    pending = SemanticColorToken(
        accent = Color(0xFF6D28D9),
        container = Color(0xFFECE0FF),
        onContainer = Color(0xFF271450)
    )
)

val LocalExtendedColors = staticCompositionLocalOf { DarkExtendedColors }
