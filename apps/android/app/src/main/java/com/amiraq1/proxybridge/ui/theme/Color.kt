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

// Calm "Operator" dark palette: quiet slate surfaces, steel-blue primary accent,
// forest-green healthy/unlocked secondary, warm amber warning for pending approvals,
// and clear red error for destructive/tampered states. High WCAG AA contrast preserved.
val DarkColorSchemeFallback = darkColorScheme(
    primary = Color(0xFF7CB3F0),
    onPrimary = Color(0xFF062749),
    primaryContainer = Color(0xFF143C68),
    onPrimaryContainer = Color(0xFFD6E7FF),
    secondary = Color(0xFF6CD4A1),
    onSecondary = Color(0xFF043822),
    secondaryContainer = Color(0xFF12472F),
    onSecondaryContainer = Color(0xFFBDF4D6),
    tertiary = Color(0xFFE0B45C),
    onTertiary = Color(0xFF3E2900),
    tertiaryContainer = Color(0xFF473104),
    onTertiaryContainer = Color(0xFFFFDFA0),
    background = Color(0xFF0D1117),
    onBackground = Color(0xFFE6EDF3),
    surface = Color(0xFF11161D),
    onSurface = Color(0xFFE6EDF3),
    surfaceVariant = Color(0xFF212832),
    onSurfaceVariant = Color(0xFFB7C2CE),
    surfaceContainerLow = Color(0xFF141A22),
    surfaceContainer = Color(0xFF171E27),
    surfaceContainerHigh = Color(0xFF1D2632),
    outline = Color(0xFF566375),
    outlineVariant = Color(0xFF2B3544),
    error = Color(0xFFFF8E87),
    onError = Color(0xFF5F0A0E),
    errorContainer = Color(0xFF541518),
    onErrorContainer = Color(0xFFFFDAD6)
)

// Calm "Operator" light palette: crisp cool-slate background, barely lifted cards,
// steel-blue primary, emerald secondary, warm amber warning container, accessible red error.
val LightColorSchemeFallback = lightColorScheme(
    primary = Color(0xFF1B5698),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFD7E6FB),
    onPrimaryContainer = Color(0xFF0B2547),
    secondary = Color(0xFF146C43),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFCFF1DD),
    onSecondaryContainer = Color(0xFF07311D),
    tertiary = Color(0xFF8A5400),
    onTertiary = Color(0xFFFFFFFF),
    tertiaryContainer = Color(0xFFFEEDBE),
    onTertiaryContainer = Color(0xFF3D2400),
    background = Color(0xFFF4F6F8),
    onBackground = Color(0xFF111827),
    surface = Color(0xFFF8FAFC),
    onSurface = Color(0xFF111827),
    surfaceVariant = Color(0xFFE3E8EF),
    onSurfaceVariant = Color(0xFF3B4656),
    surfaceContainerLow = Color(0xFFF1F4F8),
    surfaceContainer = Color(0xFFFAFBFD),
    surfaceContainerHigh = Color(0xFFF0F4F8),
    outline = Color(0xFF647284),
    outlineVariant = Color(0xFFD5DCE4),
    error = Color(0xFFB42318),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFEE4E2),
    onErrorContainer = Color(0xFF5D130D)
)

val DarkExtendedColors = ExtendedColors(
    healthy = SemanticColorToken(
        accent = Color(0xFF6CD4A1),
        container = Color(0xFF12472F),
        onContainer = Color(0xFFBDF4D6)
    ),
    degraded = SemanticColorToken(
        accent = Color(0xFFF0B446),
        container = Color(0xFF473104),
        onContainer = Color(0xFFFFDFA0)
    ),
    destructive = SemanticColorToken(
        accent = Color(0xFFFF8E87),
        container = Color(0xFF541518),
        onContainer = Color(0xFFFFDAD6)
    ),
    // Dedicated warning amber for pending approvals / attention (never error red or purple).
    pending = SemanticColorToken(
        accent = Color(0xFFF0B446),
        container = Color(0xFF3D2A05),
        onContainer = Color(0xFFFFDFA0)
    )
)

val LightExtendedColors = ExtendedColors(
    healthy = SemanticColorToken(
        accent = Color(0xFF146C43),
        container = Color(0xFFCFF1DD),
        onContainer = Color(0xFF07311D)
    ),
    degraded = SemanticColorToken(
        accent = Color(0xFF8A5400),
        container = Color(0xFFFEEDBE),
        onContainer = Color(0xFF3D2400)
    ),
    destructive = SemanticColorToken(
        accent = Color(0xFFB42318),
        container = Color(0xFFFEE4E2),
        onContainer = Color(0xFF5D130D)
    ),
    pending = SemanticColorToken(
        accent = Color(0xFF8A5400),
        container = Color(0xFFFEEDBE),
        onContainer = Color(0xFF3D2400)
    )
)

val LocalExtendedColors = staticCompositionLocalOf { DarkExtendedColors }
