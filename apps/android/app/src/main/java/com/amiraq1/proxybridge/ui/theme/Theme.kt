package com.amiraq1.proxybridge.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.ReadOnlyComposable
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.LayoutDirection

val MaterialTheme.extendedColors: ExtendedColors
    @Composable
    @ReadOnlyComposable
    get() = LocalExtendedColors.current

val ProxyBridgeShapes = Shapes(
    extraSmall = Dimens.CardShape,
    small = Dimens.CardShape,
    medium = Dimens.CardShape,
    large = Dimens.CardShape,
    extraLarge = Dimens.CardShape
)

/**
 * Operator theme for ProxyBridge. Dynamic wallpaper color is permanently disabled so the
 * zero-trust operator console retains stable semantic contrast across Android 12+ devices.
 */
@Composable
fun ProxyBridgeTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    @Suppress("UNUSED_PARAMETER") dynamicColor: Boolean = false,
    content: @Composable () -> Unit
) {
    val colorScheme = if (darkTheme) DarkColorSchemeFallback else LightColorSchemeFallback
    val extendedColors = if (darkTheme) DarkExtendedColors else LightExtendedColors

    CompositionLocalProvider(
        LocalLayoutDirection provides LayoutDirection.Ltr,
        LocalExtendedColors provides extendedColors
    ) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = ProxyBridgeTypography,
            shapes = ProxyBridgeShapes,
            content = content
        )
    }
}
