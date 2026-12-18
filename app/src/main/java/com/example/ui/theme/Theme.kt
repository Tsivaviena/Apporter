package com.example.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.unit.dp

private val MagiskPortDarkScheme = darkColorScheme(
    primary = CyanPrimary,
    onPrimary = OnCyan,
    primaryContainer = CyanContainer,
    onPrimaryContainer = CyanPrimary,
    secondary = IndigoVendor,
    onSecondary = TextPrimary,
    secondaryContainer = IndigoContainer,
    onSecondaryContainer = IndigoVendor,
    tertiary = StatusOk,
    onTertiary = ObsidianBg,
    tertiaryContainer = StatusOkBg,
    onTertiaryContainer = StatusOk,
    background = ObsidianBg,
    onBackground = TextPrimary,
    surface = SlateSurface,
    onSurface = TextPrimary,
    surfaceVariant = SlateCard,
    onSurfaceVariant = TextSecondary,
    surfaceContainerLowest = ObsidianBg,
    surfaceContainerLow = SlateSurface,
    surfaceContainer = SlateCard,
    surfaceContainerHigh = SlateElevated,
    surfaceContainerHighest = SlateElevated,
    outline = SlateBorder,
    outlineVariant = SlateBorder,
    error = StatusError,
    onError = TextPrimary,
    errorContainer = StatusErrorBg,
    onErrorContainer = StatusError
)

private val AppShapes = Shapes(
    small = RoundedCornerShape(8.dp),
    medium = RoundedCornerShape(12.dp),
    large = RoundedCornerShape(16.dp),
    extraLarge = RoundedCornerShape(22.dp)
)

@Composable
fun MagiskPortTheme(
    content: @Composable () -> Unit
) {
    MaterialTheme(
        colorScheme = MagiskPortDarkScheme,
        typography = AppTypography,
        shapes = AppShapes,
        content = content
    )
}
