package com.example.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.unit.dp

private val ExeCoreColorScheme = darkColorScheme(
    primary = CyanPulse,
    onPrimary = SiliconObsidian,
    primaryContainer = CyanPulseContainer,
    onPrimaryContainer = CyanTextOnContainer,
    secondary = AmberRegister,
    onSecondary = SiliconObsidian,
    secondaryContainer = AmberContainer,
    onSecondaryContainer = AmberTextOnContainer,
    tertiary = EmeraldKernel,
    onTertiary = SiliconObsidian,
    tertiaryContainer = EmeraldContainer,
    onTertiaryContainer = TextPrimary,
    error = RoseFault,
    onError = TextPrimary,
    errorContainer = RoseContainer,
    onErrorContainer = TextPrimary,
    background = SiliconObsidian,
    onBackground = TextPrimary,
    surface = SiliconSurface,
    onSurface = TextPrimary,
    surfaceVariant = SiliconSurfaceElevated,
    onSurfaceVariant = TextSecondary,
    surfaceContainerLowest = SiliconObsidian,
    surfaceContainerLow = SiliconSurface,
    surfaceContainer = SiliconSurfaceElevated,
    surfaceContainerHigh = SiliconSurfaceHighest,
    outline = SiliconBorder,
    outlineVariant = SiliconBorder.copy(alpha = 0.55f),
)

val ExeCoreShapes = Shapes(
    extraSmall = RoundedCornerShape(6.dp),
    small = RoundedCornerShape(10.dp),
    medium = RoundedCornerShape(14.dp),
    large = RoundedCornerShape(18.dp),
    extraLarge = RoundedCornerShape(24.dp),
)

@Composable
fun ExeCoreTheme(
    content: @Composable () -> Unit,
) {
    MaterialTheme(
        colorScheme = ExeCoreColorScheme,
        typography = ExeCoreTypography,
        shapes = ExeCoreShapes,
        content = content
    )
}
