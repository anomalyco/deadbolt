package com.anomaly.deadbolt.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/* Deadbolt palette aligned with ios/Shared/Theme.swift:
 * obsidian surfaces, monochrome white primary accent, and the one Deadbolt red (#FF2A2A)
 * reserved for the keyhole mark, Deny, Delete, and errors. */
val Ink = Color(0xFF090909)
val Obsidian = Color(0xFF0B0D10)
val SurfaceDark = Color(0xFF14171C)
val SurfaceRaised = Color(0xFF1C2027)
val TextPrimary = Color(0xFFF5F5F7)
val TextMuted = Color(0xFF8E95A2)
val Accent = Color(0xFFF5F5F7)
val AccentDeep = Color(0xFFF5F5F7)
val OnAccent = Color(0xFF0A0A0A)
val DeadboltRed = Color(0xFFFF2A2A)
val Warn = Color(0xFFE5B566)
val Danger = DeadboltRed
val Hairline = Color(0x14FFFFFF)
val Outline = Color(0xFF282D36)

private val Scheme = darkColorScheme(
    primary = Accent,
    onPrimary = OnAccent,
    primaryContainer = SurfaceRaised,
    onPrimaryContainer = Accent,
    secondary = TextPrimary,
    onSecondary = OnAccent,
    secondaryContainer = SurfaceRaised,
    onSecondaryContainer = TextPrimary,
    tertiary = Warn,
    background = Obsidian,
    onBackground = TextPrimary,
    surface = SurfaceDark,
    onSurface = TextPrimary,
    surfaceVariant = SurfaceRaised,
    onSurfaceVariant = TextMuted,
    surfaceContainer = SurfaceDark,
    surfaceContainerHigh = SurfaceRaised,
    error = Danger,
    onError = Color.White,
    outline = Outline,
    outlineVariant = Color(0xFF20252E),
)

private val DeadboltShapes = Shapes(
    extraSmall = RoundedCornerShape(8.dp),
    small = RoundedCornerShape(10.dp),
    medium = RoundedCornerShape(14.dp),
    large = RoundedCornerShape(18.dp),
    extraLarge = RoundedCornerShape(24.dp),
)

private val DeadboltTypography = Typography(
    headlineSmall = TextStyle(
        fontFamily = FontFamily.Default,
        fontWeight = FontWeight.SemiBold,
        fontSize = 24.sp,
        lineHeight = 30.sp,
        letterSpacing = (-0.4).sp,
    ),
    titleLarge = TextStyle(
        fontFamily = FontFamily.Default,
        fontWeight = FontWeight.SemiBold,
        fontSize = 20.sp,
        lineHeight = 26.sp,
        letterSpacing = (-0.2).sp,
    ),
    titleMedium = TextStyle(
        fontFamily = FontFamily.Default,
        fontWeight = FontWeight.SemiBold,
        fontSize = 16.sp,
        lineHeight = 22.sp,
    ),
    bodyLarge = TextStyle(
        fontFamily = FontFamily.Default,
        fontWeight = FontWeight.Normal,
        fontSize = 16.sp,
        lineHeight = 24.sp,
    ),
    bodyMedium = TextStyle(
        fontFamily = FontFamily.Default,
        fontWeight = FontWeight.Normal,
        fontSize = 14.sp,
        lineHeight = 20.sp,
    ),
    labelLarge = TextStyle(
        fontFamily = FontFamily.Default,
        fontWeight = FontWeight.SemiBold,
        fontSize = 14.sp,
        lineHeight = 18.sp,
    ),
    labelMedium = TextStyle(
        fontFamily = FontFamily.Default,
        fontWeight = FontWeight.Medium,
        fontSize = 12.sp,
        lineHeight = 16.sp,
        letterSpacing = 0.2.sp,
    ),
)

val MonoFamily = FontFamily.Monospace

@Composable
fun DeadboltTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = Scheme,
        shapes = DeadboltShapes,
        typography = DeadboltTypography,
        content = content,
    )
}
