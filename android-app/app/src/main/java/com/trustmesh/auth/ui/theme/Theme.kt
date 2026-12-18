package com.trustmesh.auth.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.unit.dp

private val TrustMeshDarkColorScheme = darkColorScheme(
  primary = EmeraldPrimary,
  onPrimary = EmeraldOnPrimary,
  primaryContainer = EmeraldContainer,
  onPrimaryContainer = EmeraldOnContainer,
  secondary = CyanSecondary,
  onSecondary = CyanOnSecondary,
  secondaryContainer = CyanContainer,
  onSecondaryContainer = CyanOnContainer,
  tertiary = AmberTertiary,
  onTertiary = AmberOnTertiary,
  tertiaryContainer = AmberContainer,
  onTertiaryContainer = AmberOnContainer,
  error = CrimsonError,
  onError = CrimsonOnError,
  errorContainer = CrimsonContainer,
  onErrorContainer = CrimsonOnContainer,
  background = ObsidianBg,
  onBackground = SlateTextPrimary,
  surface = ObsidianSurface,
  onSurface = SlateTextPrimary,
  surfaceVariant = ObsidianSurfaceVariant,
  onSurfaceVariant = SlateTextSecondary,
  outline = ObsidianOutline,
)

private val TrustMeshLightColorScheme = lightColorScheme(
  primary = LightEmeraldPrimary,
  onPrimary = LightSurface,
  primaryContainer = LightEmeraldContainer,
  onPrimaryContainer = LightEmeraldOnContainer,
  secondary = LightCyanSecondary,
  onSecondary = LightSurface,
  secondaryContainer = LightCyanContainer,
  onSecondaryContainer = LightCyanOnContainer,
  tertiary = LightAmberTertiary,
  onTertiary = LightSurface,
  tertiaryContainer = LightAmberContainer,
  onTertiaryContainer = LightAmberOnContainer,
  error = LightCrimsonError,
  onError = LightSurface,
  errorContainer = LightCrimsonContainer,
  onErrorContainer = LightCrimsonOnContainer,
  background = LightBg,
  onBackground = LightTextPrimary,
  surface = LightSurface,
  onSurface = LightTextPrimary,
  surfaceVariant = LightSurfaceVariant,
  onSurfaceVariant = LightTextSecondary,
  outline = LightOutline,
)

private val TrustMeshShapes = Shapes(
  small = RoundedCornerShape(8.dp),
  medium = RoundedCornerShape(14.dp),
  large = RoundedCornerShape(18.dp),
)

@Composable
fun TrustMeshAuthTheme(
  darkTheme: Boolean = isSystemInDarkTheme(),
  content: @Composable () -> Unit,
) {
  val colorScheme = if (darkTheme) TrustMeshDarkColorScheme else TrustMeshLightColorScheme
  MaterialTheme(
    colorScheme = colorScheme,
    typography = TrustMeshTypography,
    shapes = TrustMeshShapes,
    content = content,
  )
}
