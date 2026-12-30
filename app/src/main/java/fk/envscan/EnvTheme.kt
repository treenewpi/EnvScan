package fk.envscan

import androidx.compose.material3.ColorScheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color

enum class ThemeMode {
    SYSTEM,
    LIGHT,
    DARK;

    companion object {
        fun fromPref(raw: String?): ThemeMode =
            entries.firstOrNull { it.name.equals(raw, ignoreCase = true) } ?: SYSTEM
    }
}

@Immutable
data class EnvPalette(
    val isDark: Boolean,
    val bg: Color,
    val surface: Color,
    val well: Color,
    val codeWell: Color,
    val hairline: Color,
    val ink: Color,
    val inkBody: Color,
    val inkMuted: Color,
    val accent: Color,
    val accentWash: Color,
    val risk: Color,
    val riskWash: Color,
    val warn: Color,
    val warnWash: Color,
    val safe: Color,
    val safeWash: Color,
    val na: Color,
    val naWash: Color,
)

// Warm Stone Paper (Light) — Claude editorial paper & warm charcoal ink
val LightEnvPalette = EnvPalette(
    isDark = false,
    bg = Color(0xFFF6F4EE),
    surface = Color(0xFFFCFBF7),
    well = Color(0xFFEEEBE2),
    codeWell = Color(0xFFF1EFE7),
    hairline = Color(0xFFE3DFD3),
    ink = Color(0xFF191816),
    inkBody = Color(0xFF4F4C45),
    inkMuted = Color(0xFF847F74),
    accent = Color(0xFFC45A38),
    accentWash = Color(0xFFF7EAE4),
    risk = Color(0xFFC43427),
    riskWash = Color(0xFFFAEAE7),
    warn = Color(0xFFB56A12),
    warnWash = Color(0xFFFBF1E1),
    safe = Color(0xFF1E7549),
    safeWash = Color(0xFFE7F3EC),
    na = Color(0xFF7D7970),
    naWash = Color(0xFFECE9E0),
)

// Warm Charcoal (Dark) — extracted from Claude dark semantic tokens (--bg-200 #1f1e1d / --bg-100 #262624 / --text-000 #faf9f5)
val DarkEnvPalette = EnvPalette(
    isDark = true,
    bg = Color(0xFF1E1D1B),
    surface = Color(0xFF262624),
    well = Color(0xFF31302D),
    codeWell = Color(0xFF191817),
    hairline = Color(0xFF3B3A36),
    ink = Color(0xFFFAF9F5),
    inkBody = Color(0xFFC7C4BA),
    inkMuted = Color(0xFF96938A),
    accent = Color(0xFFD97757),
    accentWash = Color(0xFF382720),
    risk = Color(0xFFEA6E62),
    riskWash = Color(0xFF3B2320),
    warn = Color(0xFFE5A448),
    warnWash = Color(0xFF382C1B),
    safe = Color(0xFF54C286),
    safeWash = Color(0xFF1D3427),
    na = Color(0xFF9C9A92),
    naWash = Color(0xFF302F2C),
)

val LocalEnvPalette = staticCompositionLocalOf { LightEnvPalette }

fun EnvPalette.toMaterialColorScheme(): ColorScheme =
    if (isDark) {
        darkColorScheme(
            primary = ink,
            onPrimary = bg,
            secondary = accent,
            background = bg,
            onBackground = ink,
            surface = surface,
            surfaceContainer = surface,
            onSurface = ink,
            outline = hairline,
        )
    } else {
        lightColorScheme(
            primary = ink,
            onPrimary = surface,
            secondary = accent,
            background = bg,
            onBackground = ink,
            surface = surface,
            surfaceContainer = surface,
            onSurface = ink,
            outline = hairline,
        )
    }
