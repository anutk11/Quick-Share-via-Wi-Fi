package com.example.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val DarkColors = darkColorScheme(
    primary = Brand, onPrimary = Night,
    secondary = Accent, onSecondary = Night,
    tertiary = DarkGreen40,
    background = ChatBackgroundDark, onBackground = Color(0xFFF1F5F9),
    surface = NightSurface, onSurface = Color(0xFFF1F5F9),
    surfaceVariant = Color(0xFF263449), onSurfaceVariant = GreenGrey80,
    error = Danger,
)

private val LightColors = lightColorScheme(
    primary = BrandDeep, onPrimary = Color.White,
    secondary = DarkGreen40, onSecondary = Color.White,
    tertiary = Accent,
    background = ChatBackgroundLight, onBackground = Color(0xFF0F172A),
    surface = Color.White, onSurface = Color(0xFF0F172A),
    surfaceVariant = Color(0xFFE2E8F0), onSurfaceVariant = GreenGrey40,
    error = Danger,
)

/**
 * dynamicColor כבוי כברירת מחדל: בגרסה הקודמת הוא היה דלוק, ובאנדרואיד 12+ צבעי הטפט
 * של המשתמש החליפו את צבעי האפליקציה — כפתורים סגולים/ורודים ליד בועות ירוקות קבועות,
 * ומראה שונה בכל טלפון. עכשיו האפליקציה נראית אותו דבר בכל מכשיר, ותואמת לתוכנה במחשב.
 */
@Composable
fun MyApplicationTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    dynamicColor: Boolean = false,
    content: @Composable () -> Unit,
) {
    MaterialTheme(
        colorScheme = if (darkTheme) DarkColors else LightColors,
        typography = Typography,
        content = content,
    )
}
