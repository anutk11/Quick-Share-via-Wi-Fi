package com.example.ui.theme

import androidx.compose.ui.graphics.Color

// פלטת המותג — זהה לתוכנה במחשב ולדף השיתוף בדפדפן (כחול-תכלת על רקע כחול-לילה).
// השמות הישנים (Green40 וכו') נשמרו כדי שכל המסכים הקיימים ימשיכו להתקמפל בלי שינוי.

val Brand = Color(0xFF38BDF8)        // תכלת — פעולה ראשית
val BrandDeep = Color(0xFF0284C7)    // תכלת כהה — על רקע בהיר
val Accent = Color(0xFF818CF8)       // סגול-אינדיגו — פעולה משנית
val Night = Color(0xFF0B1120)        // רקע כהה
val NightSurface = Color(0xFF1E293B) // כרטיסים במצב כהה
val Mist = Color(0xFFF8FAFC)         // רקע בהיר
val Success = Color(0xFF22C55E)
val Danger = Color(0xFFEF4444)

val Green80 = Brand
val GreenGrey80 = Color(0xFF94A3B8)
val LightGreen80 = Accent
val Green40 = BrandDeep
val GreenGrey40 = Color(0xFF475569)
val DarkGreen40 = Color(0xFF4F46E5)

val BubbleOutgoingLight = Color(0xFFDBEAFE)
val BubbleIncomingLight = Color(0xFFFFFFFF)
val BubbleOutgoingDark = Color(0xFF1D4ED8)
val BubbleIncomingDark = NightSurface
val ChatBackgroundLight = Mist
val ChatBackgroundDark = Night
