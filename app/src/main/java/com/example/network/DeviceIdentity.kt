package com.example.network

import android.content.Context
import android.os.Build
import android.provider.Settings
import java.util.UUID

/**
 * זהות קבועה של הטלפון.
 *
 * בגרסה הקודמת ה-id היה UUID חדש בכל הפעלה (בשידור) ו-"android_<דגם>" (בהודעות):
 * המחשב ראה כל טלפון כשני אנשי קשר, הוסיף איש קשר חדש בכל פתיחה של האפליקציה,
 * ושני טלפונים מאותו דגם נחשבו לאותו מכשיר. כאן יש id אחד, אקראי, שנשמר לתמיד.
 */
class DeviceIdentity(context: Context) {
    private val prefs = context.getSharedPreferences("device_identity", Context.MODE_PRIVATE)

    val id: String = prefs.getString(KEY_ID, null) ?: ("android-" + UUID.randomUUID().toString()).also {
        prefs.edit().putString(KEY_ID, it).apply()
    }

    var name: String
        get() = prefs.getString(KEY_NAME, null) ?: defaultName
        set(value) {
            val clean = value.trim().take(60)
            prefs.edit().putString(KEY_NAME, clean.ifEmpty { defaultName }).apply()
        }

    private val defaultName: String = run {
        // שם המכשיר כפי שהמשתמש הגדיר אותו בהגדרות (למשל "הטלפון של משה"), אחרת הדגם
        val userName = try {
            Settings.Global.getString(context.contentResolver, "device_name")
        } catch (e: Exception) {
            null
        }
        userName?.takeIf { it.isNotBlank() } ?: Build.MODEL ?: "Android"
    }

    private companion object {
        const val KEY_ID = "id"
        const val KEY_NAME = "name"
    }
}
