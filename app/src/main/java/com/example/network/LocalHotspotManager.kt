package com.example.network

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.location.LocationManager
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import androidx.annotation.RequiresApi
import androidx.core.content.ContextCompat

/**
 * נקודה חמה מקומית (Local-Only Hotspot) — מחשב מתחבר לטלפון בלי אינטרנט ובלי ראוטר.
 *
 * תיקונים:
 *  - בגרסה הקודמת לא התבקשה הרשאת מיקום/"מכשירים בקרבת מקום", ה-SecurityException נבלע,
 *    והכפתור "הפעל נקודה חמה" פשוט לא עשה כלום. עכשיו: requiredPermissions() לבקשה מה-UI,
 *    וכל כישלון מגיע ל-onFailed עם סיבה ברורה (reasonText).
 *  - באנדרואיד 11+ שם הרשת והסיסמה נקראים מ-SoftApConfiguration (הממשק הישן מחזיר לפעמים null).
 */
class LocalHotspotManager(private val context: Context) {

    interface HotspotListener {
        fun onStarted(ssid: String, password: String)
        fun onFailed(reason: Int)
        fun onStopped()
    }

    private val wifiManager = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
    private var reservation: WifiManager.LocalOnlyHotspotReservation? = null

    fun startHotspot(listener: HotspotListener) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
            listener.onFailed(REASON_UNSUPPORTED); return
        }
        if (!hasPermissions(context)) {
            listener.onFailed(REASON_NO_PERMISSION); return
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU && !isLocationOn()) {
            listener.onFailed(REASON_LOCATION_OFF); return
        }
        stopHotspot()
        startO(listener)
    }

    @RequiresApi(Build.VERSION_CODES.O)
    private fun startO(listener: HotspotListener) {
        try {
            wifiManager.startLocalOnlyHotspot(object : WifiManager.LocalOnlyHotspotCallback() {
                override fun onStarted(res: WifiManager.LocalOnlyHotspotReservation) {
                    reservation = res
                    val (ssid, pass) = credentials(res)
                    listener.onStarted(ssid, pass)
                }
                override fun onStopped() {
                    reservation = null
                    listener.onStopped()
                }
                override fun onFailed(reason: Int) {
                    reservation = null
                    listener.onFailed(reason)
                }
            }, Handler(Looper.getMainLooper()))
        } catch (e: SecurityException) {
            listener.onFailed(REASON_NO_PERMISSION)
        } catch (e: IllegalStateException) {
            listener.onFailed(WifiManager.LocalOnlyHotspotCallback.ERROR_INCOMPATIBLE_MODE)
        }
    }

    fun stopHotspot() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            reservation?.close()
        }
        reservation = null
    }

    @Suppress("DEPRECATION")
    @RequiresApi(Build.VERSION_CODES.O)
    private fun credentials(res: WifiManager.LocalOnlyHotspotReservation): Pair<String, String> {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val cfg = res.softApConfiguration
            val ssid = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                cfg.wifiSsid?.toString()?.trim('"')
            } else {
                cfg.ssid
            }
            return (ssid ?: "Unknown") to (cfg.passphrase ?: "")
        }
        val cfg = res.wifiConfiguration
        return (cfg?.SSID?.trim('"') ?: "Unknown") to (cfg?.preSharedKey?.trim('"') ?: "")
    }

    @Suppress("DEPRECATION")
    private fun isLocationOn(): Boolean {
        val lm = context.getSystemService(Context.LOCATION_SERVICE) as? LocationManager ?: return true
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) return lm.isLocationEnabled
        return lm.isProviderEnabled(LocationManager.GPS_PROVIDER) || lm.isProviderEnabled(LocationManager.NETWORK_PROVIDER)
    }

    companion object {
        const val REASON_NO_PERMISSION = -1
        const val REASON_LOCATION_OFF = -2
        const val REASON_UNSUPPORTED = -3

        /** ההרשאות לבקש מה-UI (rememberLauncherForActivityResult + RequestMultiplePermissions). */
        fun requiredPermissions(): Array<String> =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) arrayOf(Manifest.permission.NEARBY_WIFI_DEVICES)
            else arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)

        fun hasPermissions(context: Context): Boolean = requiredPermissions().all {
            ContextCompat.checkSelfPermission(context, it) == PackageManager.PERMISSION_GRANTED
        }

        fun reasonText(reason: Int): String = when (reason) {
            REASON_NO_PERMISSION -> "צריך לאשר את ההרשאה כדי להפעיל נקודה חמה"
            REASON_LOCATION_OFF -> "הפעל את המיקום (GPS) בהגדרות — אנדרואיד דורש זאת לנקודה חמה"
            REASON_UNSUPPORTED -> "גרסת האנדרואיד לא תומכת בנקודה חמה מקומית"
            WifiManager.LocalOnlyHotspotCallback.ERROR_TETHERING_DISALLOWED -> "הנקודה החמה חסומה במכשיר הזה"
            WifiManager.LocalOnlyHotspotCallback.ERROR_INCOMPATIBLE_MODE -> "כבה את הנקודה החמה הרגילה ונסה שוב"
            WifiManager.LocalOnlyHotspotCallback.ERROR_NO_CHANNEL -> "אין ערוץ Wi-Fi פנוי — כבה ונדלק את ה-Wi-Fi"
            else -> "לא ניתן להפעיל נקודה חמה (קוד $reason)"
        }
    }
}
