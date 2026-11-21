package com.example.network

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiConfiguration
import android.net.wifi.WifiManager
import android.net.wifi.WifiNetworkSpecifier
import android.os.Build
import androidx.annotation.RequiresApi

/**
 * התחברות לנקודה החמה של המחשב מתוך ה-QR שלו (שם רשת + סיסמה).
 * בגרסה הקודמת ה-QR של המחשב נסרק, אבל שם הרשת והסיסמה שבו לא נוצלו — המשתמש היה
 * צריך להתחבר ידנית בהגדרות, וזה השלב שבו רוב החיבורים נכשלים.
 *
 * באנדרואיד 10+ המערכת מציגה חלון "להתחבר לרשת X?" — המשתמש מאשר בלחיצה.
 * הרשת לא מספקת אינטרנט, ולכן "קושרים" אליה את האפליקציה (bindProcessToNetwork),
 * אחרת אנדרואיד ממשיך לשלוח את החיבורים דרך הסלולר.
 */
class WifiJoiner(context: Context) {
    private val appContext = context.applicationContext
    private val cm = appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private var callback: ConnectivityManager.NetworkCallback? = null

    fun join(ssid: String, password: String?, onResult: (Boolean, String) -> Unit) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) joinQ(ssid, password, onResult)
        else joinLegacy(ssid, password, onResult)
    }

    @RequiresApi(Build.VERSION_CODES.Q)
    private fun joinQ(ssid: String, password: String?, onResult: (Boolean, String) -> Unit) {
        release()
        val spec = WifiNetworkSpecifier.Builder().setSsid(ssid).apply {
            if (!password.isNullOrEmpty()) setWpa2Passphrase(password)
        }.build()
        val request = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .setNetworkSpecifier(spec)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                cm.bindProcessToNetwork(network)
                onResult(true, "מחובר לרשת $ssid")
            }
            override fun onUnavailable() {
                onResult(false, "לא ניתן להתחבר לרשת $ssid")
            }
            override fun onLost(network: Network) {
                cm.bindProcessToNetwork(null)
            }
        }
        callback = cb
        cm.requestNetwork(request, cb, 30_000)
    }

    @Suppress("DEPRECATION")
    private fun joinLegacy(ssid: String, password: String?, onResult: (Boolean, String) -> Unit) {
        val wm = appContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
        val conf = WifiConfiguration().apply {
            SSID = "\"$ssid\""
            if (password.isNullOrEmpty()) allowedKeyManagement.set(WifiConfiguration.KeyMgmt.NONE)
            else preSharedKey = "\"$password\""
        }
        val id = wm.addNetwork(conf)
        val ok = id != -1 && wm.disconnect() && wm.enableNetwork(id, true) && wm.reconnect()
        onResult(ok, if (ok) "מתחבר לרשת $ssid..." else "התחבר ידנית לרשת $ssid בהגדרות ה-Wi-Fi")
    }

    /** לקרוא כשמסיימים (onCleared) — משחרר את הקישור לרשת. */
    fun release() {
        callback?.let {
            try { cm.unregisterNetworkCallback(it) } catch (_: Exception) { }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) cm.bindProcessToNetwork(null)
        }
        callback = null
    }
}
