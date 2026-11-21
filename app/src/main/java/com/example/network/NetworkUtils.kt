package com.example.network

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiManager
import java.net.Inet4Address
import java.net.NetworkInterface

object NetworkUtils {
    fun acquireMulticastLock(context: Context): WifiManager.MulticastLock? = try {
        val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
        wm.createMulticastLock("QuickShareDiscovery").apply { setReferenceCounted(false); acquire() }
    } catch (e: Exception) {
        null
    }

    fun releaseMulticastLock(lock: WifiManager.MulticastLock) {
        try { if (lock.isHeld) lock.release() } catch (_: Exception) { }
    }

    /**
     * כל כתובות ה-IPv4 של הטלפון, כשה-Wi-Fi/נקודה חמה קודמים (ולא הסלולר).
     * הגרסה הקודמת קראה רק את WifiInfo — וכשהטלפון הוא הנקודה החמה הוצג "0.0.0.0"/"Not Connected".
     */
    fun localIpv4s(): List<String> {
        val result = mutableListOf<Pair<Int, String>>()
        try {
            for (nif in NetworkInterface.getNetworkInterfaces()) {
                if (!nif.isUp || nif.isLoopback) continue
                val n = nif.name.lowercase()
                val rank = when {
                    n.startsWith("wlan") || n.startsWith("swlan") || n.startsWith("ap") || n.startsWith("softap") -> 0
                    n.startsWith("p2p") || n.startsWith("eth") -> 1
                    n.startsWith("rmnet") || n.startsWith("ccmni") || n.startsWith("tun") -> 9
                    else -> 5
                }
                for (addr in nif.inetAddresses) {
                    if (addr is Inet4Address && !addr.isLoopbackAddress) {
                        addr.hostAddress?.let { result.add(rank to it) }
                    }
                }
            }
        } catch (_: Exception) { }
        return result.filter { it.first < 9 }.sortedBy { it.first }.map { it.second }.distinct()
    }

    fun getLocalIpAddress(@Suppress("UNUSED_PARAMETER") context: Context): String = localIpv4s().firstOrNull() ?: "לא מחובר"

    fun isWifiConnected(context: Context): Boolean {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val caps = cm.getNetworkCapabilities(cm.activeNetwork ?: return localIpv4s().isNotEmpty())
        return caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true || localIpv4s().isNotEmpty()
    }
}
