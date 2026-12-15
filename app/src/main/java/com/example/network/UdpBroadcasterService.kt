package com.example.network

import android.util.Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.NetworkInterface

/**
 * משדר "אני כאן" כל 3 שניות ב-UDP (פורט 5051).
 *
 * תיקונים: מודיע proto/platform (כדי שהמחשב ידע שמותר לדבר איתו ב-hello ולשלוח תיקיות),
 * ומשדר גם לכתובת השידור של כל רשת (לא רק 255.255.255.255 — שבחלק מהמכשירים,
 * ובמיוחד כשהטלפון הוא הנקודה החמה, לא יוצא לרשת הנכונה).
 */
class UdpBroadcasterService(
    private val myId: String,
    @Volatile var myName: String,
    /** שולח דרך רשת מסוימת, גם כשברירת המחדל של הטלפון היא הסלולר. */
    private val networks: () -> List<android.net.Network> = { emptyList() },
    @Volatile var myPort: Int = Protocol.TCP_PORT,
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var broadcastJob: Job? = null
    private var socket: DatagramSocket? = null

    fun payload(): ByteArray = JSONObject()
        .put("id", myId)
        .put("name", myName)
        .put("port", myPort)
        .put("proto", Protocol.VERSION)
        .put("platform", Protocol.PLATFORM)
        .put("caps", Protocol.CAPS)
        .toString().toByteArray(Charsets.UTF_8)

    fun startBroadcasting() {
        if (broadcastJob?.isActive == true) return
        broadcastJob = scope.launch {
            try {
                val s = DatagramSocket().apply { broadcast = true }
                socket = s
                while (isActive) {
                    val data = payload()
                    for (target in broadcastTargets()) {
                        try {
                            s.send(DatagramPacket(data, data.size, target, Protocol.UDP_PORT))
                        } catch (e: Exception) {
                            Log.v(TAG, "Broadcast to $target failed: ${e.message}")
                        }
                    }
                    for (network in networks()) {
                        // בלי זה השידור יוצא לפעמים רק לסלולר, והמחשב לא רואה את הטלפון
                        runCatching {
                            DatagramSocket().use { bound ->
                                bound.broadcast = true
                                network.bindSocket(bound)
                                for (target in broadcastTargets()) runCatching {
                                    bound.send(DatagramPacket(data, data.size, target, Protocol.UDP_PORT))
                                }
                            }
                        }
                    }
                    delay(3000)
                }
            } catch (e: Exception) {
                Log.e(TAG, "Error setting up broadcast", e)
            } finally {
                socket?.close()
                socket = null
            }
        }
    }

    /** שליחה ישירה לכתובת אחת — כשה-broadcast חסום ברשת (למשל אחרי הוספה ידנית). */
    fun announceTo(ip: String) {
        scope.launch {
            try {
                DatagramSocket().use { s ->
                    val data = payload()
                    s.send(DatagramPacket(data, data.size, InetAddress.getByName(ip), Protocol.UDP_PORT))
                }
            } catch (e: Exception) {
                Log.v(TAG, "Announce to $ip failed: ${e.message}")
            }
        }
    }

    fun stopBroadcasting() {
        broadcastJob?.cancel()
        broadcastJob = null
        socket?.close()
        socket = null
    }

    private fun broadcastTargets(): List<InetAddress> {
        val targets = linkedSetOf<InetAddress>(InetAddress.getByName("255.255.255.255"))
        try {
            for (nif in NetworkInterface.getNetworkInterfaces()) {
                if (!nif.isUp || nif.isLoopback) continue
                for (addr in nif.interfaceAddresses) {
                    addr.broadcast?.let { targets.add(it) }
                }
            }
        } catch (_: Exception) { }
        return targets.toList()
    }

    private companion object {
        const val TAG = "UdpBroadcaster"
    }
}
