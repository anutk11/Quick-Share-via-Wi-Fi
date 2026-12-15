package com.example.network

import android.content.Context
import android.net.wifi.WifiManager
import android.util.Log
import com.example.model.DiscoveredDevice
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentHashMap

/**
 * מאזין לשידורי "אני כאן" (UDP 5051) ובונה את רשימת המכשירים.
 *
 * תיקונים:
 *  - הטלפון כבר לא מופיע ברשימה של עצמו (סינון לפי myId).
 *  - מכשיר מאומת (PeerSecurity) לא "זז" לכתובת חדשה רק בגלל שידור — שידור לא מאומת וכל אחד
 *    יכול לשדר כל id. במקום זה נשלח hello חתום לכתובת החדשה, ורק תשובה חתומה מעדכנת אותה.
 *  - מכשירים מסודרים: קודם מאומתים, אחר כך לפי שם.
 */
class UdpDiscoveryListener(private val context: Context) {

    /** ה-id של הטלפון עצמו — כדי לא להציג אותו ברשימה. */
    @Volatile var myId: String? = null
    var security: PeerSecurity? = null

    /** בקשה לשלוח hello למכשיר (היכרות / אימות כתובת חדשה). (peerId, ip, port) */
    var onHelloNeeded: ((String, String, Int) -> Unit)? = null

    /** מכשיר שידר (id, ip). לא מאומת. */
    var onSeen: ((String, String) -> Unit)? = null

    private val deviceMap = ConcurrentHashMap<String, DiscoveredDevice>()
    private val manualIds = ConcurrentHashMap.newKeySet<String>()
    private val _discoveredDevices = MutableStateFlow<List<DiscoveredDevice>>(emptyList())
    val discoveredDevices: StateFlow<List<DiscoveredDevice>> = _discoveredDevices.asStateFlow()
    private val _isListening = MutableStateFlow(false)
    val isListening: StateFlow<Boolean> = _isListening.asStateFlow()

    private var listenerJob: Job? = null
    private var cleanupJob: Job? = null
    private var socket: DatagramSocket? = null
    private var multicastLock: WifiManager.MulticastLock? = null

    fun startListening(scope: CoroutineScope) {
        if (listenerJob?.isActive == true) return
        multicastLock = NetworkUtils.acquireMulticastLock(context)
        listenerJob = scope.launch(Dispatchers.IO) {
            // תקלה (למשל הפורט עוד תפוס, או מעבר רשת) לא מפסיקה את הגילוי עד להפעלה מחדש
            while (isActive) {
                try {
                    listen { isActive }
                } catch (e: Exception) {
                    if (isActive) Log.w(TAG, "UDP listener failed, retrying", e)
                }
                _isListening.value = false
                delay(2000)
            }
        }
        cleanupJob = scope.launch {
            while (isActive) {
                delay(5000)
                val now = System.currentTimeMillis()
                deviceMap.entries.removeIf { (id, d) ->
                    val timeout = if (id in manualIds) MANUAL_TIMEOUT_MS else DEVICE_TIMEOUT_MS
                    now - d.lastSeenTimestamp > timeout
                }
                publish()
            }
        }
    }

    private fun listen(active: () -> Boolean) {
        DatagramSocket(null as java.net.SocketAddress?).use { s ->
            s.reuseAddress = true
            s.bind(InetSocketAddress("0.0.0.0", Protocol.UDP_PORT))
            s.soTimeout = 3000
            socket = s
            _isListening.value = true
            val buf = ByteArray(BUFFER_SIZE)
            while (active()) {
                try {
                    val packet = DatagramPacket(buf, buf.size)
                    s.receive(packet)
                    val ip = packet.address?.hostAddress ?: continue
                    parseAndStoreDevice(String(packet.data, packet.offset, packet.length, Charsets.UTF_8), ip)
                } catch (_: SocketTimeoutException) {
                }
            }
        }
    }

    fun stopListening() {
        listenerJob?.cancel()
        cleanupJob?.cancel()
        stopListeningInternal()
    }

    private fun stopListeningInternal() {
        try { socket?.close() } catch (e: Exception) { Log.w(TAG, "Error closing UDP socket", e) }
        socket = null
        multicastLock?.let { NetworkUtils.releaseMulticastLock(it) }
        multicastLock = null
        _isListening.value = false
    }

    fun addManualDevice(ipAddress: String, name: String = "מחשב", port: Int = Protocol.TCP_PORT) {
        val id = "manual_$ipAddress"
        manualIds.add(id)
        deviceMap[id] = DiscoveredDevice(id = id, name = name, ipAddress = ipAddress, port = port,
            lastSeenTimestamp = System.currentTimeMillis())
        publish()
    }

    fun remove(id: String) {
        manualIds.remove(id)
        deviceMap.remove(id)
        publish()
    }

    /** הוספה מ-QR — ה-id האמיתי ידוע (סריקה פיזית מהמסך = מקור אמין לכתובת). */
    fun addKnownDevice(id: String, name: String, ipAddress: String, port: Int) {
        manualIds.add(id)
        deviceMap.remove("manual_$ipAddress")
        deviceMap[id] = DiscoveredDevice(id = id, name = name, ipAddress = ipAddress, port = port,
            lastSeenTimestamp = System.currentTimeMillis())
        publish()
    }

    /** הגיעה הודעה חתומה ממכשיר — הכתובת שלו מאומתת. */
    fun updateVerifiedAddress(id: String, name: String, ipAddress: String, port: Int) {
        deviceMap.remove("manual_$ipAddress")
        val old = deviceMap[id]
        deviceMap[id] = DiscoveredDevice(id = id, name = old?.name ?: name, ipAddress = ipAddress, port = port,
            lastSeenTimestamp = System.currentTimeMillis())
        publish()
    }

    private fun parseAndStoreDevice(json: String, ip: String) {
        try {
            val o = JSONObject(json)
            val id = o.optString("id", "").ifEmpty { "pc_" + ip.replace('.', '_') }
            if (id == myId) return  // השידור של עצמנו
            val name = o.optString("name", "").ifEmpty { "Desktop ($ip)" }.take(60)
            val port = o.optInt("port", Protocol.TCP_PORT).takeIf { it in 1..65535 } ?: Protocol.TCP_PORT
            val proto = o.optInt("proto", 1)
            val sec = security
            if (proto >= 2) sec?.markProto(id, proto)
            sec?.announceCaps(id, o.optString("caps"))
            onSeen?.invoke(id, ip)

            // הוספה ידנית לאותה כתובת מתאחדת עם המכשיר האמיתי
            deviceMap.remove("manual_$ip")?.let { manualIds.remove(it.id) }

            val existing = deviceMap[id]
            val confirmed = sec?.isConfirmed(id) == true
            val now = System.currentTimeMillis()
            if (confirmed) {
                val verified = sec?.verifiedIp(id)
                if (verified != null && verified != ip) {
                    onHelloNeeded?.invoke(id, ip, port)  // לאמת קודם — לא להעביר את המכשיר לכתובת לא מאומתת
                    existing?.let { deviceMap[id] = it.copy(lastSeenTimestamp = now) }
                    if (existing == null) {
                        deviceMap[id] = DiscoveredDevice(id = id, name = name, ipAddress = verified, port = port, lastSeenTimestamp = now)
                    }
                    publish()
                    return
                }
            }
            deviceMap[id] = DiscoveredDevice(id = id, name = name, ipAddress = ip, port = port, lastSeenTimestamp = now)
            if (proto >= 2 && !confirmed) onHelloNeeded?.invoke(id, ip, port)  // היכרות
            publish()
        } catch (e: Exception) {
            Log.w(TAG, "Failed to parse discovery JSON payload: $json", e)
        }
    }

    private fun publish() {
        val sec = security
        val now = System.currentTimeMillis()
        // הזמן מוחלף ב"מחובר": בלי זה הרשימה הייתה משתנה, והמסך מצויר מחדש, בכל שידור
        _discoveredDevices.value = deviceMap.values.map {
            it.copy(online = now - it.lastSeenTimestamp <= DEVICE_TIMEOUT_MS, lastSeenTimestamp = 0)
        }.sortedWith(
            compareByDescending<DiscoveredDevice> { sec?.isConfirmed(it.id) == true }.thenBy { it.name.lowercase() }
        )
    }

    private companion object {
        const val TAG = "UdpDiscoveryListener"
        const val BUFFER_SIZE = 2048
        const val DEVICE_TIMEOUT_MS = 20_000L
        const val MANUAL_TIMEOUT_MS = 3_600_000L
    }
}
