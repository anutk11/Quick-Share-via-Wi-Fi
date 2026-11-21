package com.example.viewmodel

import android.app.Application
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.model.ChatMessage
import com.example.model.DiscoveredDevice
import com.example.model.HotspotInfo
import com.example.model.ReceiveProgress
import com.example.model.TransferHistoryItem
import com.example.model.TransferProgress
import com.example.model.TransferState
import com.example.model.TransferType
import com.example.model.WebShareUpload
import com.example.network.DeviceIdentity
import com.example.network.LocalHotspotManager
import com.example.network.NetworkUtils
import com.example.network.PeerSecurity
import com.example.network.Protocol
import com.example.network.TcpReceiverService
import com.example.network.TcpSenderService
import com.example.network.UdpBroadcasterService
import com.example.network.UdpDiscoveryListener
import com.example.network.WebShareServer
import com.example.network.WifiJoiner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

class MainViewModel(application: Application) : AndroidViewModel(application) {
    private val app = application

    // ------------------------- זהות ושירותים -------------------------
    private val identity = DeviceIdentity(application)
    private val security = PeerSecurity(application, identity.id)
    val myId: String get() = identity.id
    private val _myName = MutableStateFlow(identity.name)
    val myName: StateFlow<String> = _myName.asStateFlow()

    private val discovery = UdpDiscoveryListener(application)
    private val sender = TcpSenderService(application, identity, security)
    private val receiver = TcpReceiverService(application, security)
    private val broadcaster = UdpBroadcasterService(identity.id, identity.name, Protocol.TCP_PORT)
    private val hotspot = LocalHotspotManager(application)
    private val wifiJoiner = WifiJoiner(application)
    private var webServer: WebShareServer? = null

    // ------------------------- מצב למסכים -------------------------
    val devices: StateFlow<List<DiscoveredDevice>> = discovery.discoveredDevices
    val isListening: StateFlow<Boolean> = discovery.isListening
    val transferProgress: StateFlow<TransferProgress> = sender.transferProgress

    private val _receiveProgress = MutableStateFlow<ReceiveProgress?>(null)
    val receiveProgress: StateFlow<ReceiveProgress?> = _receiveProgress.asStateFlow()

    private val _chats = MutableStateFlow<Map<String, List<ChatMessage>>>(emptyMap())
    val chats: StateFlow<Map<String, List<ChatMessage>>> = _chats.asStateFlow()

    private val _unread = MutableStateFlow<Map<String, Int>>(emptyMap())
    val unread: StateFlow<Map<String, Int>> = _unread.asStateFlow()

    private val _history = MutableStateFlow<List<TransferHistoryItem>>(emptyList())
    val history: StateFlow<List<TransferHistoryItem>> = _history.asStateFlow()

    private val _hotspotInfo = MutableStateFlow(HotspotInfo())
    val hotspotInfo: StateFlow<HotspotInfo> = _hotspotInfo.asStateFlow()

    private val _localIp = MutableStateFlow("")
    val localIp: StateFlow<String> = _localIp.asStateFlow()

    private val _wifiConnected = MutableStateFlow(false)
    val wifiConnected: StateFlow<Boolean> = _wifiConnected.asStateFlow()

    private val _webRunning = MutableStateFlow(false)
    val webRunning: StateFlow<Boolean> = _webRunning.asStateFlow()
    private val _webUrl = MutableStateFlow("")
    val webUrl: StateFlow<String> = _webUrl.asStateFlow()
    private val _webHostedCount = MutableStateFlow(0)
    val webHostedCount: StateFlow<Int> = _webHostedCount.asStateFlow()
    private val _webUploads = MutableStateFlow<List<WebShareUpload>>(emptyList())
    val webUploads: StateFlow<List<WebShareUpload>> = _webUploads.asStateFlow()

    /** קבצים ששותפו לאפליקציה מבחוץ ("שתף" בגלריה) ומחכים לבחירת יעד */
    private val _pendingShare = MutableStateFlow<List<Uri>>(emptyList())
    val pendingShare: StateFlow<List<Uri>> = _pendingShare.asStateFlow()

    private val _events = MutableSharedFlow<String>(extraBufferCapacity = 16)
    val events: SharedFlow<String> = _events.asSharedFlow()

    /** המסך הפתוח כרגע (כדי לא לספור הודעות כ"לא נקראו") */
    @Volatile var openChatId: String? = null

    private val sendLock = Mutex()
    private val lastHello = ConcurrentHashMap<String, Long>()
    private val prefs = application.getSharedPreferences("chat_store", 0)

    init {
        loadStore()

        discovery.myId = identity.id
        discovery.security = security
        discovery.onHelloNeeded = { peerId, ip, port -> helloThrottled(peerId, ip, port, true) }

        receiver.sendHello = { peerId, ip, port, wantReply ->
            viewModelScope.launch(Dispatchers.IO) { sender.sendHelloBlocking(peerId, ip, port, wantReply) }
        }
        receiver.onPeerVerified = { id, name, ip, port -> discovery.updateVerifiedAddress(id, name, ip, port) }
        receiver.onPing = { _, name -> notify("🔔 $name מנסה להשיג אותך") }
        receiver.onReceiveProgress = { name, done, total ->
            _receiveProgress.value = if (name.isEmpty() || done >= total) null else ReceiveProgress(name, done, total)
        }
        receiver.onMessageReceived = { onIncoming(it) }
        security.onRejected = { _, ip -> notify("⚠️ נחסמה הודעה מזויפת מהכתובת $ip") }

        receiver.startListening()
        discovery.startListening(viewModelScope)
        broadcaster.startBroadcasting()

        // מצב הרשת מתעדכן כל כמה שניות (מעבר רשת, הפעלת נקודה חמה וכו')
        viewModelScope.launch(Dispatchers.IO) {
            while (isActive) {
                refreshNetworkState()
                delay(4000)
            }
        }
    }

    fun refreshNetworkState() {
        _localIp.value = NetworkUtils.getLocalIpAddress(app)
        _wifiConnected.value = NetworkUtils.isWifiConnected(app)
    }

    private fun helloThrottled(peerId: String, ip: String, port: Int, wantReply: Boolean) {
        val key = "$peerId@$ip"
        val now = System.currentTimeMillis()
        if (now - (lastHello[key] ?: 0L) < 20_000) return
        lastHello[key] = now
        viewModelScope.launch(Dispatchers.IO) { sender.sendHelloBlocking(peerId, ip, port, wantReply) }
    }

    private fun notify(text: String) {
        _events.tryEmit(text)
    }

    // ------------------------- הודעות נכנסות -------------------------
    private fun onIncoming(m: TcpReceiverService.Incoming) {
        // מכשיר שהגיע ממנו חיבור אמיתי — להוסיף לרשימה גם אם השידור שלו חסום ברשת
        if (devices.value.none { it.id == m.senderId }) {
            discovery.addKnownDevice(m.senderId, m.senderName, m.ip, m.port)
        }
        moveChat("manual_${m.ip}", m.senderId)
        addMessage(m.senderId, ChatMessage(
            id = UUID.randomUUID().toString(), senderId = m.senderId, isFromMe = false, isFile = m.isFile,
            timestamp = System.currentTimeMillis(), textOrFileName = m.text, uri = m.uri?.toString(),
        ))
        if (m.isFile) {
            addHistory(TransferType.FILE, m.senderName, m.ip, m.text, m.size, true, null, incoming = true)
            notify("📥 התקבל מ-${m.senderName}: ${m.text} (נשמר בהורדות › Wi-Fi Share)")
        } else if (openChatId != m.senderId) {
            notify("💬 ${m.senderName}: ${m.text.take(60)}")
        }
        if (openChatId != m.senderId) {
            _unread.value = _unread.value + (m.senderId to ((_unread.value[m.senderId] ?: 0) + 1))
        }
    }

    fun markRead(deviceId: String) {
        _unread.value = _unread.value - deviceId
    }

    // ------------------------- שליחה -------------------------
    fun sendText(device: DiscoveredDevice, text: String) {
        val clean = text.trim()
        if (clean.isEmpty()) return
        viewModelScope.launch {
            val ok = sendLock.withLock {
                sender.sendText(device.ipAddress, device.port, device.name, clean, targetId = device.id)
            }
            addMessage(device.id, ChatMessage(UUID.randomUUID().toString(), myId, true, false,
                System.currentTimeMillis(), clean, failed = !ok))
            addHistory(TransferType.TEXT, device.name, device.ipAddress, clean.take(40),
                clean.toByteArray().size.toLong(), ok, transferProgress.value.errorMessage)
            if (!ok) notify(transferProgress.value.errorMessage ?: "השליחה נכשלה")
        }
    }

    /** כמה קבצים — נשלחים אחד אחרי השני. */
    fun sendFiles(device: DiscoveredDevice, uris: List<Uri>) {
        if (uris.isEmpty()) return
        viewModelScope.launch {
            var failed = 0
            for (uri in uris) {
                val ok = sendLock.withLock { sender.sendFile(device.ipAddress, device.port, device.name, uri, device.id) }
                val p = transferProgress.value
                addMessage(device.id, ChatMessage(UUID.randomUUID().toString(), myId, true, true,
                    System.currentTimeMillis(), p.filenameOrTitle, uri.toString(), failed = !ok))
                addHistory(TransferType.FILE, device.name, device.ipAddress, p.filenameOrTitle, p.totalBytes, ok, p.errorMessage)
                if (!ok) failed++
            }
            if (failed > 0) notify("$failed מתוך ${uris.size} קבצים לא נשלחו: ${transferProgress.value.errorMessage ?: ""}")
            else if (uris.size > 1) notify("✅ נשלחו ${uris.size} קבצים ל-${device.name}")
        }
    }

    fun sendFolder(device: DiscoveredDevice, treeUri: Uri) {
        viewModelScope.launch {
            val ok = sendLock.withLock { sender.sendFolder(device.ipAddress, device.port, device.name, treeUri, device.id) }
            val p = transferProgress.value
            addMessage(device.id, ChatMessage(UUID.randomUUID().toString(), myId, true, true,
                System.currentTimeMillis(), p.filenameOrTitle, null, failed = !ok))
            addHistory(TransferType.FILE, device.name, device.ipAddress, p.filenameOrTitle, p.totalBytes, ok, p.errorMessage)
            if (!ok) notify(p.errorMessage ?: "שליחת התיקייה נכשלה")
        }
    }

    fun sendPing(device: DiscoveredDevice) {
        viewModelScope.launch {
            val ok = sender.sendPing(device.ipAddress, device.port, device.id)
            notify(if (ok) "🔔 נשלח פינג ל-${device.name}" else "לא ניתן להשיג את ${device.name}")
        }
    }

    fun dismissProgress() = sender.resetProgress()

    // ------------------------- שיתוף מאפליקציה אחרת -------------------------
    fun setPendingShare(uris: List<Uri>) {
        _pendingShare.value = uris
    }

    fun sendPendingShare(device: DiscoveredDevice) {
        val uris = _pendingShare.value
        _pendingShare.value = emptyList()
        sendFiles(device, uris)
    }

    // ------------------------- מכשירים -------------------------
    fun addManualDevice(ip: String, name: String) {
        val cleanIp = ip.trim()
        if (!Regex("""^\d{1,3}(\.\d{1,3}){3}$""").matches(cleanIp)) {
            notify("כתובת IP לא תקינה"); return
        }
        discovery.addManualDevice(cleanIp, name.trim().ifEmpty { "מחשב ($cleanIp)" }, Protocol.TCP_PORT)
        broadcaster.announceTo(cleanIp)  // המחשב יוסיף אותנו מיד, גם אם ה-broadcast חסום
    }

    /** קוד QR שנסרק (מהמחשב או מטלפון אחר). מחזיר את המכשיר שנוסף, או null. */
    fun handleScannedQr(text: String): DiscoveredDevice? {
        val raw = text.trim()
        if (!raw.startsWith("YCONNECT:")) { notify("זה לא קוד של שיתוף מהיר"); return null }
        return try {
            val o = JSONObject(raw.removePrefix("YCONNECT:"))
            val id = o.optString("id")
            val ip = o.optString("ip")
            val name = o.optString("name", "מחשב").take(60)
            val port = o.optInt("port", Protocol.TCP_PORT)
            val proto = o.optInt("proto", 1)
            val ssid = o.optString("ssid")
            if (ssid.isNotEmpty()) joinWifi(ssid, o.optString("key"))
            if (id.isEmpty() || ip.isEmpty() || id == myId) { notify("בברקוד חסרים פרטי חיבור"); return null }
            if (proto >= 2) security.markProto(id, proto)
            discovery.addKnownDevice(id, name, ip, port)
            broadcaster.announceTo(ip)
            if (proto >= 2) {
                // היכרות אחרי שהחיבור לרשת הספיק לעלות
                viewModelScope.launch { delay(if (ssid.isNotEmpty()) 6000 else 300); helloThrottled(id, ip, port, true) }
            }
            notify("✅ '$name' נוסף")
            DiscoveredDevice(id, name, ip, port)
        } catch (e: Exception) {
            notify("ברקוד לא תקין"); null
        }
    }

    private fun joinWifi(ssid: String, key: String) {
        notify("מתחבר לרשת $ssid...")
        wifiJoiner.join(ssid, key.ifEmpty { null }) { ok, msg ->
            notify(msg)
            if (ok) refreshNetworkState()
        }
    }

    fun myQrText(): String {
        val h = _hotspotInfo.value
        return "YCONNECT:" + JSONObject()
            .put("id", myId).put("name", identity.name)
            .put("ip", NetworkUtils.localIpv4s().firstOrNull() ?: "")
            .put("port", Protocol.TCP_PORT)
            .put("proto", Protocol.VERSION).put("platform", Protocol.PLATFORM)
            .apply { if (h.isActive) { put("ssid", h.ssid); put("key", h.password) } }
            .toString()
    }

    fun rename(newName: String) {
        identity.name = newName
        _myName.value = identity.name
        broadcaster.myName = identity.name
        notify("השם עודכן: ${identity.name}")
    }

    fun isVerified(deviceId: String): Boolean = security.isConfirmed(deviceId)

    fun resetSecurity(device: DiscoveredDevice) {
        security.reset(device.id)
        lastHello.keys.removeIf { it.startsWith(device.id + "@") }
        helloThrottled(device.id, device.ipAddress, device.port, true)
        notify("האבטחה מול ${device.name} אופסה — ההיכרות תתבצע מחדש")
    }

    // ------------------------- נקודה חמה -------------------------
    fun startHotspot() {
        _hotspotInfo.value = HotspotInfo(isActive = false, error = null)
        hotspot.startHotspot(object : LocalHotspotManager.HotspotListener {
            override fun onStarted(ssid: String, password: String) {
                _hotspotInfo.value = HotspotInfo(true, ssid, password, null)
                refreshNetworkState()
            }
            override fun onFailed(reason: Int) {
                val text = LocalHotspotManager.reasonText(reason)
                _hotspotInfo.value = HotspotInfo(false, "", "", text)
                notify(text)
            }
            override fun onStopped() {
                _hotspotInfo.value = HotspotInfo()
            }
        })
    }

    fun stopHotspot() {
        hotspot.stopHotspot()
        _hotspotInfo.value = HotspotInfo()
    }

    // ------------------------- שיתוף בדפדפן -------------------------
    fun startWebShare() {
        if (webServer != null) return
        try {
            val server = WebShareServer(app, 8080)
            server.onUploadReceived = { up ->
                _webUploads.value = _webUploads.value + up
                notify("📥 התקבל מהדפדפן: ${up.filename}")
            }
            server.start(fi.iki.elonen.NanoHTTPD.SOCKET_READ_TIMEOUT, false)
            webServer = server
            _webRunning.value = true
            _webUrl.value = server.urlFor(NetworkUtils.localIpv4s().firstOrNull() ?: "192.168.43.1")
        } catch (e: Exception) {
            notify("לא ניתן להפעיל את שרת השיתוף: ${e.message}")
        }
    }

    fun stopWebShare() {
        webServer?.stop()
        webServer = null
        _webRunning.value = false
        _webUrl.value = ""
        _webHostedCount.value = 0
    }

    fun setHostedFiles(uris: List<Uri>) {
        webServer?.setHostedFiles(uris)
        _webHostedCount.value = uris.size
    }

    fun removeUpload(upload: WebShareUpload, deleteFile: Boolean) {
        _webUploads.value = _webUploads.value.filter { it.id != upload.id }
        if (deleteFile) upload.file.delete()
    }

    // ------------------------- היסטוריה וצ'אט (נשמרים בין הפעלות) -------------------------
    private fun addMessage(deviceId: String, msg: ChatMessage) {
        val list = (_chats.value[deviceId] ?: emptyList()) + msg
        _chats.value = _chats.value + (deviceId to list.takeLast(MAX_MESSAGES))
        saveStore()
    }

    private fun moveChat(fromId: String, toId: String) {
        val moved = _chats.value[fromId] ?: return
        _chats.value = (_chats.value - fromId) + (toId to ((_chats.value[toId] ?: emptyList()) + moved))
        saveStore()
    }

    private fun addHistory(type: TransferType, name: String, ip: String, info: String, size: Long,
                           ok: Boolean, error: String?, incoming: Boolean = false) {
        val item = TransferHistoryItem(UUID.randomUUID().toString(), System.currentTimeMillis(), type, name, ip,
            info, size, ok, error, incoming)
        _history.value = (listOf(item) + _history.value).take(MAX_HISTORY)
        saveStore()
    }

    fun clearHistory() {
        _history.value = emptyList()
        saveStore()
    }

    fun clearChat(deviceId: String) {
        _chats.value = _chats.value - deviceId
        saveStore()
    }

    private fun saveStore() {
        val chats = JSONObject()
        for ((id, list) in _chats.value) {
            chats.put(id, JSONArray(list.map {
                JSONObject().put("id", it.id).put("s", it.senderId).put("me", it.isFromMe).put("f", it.isFile)
                    .put("t", it.timestamp).put("x", it.textOrFileName).put("u", it.uri ?: "").put("e", it.failed)
            }))
        }
        val hist = JSONArray(_history.value.map {
            JSONObject().put("id", it.id).put("t", it.timestamp).put("ty", it.type.name).put("n", it.targetName)
                .put("ip", it.targetIp).put("i", it.payloadInfo).put("sz", it.sizeBytes).put("ok", it.isSuccess)
                .put("e", it.errorMessage ?: "").put("in", it.incoming)
        })
        prefs.edit().putString("chats", chats.toString()).putString("history", hist.toString()).apply()
    }

    private fun loadStore() {
        try {
            val chats = JSONObject(prefs.getString("chats", "{}") ?: "{}")
            val map = mutableMapOf<String, List<ChatMessage>>()
            for (id in chats.keys()) {
                val arr = chats.getJSONArray(id)
                map[id] = (0 until arr.length()).map { i ->
                    val o = arr.getJSONObject(i)
                    ChatMessage(o.optString("id"), o.optString("s"), o.optBoolean("me"), o.optBoolean("f"),
                        o.optLong("t"), o.optString("x"), o.optString("u").ifEmpty { null }, o.optBoolean("e"))
                }
            }
            _chats.value = map
            val hist = JSONArray(prefs.getString("history", "[]") ?: "[]")
            _history.value = (0 until hist.length()).map { i ->
                val o = hist.getJSONObject(i)
                TransferHistoryItem(o.optString("id"), o.optLong("t"),
                    runCatching { TransferType.valueOf(o.optString("ty")) }.getOrDefault(TransferType.FILE),
                    o.optString("n"), o.optString("ip"), o.optString("i"), o.optLong("sz"), o.optBoolean("ok"),
                    o.optString("e").ifEmpty { null }, o.optBoolean("in"))
            }
        } catch (_: Exception) { }
    }

    override fun onCleared() {
        discovery.stopListening()
        receiver.stopListening()
        broadcaster.stopBroadcasting()
        hotspot.stopHotspot()
        wifiJoiner.release()
        stopWebShare()
        super.onCleared()
    }

    private companion object {
        const val MAX_MESSAGES = 300
        const val MAX_HISTORY = 100
    }
}

/** עזר לתצוגה */
fun TransferProgress.isActive() = state == TransferState.CONNECTING || state == TransferState.SENDING
