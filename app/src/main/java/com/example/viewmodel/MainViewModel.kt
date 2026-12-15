package com.example.viewmodel

import android.app.Application
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.model.ChatMessage
import com.example.model.DiscoveredDevice
import com.example.model.HotspotInfo
import com.example.model.ReceiveQuestion
import com.example.model.TransferHistoryItem
import com.example.model.TransferType
import com.example.model.WebShareUpload
import com.example.KeepAliveService
import com.example.Notifications
import com.example.TransferLocks
import com.example.network.AndroidSources
import com.example.network.DeviceIdentity
import com.example.network.LocalHotspotManager
import com.example.network.NetworkUtils
import com.example.network.PeerClient
import com.example.network.PeerSecurity
import com.example.network.PeerServer
import com.example.network.Protocol
import com.example.network.SendError
import com.example.network.TransferBoard
import com.example.network.TransferItem
import com.example.network.TransferStage
import com.example.network.UdpBroadcasterService
import com.example.network.UdpDiscoveryListener
import com.example.network.WebShareServer
import com.example.network.WifiJoiner
import com.example.utils.IncomingFiles
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

class MainViewModel(application: Application) : AndroidViewModel(application) {
    private val app = application

    // ------------------------- זהות ושירותים -------------------------
    private val identity = DeviceIdentity(application)
    private val security = PeerSecurity(object : PeerSecurity.Store {
        private val store = application.getSharedPreferences("peer_security", 0)
        override fun get(key: String): String? = store.getString(key, null)
        override fun put(key: String, value: String) { store.edit().putString(key, value).apply() }
    }, identity.id)
    val myId: String get() = identity.id
    private val _myName = MutableStateFlow(identity.name)
    val myName: StateFlow<String> = _myName.asStateFlow()

    private val discovery = UdpDiscoveryListener(application)
    private val files = IncomingFiles(application)
    private val sources = AndroidSources(application)
    private val board = TransferBoard()
    private val receiver = PeerServer(security, files, board)
    @Volatile private var listenPort = Protocol.TCP_PORT
    private val sender = PeerClient(identity.id, { identity.name }, security,
        prepareSocket = { socket, ip -> NetworkUtils.bindToPeer(application, socket, ip) }, listenPort = { listenPort })
    private val broadcaster = UdpBroadcasterService(identity.id, identity.name,
        networks = { NetworkUtils.wifiNetworks(application) }, myPort = Protocol.TCP_PORT)
    private val locks = TransferLocks(application)
    private val hotspot = LocalHotspotManager(application)
    private val wifiJoiner = WifiJoiner(application)
    private var webServer: WebShareServer? = null

    // ------------------------- מצב למסכים -------------------------
    private val known = MutableStateFlow<Map<String, DiscoveredDevice>>(emptyMap())

    /** מי שמחובר עכשיו, ואחריו מכשירים מוכרים שכרגע לא ברשת (כדי שהשיחות איתם יישארו נגישות). */
    val devices: StateFlow<List<DiscoveredDevice>> = combine(discovery.discoveredDevices, known) { live, old ->
        val ids = live.map { it.id }.toSet()
        (live + old.values.filter { it.id !in ids }.map { it.copy(online = false) }).sortedByDescending { it.online }
    }.stateIn(viewModelScope, SharingStarted.Eagerly, emptyList())

    val transfers: StateFlow<List<TransferItem>> = board.items

    private val _questions = MutableStateFlow<List<ReceiveQuestion>>(emptyList())
    val questions: StateFlow<List<ReceiveQuestion>> = _questions.asStateFlow()
    private val answers = ConcurrentHashMap<String, Pair<CountDownLatch, Array<String>>>()
    private val approvedOnce: MutableSet<String> = ConcurrentHashMap.newKeySet()
    /** כתובות שהמשתמש הוסיף בעצמו: מי שנמצא שם נחשב מוכר. */
    private val manualIps: MutableSet<String> = ConcurrentHashMap.newKeySet()

    /** השיחה הפתוחה. כאן ולא במסך, כדי שסיבוב הטלפון לא יסגור אותה. */
    private val _openDevice = MutableStateFlow<DiscoveredDevice?>(null)
    val openDevice: StateFlow<DiscoveredDevice?> = _openDevice.asStateFlow()
    @Volatile var inForeground = false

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
    private val _pendingText = MutableStateFlow<String?>(null)
    val pendingText: StateFlow<String?> = _pendingText.asStateFlow()

    private val _events = MutableSharedFlow<String>(extraBufferCapacity = 16)
    val events: SharedFlow<String> = _events.asSharedFlow()

    /** קבצים נשלחים אחד אחרי השני. הודעות טקסט לא מחכות להם. */
    private val fileLock = Mutex()
    private val textLock = Mutex()
    private val storeWrites = kotlinx.coroutines.channels.Channel<Unit>(kotlinx.coroutines.channels.Channel.CONFLATED)
    private val lastHello = ConcurrentHashMap<String, Long>()
    private val prefs = application.getSharedPreferences("chat_store", 0)

    init {
        loadStore()

        discovery.myId = identity.id
        discovery.security = security
        discovery.onHelloNeeded = { peerId, ip, port -> helloThrottled(peerId, ip, port, true) }

        discovery.onSeen = { id, ip -> if (ip in manualIps) security.trust(id) }

        receiver.sendHello = { peerId, ip, port, wantReply -> viewModelScope.launch(Dispatchers.IO) { hello(peerId, ip, port, wantReply) } }
        receiver.onPeerVerified = { id, name, ip, port -> discovery.updateVerifiedAddress(id, name, ip, port) }
        receiver.onPing = { id, name ->
            if (inForeground) notify("🔔 $name מנסה להשיג אותך") else Notifications.alert(app, "ping$id", name, "מנסה להשיג אותך")
        }
        receiver.onMessage = { onIncoming(it) }
        receiver.approve = { approve(it) }
        security.onRejected = { _, ip -> notify("⚠️ נחסמה הודעה מזויפת מהכתובת $ip") }

        listenPort = receiver.start()
        broadcaster.myPort = listenPort
        discovery.startListening(viewModelScope)
        broadcaster.startBroadcasting()

        viewModelScope.launch(Dispatchers.IO) { for (x in storeWrites) { saveStore(); delay(300) } }
        viewModelScope.launch { discovery.discoveredDevices.collect { rememberDevices(it) } }
        viewModelScope.launch {
            var wasActive = false
            board.items.collect { items ->
                val active = items.filter { it.active }
                if (active.isNotEmpty() != wasActive) { wasActive = active.isNotEmpty(); locks.set(wasActive) }
                val main = active.firstOrNull { it.stage == TransferStage.MOVING } ?: active.firstOrNull()
                val percent = main?.takeIf { it.total > 0 && it.stage == TransferStage.MOVING }?.let { (it.done * 100 / it.total).toInt() } ?: -1
                Notifications.updateService(app, main?.let { (if (it.incoming) "מקבל: " else "שולח: ") + it.name }, percent)
                delay(500)
            }
        }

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
        viewModelScope.launch(Dispatchers.IO) { hello(peerId, ip, port, wantReply) }
    }

    /** היכרות שקטה, רק למי שמבין אותה (אחרת היא הייתה מוצגת אצלו כטקסט). */
    private fun hello(peerId: String, ip: String, port: Int, wantReply: Boolean) {
        if (!security.supportsHello(peerId)) return
        sender.sendSmall(PeerClient.Address(ip, port), peerId, Protocol.TYPE_HELLO,
            JSONObject().put("want_reply", wantReply).toString().toByteArray(), connectTimeoutMs = 3000)
    }

    /** מכשירים שאימתנו או שדיברנו איתם נשמרים גם כשהם לא מחוברים. */
    private fun rememberDevices(live: List<DiscoveredDevice>) {
        for (d in live) {
            if (d.id.startsWith("manual_")) continue
            moveChat("manual_${d.ipAddress}", d.id)
            val current = known.value[d.id]
            if ((current != null || security.isConfirmed(d.id) || _chats.value.containsKey(d.id)) && current?.copy(online = d.online) != d) {
                known.update { it + (d.id to d) }
                storeWrites.trySend(Unit)
            }
        }
        // השיחה נפתחה לפי כתובת שהוקלדה ידנית, ועכשיו המכשיר האמיתי זוהה
        val open = _openDevice.value
        if (open != null && open.id.startsWith("manual_")) {
            live.firstOrNull { it.ipAddress == open.ipAddress && !it.id.startsWith("manual_") }?.let { openChat(it) }
        }
    }

    /** הפרטים העדכניים של המכשיר (כתובת, ומזהה אמיתי במקום הוספה ידנית). */
    fun current(device: DiscoveredDevice): DiscoveredDevice {
        val all = devices.value
        if (device.id.startsWith("manual_")) {
            all.firstOrNull { it.ipAddress == device.ipAddress && !it.id.startsWith("manual_") }?.let { return it }
        }
        return all.firstOrNull { it.id == device.id } ?: device
    }

    private fun addressOf(device: DiscoveredDevice) = current(device).let { PeerClient.Address(it.ipAddress, it.port) }

    fun openChat(device: DiscoveredDevice) {
        _openDevice.value = device
        markRead(device.id)
        Notifications.clear(app, device.id)
    }

    fun closeChat() { _openDevice.value = null }

    private fun isReading(id: String) = inForeground && _openDevice.value?.id == id

    // ------------------------- אישור לפני קבלה -------------------------
    /** נקרא מתהליכון הקבלה, וחוסם אותו עד לתשובה או עד דקה (ואז הקובץ נדחה). */
    private fun approve(r: PeerServer.Request): Boolean {
        if (security.isTrusted(r.senderId) || r.ip in manualIps) return true
        val delivery = r.transferId?.let { "${r.senderId}/$it" }
        if (delivery != null && delivery in approvedOnce) return true       // המשך אחרי ניתוק
        val q = ReceiveQuestion(UUID.randomUUID().toString(), r.senderName, r.ip, r.name, r.size, r.folder)
        val latch = CountDownLatch(1)
        val answer = arrayOf("reject")
        answers[q.id] = latch to answer
        _questions.update { it + q }
        if (!inForeground) Notifications.alert(app, q.id, "לקבל קובץ מ-${r.senderName}?", r.name)
        latch.await(APPROVAL_SECONDS, TimeUnit.SECONDS)
        answers.remove(q.id)
        _questions.update { list -> list.filter { it.id != q.id } }
        Notifications.clear(app, q.id)
        if (answer[0] == "always") security.trust(r.senderId)
        if (answer[0] == "once" && delivery != null) approvedOnce.add(delivery)
        return answer[0] != "reject"
    }

    /** answer: always / once / reject */
    fun answer(question: ReceiveQuestion, answer: String) {
        answers[question.id]?.let { (latch, slot) -> slot[0] = answer; latch.countDown() }
    }

    private fun notify(text: String) {
        _events.tryEmit(text)
    }

    // ------------------------- הודעות נכנסות -------------------------
    private fun onIncoming(m: PeerServer.Message) {
        // מכשיר שהגיע ממנו חיבור אמיתי: להוסיף לרשימה גם אם השידור שלו חסום ברשת
        if (discovery.discoveredDevices.value.none { it.id == m.senderId }) {
            discovery.addKnownDevice(m.senderId, m.senderName, m.ip, m.port)
        }
        moveChat("manual_${m.ip}", m.senderId)
        addMessage(m.senderId, ChatMessage(
            id = UUID.randomUUID().toString(), senderId = m.senderId, isFromMe = false, isFile = m.isFile,
            timestamp = System.currentTimeMillis(), textOrFileName = m.text, uri = m.uri,
        ))
        if (m.isFile) addHistory(TransferType.FILE, m.senderName, m.ip, m.text, m.size, true, null, incoming = true)
        if (isReading(m.senderId)) return
        _unread.update { it + (m.senderId to ((it[m.senderId] ?: 0) + 1)) }
        val text = if (m.isFile) "📥 ${m.text}" else m.text.take(200)
        if (inForeground) notify("${m.senderName}: ${text.take(60)}") else Notifications.alert(app, m.senderId, m.senderName, text)
    }

    fun markRead(deviceId: String) {
        _unread.update { it - deviceId }
    }

    // ------------------------- שליחה -------------------------
    fun sendText(device: DiscoveredDevice, text: String) {
        val clean = text.trim()
        if (clean.isEmpty()) return
        viewModelScope.launch {
            val target = current(device)
            security.trust(target.id)       // מי ששולחים אליו הוא מוכר
            val type = if (clean.startsWith("http://") || clean.startsWith("https://") || clean.startsWith("www.")) Protocol.TYPE_LINK else Protocol.TYPE_TEXT
            val error = textLock.withLock {
                withContext(Dispatchers.IO) { sender.sendSmall(addressOf(target), target.id, type, clean.toByteArray()) }
            }
            addMessage(target.id, ChatMessage(UUID.randomUUID().toString(), myId, true, false,
                System.currentTimeMillis(), clean, failed = error != null))
            if (error != null) notify(error.text)
        }
    }

    /** הודעת טקסט שנכשלה: מוחקים ושולחים שוב. */
    fun resend(device: DiscoveredDevice, message: ChatMessage) {
        _chats.update { all -> all + (device.id to all[device.id].orEmpty().filter { it.id != message.id }) }
        if (!message.isFile) sendText(device, message.textOrFileName)
        else message.uri?.let { sendFiles(device, listOf(Uri.parse(it))) }
    }

    /** כמה קבצים: כולם מופיעים מיד בתור, ונשלחים אחד אחרי השני. */
    fun sendFiles(device: DiscoveredDevice, uris: List<Uri>) {
        if (uris.isEmpty()) return
        val target = current(device)
        security.trust(target.id)
        for (uri in uris) {
            viewModelScope.launch(Dispatchers.IO) {
                val picked = sources.file(uri)
                if (picked == null) { notify(SendError.MISSING.text); return@launch }
                val transfer = board.create(false, picked.name, target.name, picked.source.size)
                try {
                    val error = fileLock.withLock {
                        sender.sendBody({ addressOf(target) }, target.id, Protocol.TYPE_FILE, picked.name, picked.source, transfer)
                    }
                    recordSent(target, picked.name, uri.toString(), picked.source.size, error)
                } finally {
                    picked.cleanup()
                }
            }
        }
    }

    fun sendFolder(device: DiscoveredDevice, treeUri: Uri) {
        val target = current(device)
        security.trust(target.id)
        viewModelScope.launch(Dispatchers.IO) {
            val transfer = board.create(false, "תיקייה", target.name)
            fileLock.withLock {
                val picked = try {
                    transfer.stage(TransferStage.PREPARING)
                    sources.folder(treeUri) { transfer.check() }
                } catch (e: Exception) {
                    transfer.finish(false, "לא ניתן לקרוא את התיקייה")
                    return@launch
                }
                transfer.rename("${picked.name}/")
                val error = sender.sendBody({ addressOf(target) }, target.id, Protocol.TYPE_FOLDER, picked.name, picked.source, transfer)
                recordSent(target, "${picked.name}/", null, picked.source.size, error)
                val skipped = picked.source.skipped
                if (error == null && skipped.isNotEmpty()) notify("${skipped.size} קבצים דולגו כי אי אפשר לקרוא אותם: ${skipped.take(3).joinToString()}")
            }
        }
    }

    private fun recordSent(target: DiscoveredDevice, name: String, uri: String?, size: Long, error: SendError?) {
        if (error == SendError.CANCELLED) return
        addMessage(target.id, ChatMessage(UUID.randomUUID().toString(), myId, true, true,
            System.currentTimeMillis(), name, uri, failed = error != null))
        addHistory(TransferType.FILE, target.name, target.ipAddress, name, size, error == null, error?.text)
    }

    fun sendPing(device: DiscoveredDevice) {
        viewModelScope.launch {
            val target = current(device)
            val error = withContext(Dispatchers.IO) {
                sender.sendSmall(addressOf(target), target.id, Protocol.TYPE_LINK, Protocol.PING_PAYLOAD.toByteArray())
            }
            notify(if (error == null) "🔔 נשלח פינג ל-${target.name}" else error.text)
        }
    }

    fun cancelTransfer(id: String) = board.cancel(id)
    fun dismissTransfer(id: String) = board.dismiss(id)

    // ------------------------- שיתוף מאפליקציה אחרת -------------------------
    fun setPendingShare(uris: List<Uri>, text: String? = null) {
        _pendingShare.value = uris
        _pendingText.value = text
    }

    fun sendPendingShare(device: DiscoveredDevice) {
        val uris = _pendingShare.value
        val text = _pendingText.value
        setPendingShare(emptyList())
        sendFiles(device, uris)
        text?.let { sendText(device, it) }
    }

    // ------------------------- מכשירים -------------------------
    fun addManualDevice(ip: String, name: String) {
        val cleanIp = ip.trim()
        if (!Regex("""^\d{1,3}(\.\d{1,3}){3}$""").matches(cleanIp) || cleanIp.split('.').any { it.toInt() > 255 }) {
            notify("כתובת IP לא תקינה"); return
        }
        discovery.addManualDevice(cleanIp, name.trim().ifEmpty { "מחשב ($cleanIp)" }, Protocol.TCP_PORT)
        manualIps.add(cleanIp)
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
            security.announceCaps(id, o.optString("caps"))
            security.trust(id)      // נסרק פיזית מהמסך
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
            .put("port", listenPort)
            .put("proto", Protocol.VERSION).put("platform", Protocol.PLATFORM).put("caps", Protocol.CAPS)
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

    fun isEncrypted(deviceId: String): Boolean = Protocol.CAP_ENCRYPT in security.caps(deviceId)

    /** מוחק את השיחה ומסיר את המכשיר מהרשימה (אם הוא מחובר, הוא יופיע שוב). */
    fun forget(device: DiscoveredDevice) {
        closeChat()
        clearChat(device.id)
        known.update { it - device.id }
        discovery.remove(device.id)
        storeWrites.trySend(Unit)
    }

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
        // 8080 תפוס לפעמים בידי אפליקציה אחרת
        for (port in 8080..8089) {
            val server = WebShareServer(app, files, board, port)
            server.onUploadReceived = { up ->
                _webUploads.update { it + up }
                if (inForeground) notify("📥 התקבל מהדפדפן: ${up.filename}")
                else Notifications.alert(app, up.id, "התקבל קובץ מהדפדפן", up.filename)
            }
            if (runCatching { server.start(60_000, false) }.isFailure) continue
            webServer = server
            _webRunning.value = true
            _webUrl.value = server.urlFor(NetworkUtils.localIpv4s().firstOrNull() ?: "192.168.43.1")
            return
        }
        notify("לא ניתן להפעיל את שרת השיתוף")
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
        _webUploads.update { list -> list.filter { it.id != upload.id } }
        if (deleteFile) files.delete(upload.uri)
    }

    // ------------------------- היסטוריה וצ'אט (נשמרים בין הפעלות) -------------------------
    private fun addMessage(deviceId: String, msg: ChatMessage) {
        // update אטומי: הודעות מגיעות מכמה תהליכונים במקביל
        _chats.update { it + (deviceId to (it[deviceId].orEmpty() + msg).takeLast(MAX_MESSAGES)) }
        storeWrites.trySend(Unit)
    }

    private fun moveChat(fromId: String, toId: String) {
        if (fromId == toId || !_chats.value.containsKey(fromId)) return
        _chats.update { it - fromId + (toId to (it[toId].orEmpty() + it[fromId].orEmpty()).sortedBy { m -> m.timestamp }) }
        storeWrites.trySend(Unit)
    }

    private fun addHistory(type: TransferType, name: String, ip: String, info: String, size: Long,
                           ok: Boolean, error: String?, incoming: Boolean = false) {
        val item = TransferHistoryItem(UUID.randomUUID().toString(), System.currentTimeMillis(), type, name, ip,
            info, size, ok, error, incoming)
        _history.update { (listOf(item) + it).take(MAX_HISTORY) }
        storeWrites.trySend(Unit)
    }

    fun clearHistory() {
        _history.value = emptyList()
        storeWrites.trySend(Unit)
    }

    fun clearChat(deviceId: String) {
        _chats.update { it - deviceId }
        storeWrites.trySend(Unit)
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
        val devices = JSONArray(known.value.values.map {
            JSONObject().put("id", it.id).put("n", it.name).put("ip", it.ipAddress).put("p", it.port)
        })
        prefs.edit().putString("chats", chats.toString()).putString("history", hist.toString())
            .putString("devices", devices.toString()).apply()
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
            val saved = JSONArray(prefs.getString("devices", "[]") ?: "[]")
            known.value = (0 until saved.length()).map { saved.getJSONObject(it) }.associate {
                it.optString("id") to DiscoveredDevice(it.optString("id"), it.optString("n"), it.optString("ip"), it.optInt("p", Protocol.TCP_PORT), 0)
            }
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
        receiver.stop()
        broadcaster.stopBroadcasting()
        hotspot.stopHotspot()
        wifiJoiner.release()
        stopWebShare()
        locks.set(false)
        saveStore()
        KeepAliveService.stop(app)
        super.onCleared()
    }

    private companion object {
        const val MAX_MESSAGES = 300
        const val MAX_HISTORY = 100
        const val APPROVAL_SECONDS = 60L
    }
}
