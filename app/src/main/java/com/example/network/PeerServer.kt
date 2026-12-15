package com.example.network

import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.ByteBuffer
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors

/** איפה נשמר מה שמתקבל. באנדרואיד: תיקיית ההורדות (ראה IncomingFiles). */
interface IncomingStore {
    /** מקום פנוי בבתים. */
    fun freeBytes(): Long

    /** key: מזהה להמשך העברה, או null. אם כבר הגיע חלק, done יהיה גדול מאפס. */
    fun begin(name: String, folder: Boolean, size: Long, key: String?): Incoming

    data class Saved(val name: String, val uri: String?)

    interface Incoming {
        val done: Long
        val output: OutputStream
        /** הכול הגיע: מעביר לשם הסופי (או מחלץ תיקייה). */
        fun commit(): Saved
        /** החיבור נקטע: שומר את מה שהגיע להמשך, אם יש key. מחזיר האם נשמר. */
        fun suspend(): Boolean
        fun discard()
    }
}

/** צד המקבל של הפרוטוקול. בלי תלות באנדרואיד (ראה PeerInteropTest). */
class PeerServer(
    private val security: PeerSecurity,
    private val store: IncomingStore,
    private val transfers: TransferBoard,
) {
    data class Message(val senderId: String, val senderName: String, val ip: String, val port: Int, val text: String,
                       val isFile: Boolean = false, val uri: String? = null, val size: Long = 0)
    data class Request(val senderId: String, val senderName: String, val ip: String, val name: String, val size: Long,
                       val folder: Boolean, val transferId: String?)

    var onMessage: (Message) -> Unit = {}
    var onPing: (String, String) -> Unit = { _, _ -> }
    /** הודעה חתומה הגיעה: הכתובת של המכשיר מאומתת. */
    var onPeerVerified: (String, String, String, Int) -> Unit = { _, _, _, _ -> }
    var sendHello: (peerId: String, ip: String, port: Int, wantReply: Boolean) -> Unit = { _, _, _, _ -> }
    /** נשאל אחרי האימות ולפני שמתקבל בית אחד. מותר לחסום (עד דקה) בזמן שהמשתמש מחליט. */
    var approve: (Request) -> Boolean = { true }

    @Volatile private var server: ServerSocket? = null
    private val pool = Executors.newCachedThreadPool { Thread(it, "peer").apply { isDaemon = true } }
    private val receiving = ConcurrentHashMap<String, Socket>()
    private val completed = java.util.Collections.synchronizedSet(object : LinkedHashSet<String>() {
        override fun add(element: String): Boolean { if (size >= 200) remove(first()); return super.add(element) }
        private fun first() = iterator().next()
    })

    /** מאזין, ומחזיר את הפורט. אם 5050 תפוס (למשל עותק קודם שעוד נסגר) נבחר פורט אחר, והוא משודר לכולם. */
    fun start(port: Int = Protocol.TCP_PORT): Int {
        server?.let { return it.localPort }
        fun open(p: Int) = ServerSocket().apply { reuseAddress = true; bind(InetSocketAddress(p)) }
        val s = runCatching { open(port) }.getOrElse { open(0) }
        server = s
        Thread({
            while (!s.isClosed) {
                val client = try { s.accept() } catch (_: java.io.IOException) { if (s.isClosed) break else continue }
                pool.execute { handle(client) }
            }
        }, "peer-accept").apply { isDaemon = true }.start()
        return s.localPort
    }

    fun stop() {
        runCatching { server?.close() }
        server = null
        receiving.values.forEach { runCatching { it.close() } }     // מה שכבר הגיע נשמר להמשך
    }

    private class Wire(val socket: Socket, var input: InputStream, var output: OutputStream) {
        fun accept() = runCatching { output.write(Protocol.ACK_OK); output.flush() }

        /** דחייה עם סיבה, ואז קריאה קצרה של מה שכבר בדרך: סגירה עם מידע שלא נקרא מוחקת את התשובה אצל השולח. */
        fun reject(error: SendError?) = runCatching {
            output.write(listOfNotNull(Protocol.ACK_REJECTED, error?.let { SendError.code(it) }).map { it.toByte() }.toByteArray())
            output.flush()
            socket.shutdownOutput()
            socket.soTimeout = 1000
            val trash = ByteArray(Protocol.CHUNK)
            val end = System.nanoTime() + 3_000_000_000L
            val raw = socket.getInputStream()
            while (System.nanoTime() < end && raw.read(trash) >= 0) { /* צורכים */ }
        }
    }

    private fun handle(socket: Socket) = socket.use { s ->
        try {
            s.soTimeout = PeerClient.STALL_MS.toInt()
            val ip = s.inetAddress?.hostAddress ?: return
            val wire = Wire(s, BufferedInputStream(s.getInputStream(), Protocol.CHUNK), s.getOutputStream())
            // חיבור שנפתח ונסגר בלי נתונים = בדיקת "מי פעיל" מהמחשב
            var header = Protocol.readHeader(wire.input) ?: return
            if (header.optString("type") == Protocol.TYPE_SECURE) {
                val hello = header
                val decision = security.authorizeHandshake(hello, ip)
                if (decision !is PeerSecurity.Handshake.Accept) { wire.reject(SendError.AUTH); return }
                val channel = SecureChannel.accept(wire.input, wire.output, hello, decision.secret)
                wire.input = channel.input
                wire.output = channel.output
                header = Protocol.readHeader(wire.input) ?: return
                if (header.optString("sender_id") != hello.optString("sender_id")) { wire.reject(SendError.AUTH); return }
            }
            handle(wire, header, ip)
        } catch (_: java.io.IOException) {
            // החיבור נסגר; הקבלה עצמה כבר טיפלה במה שצריך
        } catch (e: Exception) {
            System.err.println("PeerServer: $e")
        }
    }

    private fun handle(wire: Wire, header: JSONObject, ip: String) {
        val type = header.optString("type")
        val size = header.optLong("size", -1)
        val senderId = header.optString("sender_id", "").ifEmpty { "pc_" + ip.replace('.', '_') }
        val senderName = header.optString("sender_name", "").ifEmpty { "מחשב ($ip)" }.take(60)
        val port = header.optInt("port", Protocol.TCP_PORT).takeIf { it in 1..65535 } ?: Protocol.TCP_PORT

        fun authorized(): Boolean {
            val decision = security.authorize(header, ip)
            if (decision is PeerSecurity.Decision.Reject) return false
            if (decision is PeerSecurity.Decision.AcceptAndSendMySecret) sendHello(senderId, ip, port, true)
            if (security.isConfirmed(senderId)) onPeerVerified(senderId, senderName, ip, port)
            return true
        }

        when (type) {
            Protocol.TYPE_TEXT, Protocol.TYPE_LINK, Protocol.TYPE_HELLO, Protocol.TYPE_DISCOVER -> {
                if (size < 0 || size > Protocol.MAX_HEADER_BYTES) { wire.reject(SendError.TOO_LARGE); return }
                val body = ByteArray(size.toInt())
                if (!Protocol.readFully(wire.input, body)) return
                val expected = header.optString("payload_sha256", "")
                if (expected.isNotEmpty() && expected != Protocol.sha256Hex(body)) { wire.reject(null); return }
                if (!authorized()) { wire.reject(SendError.AUTH); return }
                val text = String(body, Charsets.UTF_8)
                when {
                    type == Protocol.TYPE_HELLO -> {
                        security.markProto(senderId, 2)
                        if (runCatching { JSONObject(text).optBoolean("want_reply") }.getOrDefault(false)) sendHello(senderId, ip, port, false)
                    }
                    type == Protocol.TYPE_DISCOVER -> Unit
                    text == Protocol.PING_PAYLOAD -> onPing(senderId, senderName)
                    else -> onMessage(Message(senderId, senderName, ip, port, text))
                }
                wire.accept()
            }
            Protocol.TYPE_FILE, Protocol.TYPE_FOLDER -> receive(wire, header, Message(senderId, senderName, ip, port, "", true, size = size), ::authorized)
        }
    }

    private fun receive(wire: Wire, header: JSONObject, from: Message, authorized: () -> Boolean) {
        val folder = header.optString("type") == Protocol.TYPE_FOLDER
        val size = from.size
        if (size < 0 || size > Protocol.MAX_TRANSFER_BYTES) { wire.reject(SendError.TOO_LARGE); return }
        // תיקייה נשמרת כ-ZIP ואז מחולצת, ולכן צריך מקום לשניהם
        if (size * (if (folder) 2 else 1) + RESERVE_BYTES > store.freeBytes()) { wire.reject(SendError.SPACE); return }
        if (!authorized()) { wire.reject(SendError.AUTH); return }
        val now = System.currentTimeMillis()
        val name = if (folder) {
            Protocol.safeFileName(text(header, "folder_name").ifEmpty { text(header, "filename").substringBeforeLast('.') }, "folder_$now")
        } else Protocol.safeFileName(text(header, "filename"), "file_$now")
        val xfer = text(header, "xfer").ifEmpty { null }
        if (!approve(Request(from.senderId, from.senderName, from.ip, name, size, folder, xfer))) {
            wire.reject(SendError.DECLINED); return
        }

        val fid = text(header, "fid").ifEmpty { null }
        val key = fid?.let { Protocol.sha256Hex("${from.senderId}\u0000$it\u0000$size\u0000$folder".toByteArray()).take(40) }
        // הקובץ כבר נקלט ורק האישור הלך לאיבוד: מאשרים שוב בלי עותק כפול
        val receipt = xfer?.let { "${from.senderId}/$it" }
        if (key != null && receipt != null && receipt in completed) {
            ready(wire, size)
            wire.accept()
            return
        }

        val claim = key ?: Protocol.newNonce()
        if (!claim(claim, wire.socket)) return
        var transfer: TransferBoard.Handle? = null
        var incoming: IncomingStore.Incoming? = null
        try {
            transfer = transfers.create(true, if (folder) "$name/" else name, from.senderName, size, TransferStage.MOVING,
                id = key?.let { "r$it" } ?: Protocol.newNonce())
            // קודם נותנים ללולאה לשלוח הודעת ביטול מסודרת; חיבור תקוע נסגר אחרי רגע
            transfer.onCancel { Thread { Thread.sleep(2500); runCatching { wire.socket.close() } }.apply { isDaemon = true }.start() }
            incoming = store.begin(name, folder, size, key)
            if (key != null) ready(wire, incoming.done)
            transfer.stage(TransferStage.MOVING, done = incoming.done)
            val buf = ByteArray(Protocol.CHUNK)
            var left = size - incoming.done
            while (left > 0) {
                val n = try { wire.input.read(buf, 0, minOf(buf.size.toLong(), left).toInt()) } catch (e: java.io.IOException) {
                    throw CutOff()
                }
                if (n < 0) throw CutOff()
                incoming.output.write(buf, 0, n)
                left -= n
                transfer.advance(n)
            }
            incoming.output.close()
            transfer.stage(TransferStage.FINISHING)
            val saved = incoming.commit()
            incoming = null
            onMessage(from.copy(text = if (folder) "${saved.name}/" else saved.name, uri = saved.uri))
            receipt?.let { completed.add(it) }
            transfer.finish(true)
            wire.accept()
        } catch (_: TransferCancelled) {
            incoming?.discard()
            transfer?.finish(false)
            wire.reject(SendError.PEER_CANCELLED)
        } catch (_: CutOff) {
            val kept = transfer?.cancelled != true && incoming?.suspend() == true
            if (!kept) incoming?.discard()
            transfer?.finish(false, if (kept) "החיבור נקטע או שהשליחה בוטלה. שליחה חוזרת תמשיך מאותו מקום" else "החיבור נקטע באמצע")
        } catch (e: Exception) {
            System.err.println("PeerServer save: $e")
            incoming?.discard()
            transfer?.finish(false, "לא ניתן לשמור את הקובץ בטלפון")
            wire.reject(SendError.SAVE_FAILED)
        } finally {
            receiving.remove(claim, wire.socket)
        }
    }

    private class CutOff : java.io.IOException()

    /** optString מחזיר "null" לערך JSON null. */
    private fun text(o: JSONObject, key: String) = if (o.isNull(key)) "" else o.optString(key, "")

    private fun ready(wire: Wire, offset: Long) {
        wire.output.write(ByteBuffer.allocate(9).put(Protocol.BODY_READY.toByte()).putLong(offset).array())
        wire.output.flush()
    }

    /** ניסיון חוזר מגיע לפעמים לפני שהחיבור הקודם הבין שהוא מת: סוגרים אותו ולוקחים את מקומו. */
    private fun claim(key: String, socket: Socket): Boolean {
        repeat(200) {
            val previous = receiving.putIfAbsent(key, socket) ?: return true
            runCatching { previous.close() }
            Thread.sleep(50)
        }
        return false
    }

    companion object {
        const val RESERVE_BYTES = 200L * 1024 * 1024
    }
}
