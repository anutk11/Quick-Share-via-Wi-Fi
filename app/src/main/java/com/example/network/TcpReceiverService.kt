package com.example.network

import android.content.Context
import android.util.Log
import com.example.utils.FileSaveUtils
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.DataInputStream
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.Executors

/**
 * מקבל הודעות וקבצים ב-TCP (פורט 5050).
 *
 * תיקונים לעומת הגרסה הקודמת:
 *  - כל סוג שאינו file טופל כטקסט: תיקייה מהמחשב (zip של כמה GB) נטענה כולה לזיכרון → קריסה,
 *    ובקשת פינג הופיעה בצ'אט כ-"__CHAT_PING_REQ__". עכשיו: text/link/ping/file/folder/hello מטופלים לפי הסוג.
 *  - הודעות טקסט מוגבלות ל-1MB. קבצים — עד 5GB, ורק אם יש מקום פנוי.
 *  - קובץ שהעברתו נקטעה לא מוצג כ"התקבל".
 *  - אימות (PeerSecurity) לפני שכותבים בית אחד לדיסק, ואישור קבלה לשולח (0x01/0x00).
 *  - מספר חיבורים במקביל מוגבל (thread pool) במקום thread חדש לכל חיבור.
 */
class TcpReceiverService(
    private val context: Context,
    private val security: PeerSecurity? = null,
) {
    /** הודעה או קובץ שהתקבלו. */
    data class Incoming(
        val senderId: String,
        val senderName: String,
        val ip: String,
        val port: Int,
        val text: String,          // הטקסט, או שם הקובץ/התיקייה שנשמרו
        val isFile: Boolean,
        val uri: android.net.Uri? = null,
        val size: Long = 0,
    )

    var onMessageReceived: ((Incoming) -> Unit)? = null

    /** פינג נכנס (senderId, senderName) — להצגת התראה/רטט במקום הודעת טקסט. */
    var onPing: ((String, String) -> Unit)? = null

    /** הודעה חתומה הגיעה ממכשיר — הכתובת שלו מאומתת (senderId, name, ip, port). */
    var onPeerVerified: ((String, String, String, Int) -> Unit)? = null

    /** קבלת קובץ: (שם, בתים שהתקבלו, סה"כ). null בסיום. */
    var onReceiveProgress: ((String, Long, Long) -> Unit)? = null

    /** לשליחת hello חזרה (מוגדר מבחוץ כי צריך את TcpSenderService). */
    var sendHello: ((peerId: String, ip: String, port: Int, wantReply: Boolean) -> Unit)? = null

    @Volatile private var serverSocket: ServerSocket? = null
    private val pool = Executors.newFixedThreadPool(8)

    fun startListening() {
        if (serverSocket != null) return
        Thread({
            try {
                val server = ServerSocket().apply {
                    reuseAddress = true
                    bind(java.net.InetSocketAddress(Protocol.TCP_PORT))
                }
                serverSocket = server
                while (!server.isClosed) {
                    val client = server.accept()
                    pool.execute { handleClient(client) }
                }
            } catch (e: Exception) {
                if (serverSocket != null) Log.e(TAG, "Server socket error", e)
            } finally {
                serverSocket = null
            }
        }, "TcpReceiver").start()
    }

    fun stopListening() {
        val s = serverSocket
        serverSocket = null
        try { s?.close() } catch (_: Exception) { }
    }

    private fun handleClient(socket: Socket) {
        socket.use { s ->
            try {
                s.soTimeout = 120_000
                val ip = s.inetAddress?.hostAddress ?: "Unknown"
                val input = DataInputStream(BufferedInputStream(s.getInputStream(), 64 * 1024))
                val out = s.getOutputStream()
                // חיבור שנפתח ונסגר בלי נתונים = בדיקת "מי פעיל" מהמחשב. מתעלמים בשקט.
                val header = Protocol.readHeader(input) ?: return

                val type = header.optString("type")
                val size = header.optLong("size", -1)
                val senderId = header.optString("sender_id", "").ifEmpty { "pc_" + ip.replace('.', '_') }
                val senderName = header.optString("sender_name", "").ifEmpty { "Desktop ($ip)" }
                val senderPort = header.optInt("port", Protocol.TCP_PORT).takeIf { it in 1..65535 } ?: Protocol.TCP_PORT

                fun ack(ok: Boolean) = try {
                    out.write(if (ok) Protocol.ACK_OK else Protocol.ACK_REJECTED); out.flush()
                } catch (_: Exception) { }

                fun authorize(): Boolean {
                    val decision = security?.authorize(header, ip) ?: return true
                    if (decision is PeerSecurity.Decision.Reject) return false
                    if (decision is PeerSecurity.Decision.AcceptAndSendMySecret) {
                        sendHello?.invoke(senderId, ip, senderPort, true)
                    }
                    if (security?.isConfirmed(senderId) == true) onPeerVerified?.invoke(senderId, senderName, ip, senderPort)
                    return true
                }

                when (type) {
                    Protocol.TYPE_TEXT, Protocol.TYPE_LINK, Protocol.TYPE_HELLO, Protocol.TYPE_DISCOVER -> {
                        if (size < 0 || size > Protocol.MAX_HEADER_BYTES) { ack(false); return }
                        val body = ByteArray(size.toInt())
                        if (!Protocol.readFully(input, body)) return
                        val expected = header.optString("payload_sha256", "")
                        if (expected.isNotEmpty() && expected != Protocol.sha256Hex(body)) { ack(false); return }
                        if (!authorize()) { ack(false); return }
                        val text = String(body, Charsets.UTF_8)
                        when {
                            type == Protocol.TYPE_HELLO -> {
                                security?.markProto(senderId, 2)
                                val wantReply = try { JSONObject(text).optBoolean("want_reply") } catch (_: Exception) { false }
                                if (wantReply) sendHello?.invoke(senderId, ip, senderPort, false)
                            }
                            type == Protocol.TYPE_DISCOVER -> { /* בקשת גילוי — מטופלת בשקט */ }
                            text == Protocol.PING_PAYLOAD -> onPing?.invoke(senderId, senderName)
                            else -> onMessageReceived?.invoke(Incoming(senderId, senderName, ip, senderPort, text, false))
                        }
                        ack(true)
                    }

                    Protocol.TYPE_FILE, Protocol.TYPE_FOLDER -> {
                        if (size < 0 || size > Protocol.MAX_TRANSFER_BYTES || !hasSpaceFor(size)) { ack(false); return }
                        if (!authorize()) { ack(false); return }
                        var savedUri: android.net.Uri? = null
                        val shown: String? = if (type == Protocol.TYPE_FILE) {
                            val name = header.optString("filename", "").ifEmpty { "received_${System.currentTimeMillis()}" }
                            onReceiveProgress?.invoke(name, 0, size)
                            FileSaveUtils.saveFile(context, name, ProgressStream(input, name, size), size)
                                ?.also { savedUri = it.uri }?.displayName
                        } else {
                            val folder = header.optString("folder_name", "").ifEmpty {
                                header.optString("filename", "folder").substringBeforeLast('.')
                            }
                            onReceiveProgress?.invoke(folder, 0, size)
                            FileSaveUtils.saveFolderFromZip(context, folder, ProgressStream(input, folder, size), size)
                                ?.let { "$it/" }
                        }
                        onReceiveProgress?.invoke("", size, size)
                        if (shown == null) { ack(false); return }
                        onMessageReceived?.invoke(Incoming(senderId, senderName, ip, senderPort, shown, true, savedUri, size))
                        ack(true)
                    }

                    else -> Log.w(TAG, "Ignoring unknown message type '$type' from $ip")
                }
            } catch (e: Exception) {
                Log.e(TAG, "Client connection error", e)
            }
        }
    }

    private fun hasSpaceFor(size: Long): Boolean = try {
        val free = (context.getExternalFilesDir(null) ?: context.filesDir).usableSpace
        free <= 0 || size + 200L * 1024 * 1024 < free
    } catch (_: Exception) {
        true
    }

    /** מדווח התקדמות קבלה (לכל היותר פעם ב-200ms). */
    private inner class ProgressStream(input: java.io.InputStream, private val name: String, private val total: Long) :
        java.io.FilterInputStream(input) {
        private var done = 0L
        private var last = 0L
        override fun read(b: ByteArray, off: Int, len: Int): Int {
            val n = super.read(b, off, len)
            if (n > 0) {
                done += n
                val now = System.currentTimeMillis()
                if (now - last > 200) { last = now; onReceiveProgress?.invoke(name, done, total) }
            }
            return n
        }
        override fun close() { /* ה-socket נסגר בנפרד */ }
    }

    private companion object {
        const val TAG = "TcpReceiver"
    }
}
