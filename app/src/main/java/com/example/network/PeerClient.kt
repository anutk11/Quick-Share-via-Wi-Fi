package com.example.network

import org.json.JSONObject
import java.io.BufferedOutputStream
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.TimeUnit

/**
 * צד השולח של הפרוטוקול. בלי תלות באנדרואיד, ולכן נבדק מול תוכנת המחשב האמיתית (ראה PeerInteropTest).
 */
class PeerClient(
    private val identityId: String,
    private val identityName: () -> String,
    private val security: PeerSecurity,
    /** מאפשר לקשור את החיבור לרשת ה-Wi-Fi (אחרת אנדרואיד עלול לשלוח אותו דרך הסלולר). */
    private val prepareSocket: (Socket, String) -> Unit = { _, _ -> },
    private val retryDelaysMs: List<Long> = listOf(2_000, 3_000, 5_000, 10_000, 15_000, 20_000, 30_000, 30_000),
    private val listenPort: () -> Int = { Protocol.TCP_PORT },
) {
    data class Address(val ip: String, val port: Int)

    /** הודעה קצרה. מחזיר null בהצלחה. */
    fun sendSmall(address: Address, peerId: String?, type: String, body: ByteArray, connectTimeoutMs: Int = CONNECT_TIMEOUT_MS): SendError? {
        if (body.size > Protocol.MAX_HEADER_BYTES) return SendError.TOO_LARGE
        val header = header(type, body.size.toLong()).put("payload_sha256", Protocol.sha256Hex(body))
        return exchange(address, peerId, header, connectTimeoutMs, null) { _, out ->
            out.write(body)
            null
        }
    }

    /**
     * קובץ או תיקייה. אם החיבור נקטע באמצע, מנסה שוב וממשיך מאותה נקודה; הספירה מתאפסת
     * בכל פעם שההעברה התקדמה. address נקרא מחדש בכל ניסיון, כי הכתובת עשויה להשתנות.
     */
    fun sendBody(address: () -> Address, peerId: String?, type: String, name: String, source: BodySource,
                 transfer: TransferBoard.Handle): SendError? {
        var error: SendError?
        var attempt = 0
        var best = 0L
        while (true) {
            error = sendBodyOnce(address(), peerId, type, name, source, transfer)
            if (transfer.item.done > best) { attempt = 0; best = transfer.item.done }
            val canRetry = (error == SendError.IO || error == SendError.CONNECT) && best > 0 && source.fid != null &&
                Protocol.CAP_RESUME in security.caps(peerId) && attempt < retryDelaysMs.size
            if (!canRetry) break
            try {
                transfer.stage(TransferStage.RETRYING)
                val end = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(retryDelaysMs[attempt++])
                while (System.nanoTime() < end) { transfer.check(); Thread.sleep(50) }
            } catch (_: TransferCancelled) {
                error = SendError.CANCELLED
                break
            }
        }
        transfer.finish(error == null, error?.text)
        return error
    }

    private fun sendBodyOnce(address: Address, peerId: String?, type: String, name: String, source: BodySource,
                             transfer: TransferBoard.Handle): SendError? {
        if (source.size > Protocol.MAX_TRANSFER_BYTES) return SendError.TOO_LARGE
        val resumable = source.fid != null && Protocol.CAP_RESUME in security.caps(peerId)
        val header = header(type, source.size).put("xfer", transfer.id)
        if (type == Protocol.TYPE_FOLDER) header.put("filename", "$name.zip").put("folder_name", name)
        else header.put("filename", name)
        if (resumable) header.put("fid", source.fid)
        return exchange(address, peerId, header, CONNECT_TIMEOUT_MS, transfer) { input, out ->
            var skip = 0L
            if (resumable) {
                out.flush()
                transfer.stage(TransferStage.WAITING)
                when (input.read()) {
                    Protocol.BODY_READY -> {
                        val raw = ByteArray(8)
                        if (!Protocol.readFully(input, raw)) return@exchange SendError.IO
                        skip = java.nio.ByteBuffer.wrap(raw).long
                        if (skip < 0 || skip > source.size) return@exchange SendError.IO
                    }
                    Protocol.ACK_REJECTED -> return@exchange SendError.fromReason(input.read())
                    else -> return@exchange SendError.IO
                }
            }
            transfer.stage(TransferStage.MOVING, total = source.size, done = skip)
            var early = false
            try {
                source.copyTo(skip) { b, off, len ->
                    // תשובה לפני הסוף = הצד השני דחה; אין טעם לשלוח את השאר
                    if (input.available() > 0) { early = true; throw IOException("answered early") }
                    out.write(b, off, len)
                    transfer.advance(len)
                }
                out.flush()
            } catch (e: IOException) {
                if (!early) throw e
                return@exchange if (input.read() == Protocol.ACK_REJECTED) SendError.fromReason(input.read()) else SendError.IO
            }
            transfer.stage(TransferStage.FINISHING)
            null
        }
    }

    private fun header(type: String, size: Long): JSONObject = JSONObject()
        .put("type", type).put("size", size)
        .put("sender_id", identityId).put("sender_name", identityName())
        .put("port", listenPort())
        .put("proto", Protocol.VERSION).put("platform", Protocol.PLATFORM).put("caps", Protocol.CAPS)
        .put("ts", System.currentTimeMillis() / 1000).put("nonce", Protocol.newNonce())

    private fun exchange(address: Address, peerId: String?, header: JSONObject, connectTimeoutMs: Int,
                         transfer: TransferBoard.Handle?,
                         body: (java.io.InputStream, java.io.OutputStream) -> SendError?): SendError? {
        val socket = Socket()
        var connected = false
        var watchdog: Thread? = null
        try {
            transfer?.stage(TransferStage.CONNECTING, total = header.getLong("size"))
            transfer?.onCancel { socket.close() }
            prepareSocket(socket, address.ip)
            socket.connect(InetSocketAddress(address.ip, address.port), connectTimeoutMs)
            connected = true
            socket.soTimeout = STALL_MS.toInt()
            // כתיבה ב-Java חוסמת בלי הגבלת זמן; סוגרים חיבור תקוע בעצמנו
            if (transfer != null) watchdog = watch(socket, transfer, if (header.has("fid")) RESUMABLE_STALL_MS else STALL_MS)

            var input = socket.getInputStream()
            var out: java.io.OutputStream = socket.getOutputStream()
            if (Protocol.CAP_ENCRYPT in security.caps(peerId)) {
                val channel = SecureChannel.open(input, out, identityId, peerId?.takeUnless { it.startsWith("manual") },
                    security.handshakeSecret(peerId))
                input = channel.input
                out = channel.output
            }
            out = BufferedOutputStream(out, Protocol.CHUNK)
            security.applyAuth(peerId, header)      // אחרון: החתימה מכסה את כל השדות
            Protocol.writeHeader(out, header)
            body(input, out)?.let { return it }
            out.flush()
            if (transfer != null) socket.soTimeout = FINISH_MS
            socket.shutdownOutput()
            return when (input.read()) {
                Protocol.ACK_REJECTED -> SendError.fromReason(input.read())
                // גרסה ישנה סוגרת בלי אישור; מגרסה חדשה זו תקלה
                -1 -> if (peerId != null && security.supportsHello(peerId)) SendError.IO else null
                else -> null
            }
        } catch (_: TransferCancelled) {
            return SendError.CANCELLED
        } catch (e: Refused) {
            return e.error
        } catch (_: SourceChanged) {
            return SendError.SOURCE_CHANGED
        } catch (e: Exception) {
            if (transfer?.cancelled == true) return SendError.CANCELLED
            if (e is SecurityException) return SendError.MISSING
            return if (connected) lateAnswer(socket) else SendError.CONNECT
        } finally {
            watchdog?.interrupt()
            runCatching { socket.close() }
        }
    }

    /** אולי הצד השני דחה באמצע, והתשובה שלו כבר הגיעה (רק בחיבור לא מוצפן אפשר לקרוא אותה כאן). */
    private fun lateAnswer(socket: Socket): SendError = runCatching {
        socket.soTimeout = 500
        val input = socket.getInputStream()
        if (input.available() in 1..2 && input.read() == Protocol.ACK_REJECTED) SendError.fromReason(input.read()) else SendError.IO
    }.getOrDefault(SendError.IO)

    private fun watch(socket: Socket, transfer: TransferBoard.Handle, limitMs: Long) = Thread {
        try {
            while (true) {
                Thread.sleep(1000)
                val quiet = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - transfer.lastProgress)
                if (transfer.item.stage == TransferStage.MOVING && quiet > limitMs) { socket.close(); return@Thread }
            }
        } catch (_: InterruptedException) {
        }
    }.apply { isDaemon = true; start() }

    companion object {
        const val CONNECT_TIMEOUT_MS = 8000
        const val STALL_MS = 120_000L
        const val RESUMABLE_STALL_MS = 25_000L
        const val FINISH_MS = 30 * 60 * 1000
    }
}
