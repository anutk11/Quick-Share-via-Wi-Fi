package com.example.network

import android.content.Context
import android.net.Uri
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.util.Log
import com.example.model.TransferProgress
import com.example.model.TransferState
import com.example.model.TransferType
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * שליחת טקסט/קבצים/תיקיות ב-TCP.
 *
 * תיקונים לעומת הגרסה הקודמת:
 *  - sender_id קבוע (DeviceIdentity) במקום "android_<דגם>" — אותו id כמו בשידור.
 *  - ממתין לאישור קבלה: אם המחשב דחה (או שזה מחשב אחר שקיבל את הכתובת) — מוצג כישלון.
 *  - קובץ שהגודל שלו לא ידוע (חלק מספקי התוכן) לא נכשל יותר — נמדד דרך file descriptor.
 *  - קובץ ריק (0 בתים) נשלח כרגיל.
 *  - חתימה (PeerSecurity) על כל הודעה למחשב שתומך בכך.
 *  - חדש: שליחת תיקייה, פינג, ו-hello שקט.
 */
class TcpSenderService(
    private val context: Context,
    private val identity: DeviceIdentity = DeviceIdentity(context),
    private val security: PeerSecurity? = null,
) {
    private val _transferProgress = MutableStateFlow(TransferProgress())
    val transferProgress: StateFlow<TransferProgress> = _transferProgress.asStateFlow()

    fun resetProgress() {
        _transferProgress.value = TransferProgress()
    }

    // ------------------------- טקסט -------------------------
    suspend fun sendText(
        targetIp: String,
        targetPort: Int,
        targetName: String,
        textMessage: String,
        targetId: String? = null,
    ): Boolean = withContext(Dispatchers.IO) {
        val bytes = textMessage.toByteArray(Charsets.UTF_8)
        val type = if (textMessage.startsWith("http://") || textMessage.startsWith("https://") || textMessage.startsWith("www."))
            Protocol.TYPE_LINK else Protocol.TYPE_TEXT
        _transferProgress.value = TransferProgress(
            state = TransferState.CONNECTING, type = TransferType.TEXT, targetName = targetName, targetIp = targetIp,
            filenameOrTitle = if (textMessage.length > 30) textMessage.take(27) + "..." else textMessage,
            totalBytes = bytes.size.toLong(),
        )
        val result = sendSmall(targetIp, targetPort, targetId, type, bytes)
        _transferProgress.value = _transferProgress.value.copy(
            state = if (result == null) TransferState.SUCCESS else TransferState.FAILED,
            bytesTransferred = if (result == null) bytes.size.toLong() else 0L,
            errorMessage = result,
        )
        result == null
    }

    suspend fun sendPing(targetIp: String, targetPort: Int, targetId: String?): Boolean = withContext(Dispatchers.IO) {
        sendSmall(targetIp, targetPort, targetId, Protocol.TYPE_LINK, Protocol.PING_PAYLOAD.toByteArray()) == null
    }

    /** hello שקט — רק למכשירים שהודיעו proto>=2 (אחרת היה מוצג אצלם כטקסט). חוסם; לקרוא מחוץ ל-UI thread. */
    fun sendHelloBlocking(peerId: String, ip: String, port: Int, wantReply: Boolean): Boolean {
        if (security?.supportsHello(peerId) != true) return false
        val body = JSONObject().put("want_reply", wantReply).toString().toByteArray()
        return sendSmall(ip, port, peerId, Protocol.TYPE_HELLO, body, connectTimeoutMs = 3000) == null
    }

    /** מחזיר null בהצלחה, או הודעת שגיאה. */
    private fun sendSmall(ip: String, port: Int, targetId: String?, type: String, body: ByteArray,
                          connectTimeoutMs: Int = CONNECT_TIMEOUT_MS): String? {
        val header = baseHeader(type, body.size.toLong())
            .put("payload_sha256", Protocol.sha256Hex(body))
        return exchange(ip, port, targetId, header, connectTimeoutMs) { out -> out.write(body) }
    }

    // ------------------------- קבצים -------------------------
    suspend fun sendFile(
        targetIp: String,
        targetPort: Int,
        targetName: String,
        fileUri: Uri,
        targetId: String? = null,
    ): Boolean = withContext(Dispatchers.IO) {
        val (name, knownSize) = getFileMetadata(fileUri)
        val size = if (knownSize >= 0) knownSize else measureSize(fileUri)
        if (size < 0) {
            fail(targetName, targetIp, name, "לא ניתן לקרוא את הקובץ")
            return@withContext false
        }
        streamFile(targetIp, targetPort, targetName, targetId, Protocol.TYPE_FILE, name, null, size) {
            context.contentResolver.openInputStream(fileUri)
        }
    }

    /** שולח תיקייה שנבחרה ב-ACTION_OPEN_DOCUMENT_TREE (נדחסת ל-zip זמני). */
    suspend fun sendFolder(
        targetIp: String,
        targetPort: Int,
        targetName: String,
        treeUri: Uri,
        targetId: String? = null,
    ): Boolean = withContext(Dispatchers.IO) {
        val rootDocId = DocumentsContract.getTreeDocumentId(treeUri)
        val folderName = Protocol.safeFileName(rootDocId.substringAfterLast(':').substringAfterLast('/'), "folder")
        val zip = File(context.cacheDir, "send_${System.currentTimeMillis()}.zip")
        try {
            _transferProgress.value = TransferProgress(
                state = TransferState.CONNECTING, type = TransferType.FILE, targetName = targetName,
                targetIp = targetIp, filenameOrTitle = "$folderName/",
            )
            ZipOutputStream(FileOutputStream(zip)).use { zos -> zipTree(treeUri, rootDocId, "$folderName/", zos) }
            streamFile(targetIp, targetPort, targetName, targetId, Protocol.TYPE_FOLDER, zip.name, folderName, zip.length()) {
                zip.inputStream()
            }
        } catch (e: Exception) {
            Log.e(TAG, "Failed to send folder", e)
            fail(targetName, targetIp, "$folderName/", e.message ?: "שליחת התיקייה נכשלה")
            false
        } finally {
            zip.delete()
        }
    }

    private fun zipTree(treeUri: Uri, docId: String, prefix: String, zos: ZipOutputStream) {
        val children = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, docId)
        val cols = arrayOf(
            DocumentsContract.Document.COLUMN_DOCUMENT_ID,
            DocumentsContract.Document.COLUMN_DISPLAY_NAME,
            DocumentsContract.Document.COLUMN_MIME_TYPE,
        )
        context.contentResolver.query(children, cols, null, null, null)?.use { c ->
            while (c.moveToNext()) {
                val id = c.getString(0)
                val name = Protocol.safeFileName(c.getString(1), "file")
                if (c.getString(2) == DocumentsContract.Document.MIME_TYPE_DIR) {
                    zos.putNextEntry(ZipEntry("$prefix$name/")); zos.closeEntry()
                    zipTree(treeUri, id, "$prefix$name/", zos)
                } else {
                    zos.putNextEntry(ZipEntry(prefix + name))
                    context.contentResolver.openInputStream(DocumentsContract.buildDocumentUriUsingTree(treeUri, id))
                        ?.use { it.copyTo(zos, CHUNK_SIZE) }
                    zos.closeEntry()
                }
            }
        }
    }

    private fun streamFile(
        targetIp: String, targetPort: Int, targetName: String, targetId: String?,
        type: String, fileName: String, folderName: String?, size: Long, open: () -> InputStream?,
    ): Boolean {
        val shownName = folderName?.let { "$it/" } ?: fileName
        _transferProgress.value = TransferProgress(
            state = TransferState.CONNECTING, type = TransferType.FILE, targetName = targetName,
            targetIp = targetIp, filenameOrTitle = shownName, totalBytes = size,
        )
        val header = baseHeader(type, size).put("filename", fileName)
        if (folderName != null) header.put("folder_name", folderName)
        val error = exchange(targetIp, targetPort, targetId, header, CONNECT_TIMEOUT_MS) { out ->
            val input = open() ?: throw IllegalStateException("לא ניתן לפתוח את הקובץ")
            input.use { copyWithProgress(it, out, size) }
        }
        if (error == null) {
            _transferProgress.value = _transferProgress.value.copy(state = TransferState.SUCCESS, bytesTransferred = size)
            return true
        }
        fail(targetName, targetIp, shownName, error)
        return false
    }

    private fun copyWithProgress(input: InputStream, out: OutputStream, size: Long) {
        val buf = ByteArray(CHUNK_SIZE)
        var sent = 0L
        val start = System.currentTimeMillis()
        var lastUi = 0L
        _transferProgress.value = _transferProgress.value.copy(state = TransferState.SENDING)
        while (sent < size) {
            val n = input.read(buf, 0, minOf(buf.size.toLong(), size - sent).toInt())
            if (n < 0) throw IllegalStateException("הקובץ השתנה בזמן השליחה")
            out.write(buf, 0, n)
            sent += n
            val now = System.currentTimeMillis()
            if (now - lastUi > 150 || sent == size) {  // לא מציפים את ה-UI בעדכונים
                lastUi = now
                val elapsed = (now - start).coerceAtLeast(1)
                _transferProgress.value = _transferProgress.value.copy(
                    bytesTransferred = sent, speedBytesPerSec = sent * 1000 / elapsed,
                )
            }
        }
        out.flush()
    }

    // ------------------------- חיבור -------------------------
    private fun baseHeader(type: String, size: Long): JSONObject = JSONObject()
        .put("type", type)
        .put("size", size)
        .put("sender_id", identity.id)
        .put("sender_name", identity.name)
        .put("port", Protocol.TCP_PORT)
        .put("proto", Protocol.VERSION)
        .put("platform", Protocol.PLATFORM)
        .put("ts", System.currentTimeMillis() / 1000)
        .put("nonce", Protocol.newNonce())

    /** שולח header + גוף וממתין לאישור. מחזיר null בהצלחה או הודעת שגיאה בעברית. */
    private fun exchange(ip: String, port: Int, targetId: String?, header: JSONObject, connectTimeoutMs: Int,
                         writeBody: (OutputStream) -> Unit): String? {
        security?.applyAuth(targetId, header)  // אחרון — החתימה מכסה את כל השדות
        return try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(ip, port), connectTimeoutMs)
                socket.soTimeout = 300_000
                val out = socket.getOutputStream().buffered(CHUNK_SIZE)
                Protocol.writeHeader(out, header)
                writeBody(out)
                out.flush()
                socket.shutdownOutput()
                when (socket.getInputStream().read()) {
                    Protocol.ACK_REJECTED -> "המכשיר סירב לקבל (ייתכן שזה מכשיר אחר שקיבל את הכתובת)"
                    else -> null  // 0x01, או גרסה ישנה שסוגרת בלי אישור
                }
            }
        } catch (e: java.net.SocketTimeoutException) {
            "המכשיר לא מגיב"
        } catch (e: java.net.ConnectException) {
            "לא ניתן להתחבר ל-$ip — ודא שהתוכנה פתוחה ושאתם באותה רשת"
        } catch (e: Exception) {
            Log.e(TAG, "Send to $ip:$port failed", e)
            e.message ?: "השליחה נכשלה"
        }
    }

    private fun fail(targetName: String, targetIp: String, title: String, error: String) {
        _transferProgress.value = _transferProgress.value.copy(
            state = TransferState.FAILED, targetName = targetName, targetIp = targetIp,
            filenameOrTitle = title, errorMessage = error,
        )
    }

    // ------------------------- מידע על קבצים -------------------------
    fun getFileMetadata(uri: Uri): Pair<String, Long> {
        var name = "file_${System.currentTimeMillis()}"
        var size = -1L
        try {
            context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)
                ?.use { c ->
                    if (c.moveToFirst()) {
                        c.getString(0)?.let { name = it }
                        if (!c.isNull(1)) size = c.getLong(1)
                    }
                }
        } catch (e: Exception) {
            Log.e(TAG, "Failed to resolve file uri metadata", e)
        }
        return Protocol.safeFileName(name, "file") to size
    }

    private fun measureSize(uri: Uri): Long = try {
        context.contentResolver.openFileDescriptor(uri, "r")?.use { it.statSize } ?: -1L
    } catch (e: Exception) {
        -1L
    }

    companion object {
        private const val TAG = "TcpSenderService"
        const val CHUNK_SIZE = 64 * 1024
        const val CONNECT_TIMEOUT_MS = 8000
    }
}
