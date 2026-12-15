package com.example.network

import org.json.JSONObject
import java.io.DataInputStream
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.UUID
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * הפרוטוקול המשותף לתוכנה במחשב (YeshivaConnect) ולאפליקציה.
 *
 * מבנה הודעה ב-TCP (פורט 5050):
 *   [4 בתים: אורך ה-header, big-endian] [header JSON ב-UTF-8] [גוף: טקסט או קובץ]
 *   ובסוף — הצד המקבל מחזיר בית אחד: 0x01 = התקבל, 0x00 = נדחה.
 *   (גרסה ישנה שלא שולחת אישור פשוט סוגרת את החיבור — נחשב הצלחה.)
 *
 * גילוי ב-UDP (פורט 5051): {"id","name","port","proto":2,"platform":"android"}
 *
 * גרסה 2 מוסיפה: hello (היכרות שקטה), חתימת HMAC על כל הודעה אחרי היכרות,
 * recipient_id (הודעה שלא נועדה לי נדחית), ואישור קבלה.
 */
object Protocol {
    const val TCP_PORT = 5050
    const val UDP_PORT = 5051
    const val VERSION = 2
    const val PLATFORM = "android"

    const val TYPE_TEXT = "text"
    const val TYPE_LINK = "link"
    const val TYPE_FILE = "file"
    const val TYPE_FOLDER = "folder"
    const val TYPE_HELLO = "hello"
    const val TYPE_DISCOVER = "discover"
    const val PING_PAYLOAD = "__CHAT_PING_REQ__"

    const val MAX_HEADER_BYTES = 1 * 1024 * 1024            // header ולהודעות טקסט
    const val MAX_TRANSFER_BYTES = 100L * 1024 * 1024 * 1024  // קובץ/תיקייה בודדים
    const val ACK_OK: Int = 1
    const val ACK_REJECTED: Int = 0

    fun newNonce(): String = UUID.randomUUID().toString().replace("-", "")

    // ------------------------- קריאה/כתיבה של header -------------------------
    fun writeHeader(out: OutputStream, header: JSONObject) {
        val bytes = header.toString().toByteArray(Charsets.UTF_8)
        out.write(ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt(bytes.size).array())
        out.write(bytes)
    }

    /** קורא header. מחזיר null אם החיבור נסגר/הקלט לא תקין (למשל בדיקת חיבור ריקה). */
    fun readHeader(input: DataInputStream): JSONObject? {
        val lenBytes = ByteArray(4)
        if (!readFully(input, lenBytes)) return null
        val len = ByteBuffer.wrap(lenBytes).order(ByteOrder.BIG_ENDIAN).int
        if (len <= 0 || len > MAX_HEADER_BYTES) return null
        val bytes = ByteArray(len)
        if (!readFully(input, bytes)) return null
        return try { JSONObject(String(bytes, Charsets.UTF_8)) } catch (e: Exception) { null }
    }

    fun readFully(input: InputStream, buf: ByteArray): Boolean {
        var off = 0
        while (off < buf.size) {
            val n = input.read(buf, off, buf.size - off)
            if (n < 0) return false
            off += n
        }
        return true
    }

    // ------------------------- חתימה (זהה בדיוק לצד הפייתון) -------------------------
    /**
     * JSON קנוני — חייב להיות זהה בבית לפלט של
     * json.dumps(d, sort_keys=True, ensure_ascii=False, separators=(',', ':')) בפייתון.
     * תומך בערכים שמופיעים ב-header: מחרוזת, מספר שלם, בוליאני, null.
     */
    fun canonical(header: JSONObject): String {
        val keys = header.keys().asSequence().filter { it != "auth" }.sorted().toList()
        val sb = StringBuilder("{")
        keys.forEachIndexed { i, k ->
            if (i > 0) sb.append(',')
            appendString(sb, k)
            sb.append(':')
            appendValue(sb, header.opt(k))
        }
        return sb.append('}').toString()
    }

    private fun appendValue(sb: StringBuilder, v: Any?) {
        when (v) {
            null, JSONObject.NULL -> sb.append("null")
            is Boolean -> sb.append(if (v) "true" else "false")
            is Int, is Long, is Short, is Byte -> sb.append(v.toString())
            is Number -> {
                val d = v.toDouble()
                if (d == Math.floor(d) && !d.isInfinite()) sb.append(d.toLong().toString())
                else sb.append(v.toString())
            }
            else -> appendString(sb, v.toString())
        }
    }

    private fun appendString(sb: StringBuilder, s: String) {
        sb.append('"')
        for (c in s) {
            when (c) {
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                else -> if (c < ' ') sb.append(String.format("\\u%04x", c.code)) else sb.append(c)
            }
        }
        sb.append('"')
    }

    fun hmacHex(secret: String, header: JSONObject): String {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(secret.toByteArray(Charsets.UTF_8), "HmacSHA256"))
        return mac.doFinal(canonical(header).toByteArray(Charsets.UTF_8)).toHex()
    }

    fun verifyMac(secret: String?, header: JSONObject): Boolean {
        val mac = header.optString("auth", "")
        if (secret.isNullOrEmpty() || mac.isEmpty()) return false
        return MessageDigest.isEqual(mac.toByteArray(), hmacHex(secret, header).toByteArray())
    }

    fun sha256Hex(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes).toHex()

    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

    // ------------------------- ניקוי שמות -------------------------
    private val INVALID_NAME_CHARS = Regex("[<>:\"/\\\\|?*\\x00-\\x1f]")

    /** שם קובץ בטוח: בלי נתיב, בלי תווים אסורים, לא ריק. */
    fun safeFileName(raw: String?, fallback: String): String {
        val base = (raw ?: "").replace('\\', '/').substringAfterLast('/')
        val cleaned = INVALID_NAME_CHARS.replace(base, "_").trim().trim('.')
        return if (cleaned.isEmpty()) fallback else cleaned.take(200)
    }
}
