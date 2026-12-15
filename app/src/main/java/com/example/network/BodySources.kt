package com.example.network

import java.io.IOException
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Calendar
import java.util.zip.CRC32

class SourceChanged(message: String) : IOException(message)

/** תוכן לשליחה, בגודל מדויק שידוע מראש. fid: מזהה תוכן להמשך העברה (null = אי אפשר להמשיך). */
interface BodySource {
    val size: Long
    val fid: String?
    val skipped: List<String> get() = emptyList()
    /** כותב את התוכן החל מ-skip. */
    fun copyTo(skip: Long, sink: (ByteArray, Int, Int) -> Unit)
}

class StreamSource(override val size: Long, override val fid: String?, private val open: () -> InputStream?) : BodySource {
    override fun copyTo(skip: Long, sink: (ByteArray, Int, Int) -> Unit) {
        (open() ?: throw SourceChanged("cannot open")).use { input ->
            skipFully(input, skip)
            copyExact(input, size - skip, sink)
        }
    }
}

private fun skipFully(input: InputStream, count: Long) {
    var left = count
    val trash = ByteArray(64 * 1024)
    while (left > 0) {
        val jumped = input.skip(left)
        if (jumped > 0) { left -= jumped; continue }
        val n = input.read(trash, 0, minOf(trash.size.toLong(), left).toInt())
        if (n < 0) throw SourceChanged("shorter than before")
        left -= n
    }
}

private fun copyExact(input: InputStream, size: Long, sink: (ByteArray, Int, Int) -> Unit) {
    val buf = ByteArray(Protocol.CHUNK)
    var left = size
    while (left > 0) {
        val n = input.read(buf, 0, minOf(buf.size.toLong(), left).toInt())
        if (n < 0) throw SourceChanged("shorter than declared")
        sink(buf, 0, n)
        left -= n
    }
}

/**
 * תיקייה כ-ZIP שנוצר תוך כדי השליחה (זהה ל-FolderSource ב-desktop/sources.py): בלי קובץ זמני,
 * בלי המתנה ובלי מקום נוסף בטלפון. הנתונים ב-DEFLATE ללא כיווץ, ולכן הגודל הסופי ידוע מראש.
 */
class FolderZip(entries: List<Entry>, override val skipped: List<String> = emptyList()) : BodySource {
    /** name: נתיב יחסי עם '/', ותיקייה ריקה מסתיימת ב-'/'. */
    class Entry(val name: String, val size: Long, val modified: Long, val open: (() -> InputStream?)?)

    private class Part(val e: Entry) {
        val name = e.name.toByteArray(Charsets.UTF_8)
        val isDir = e.open == null
        val packed = if (isDir) 2L else e.size + 5 * maxOf(1L, (e.size + BLOCK - 1) / BLOCK)
        val big = packed > MAX32
        val time = dosTime(e.modified)
        var crc = 0L
        var offset = 0L
    }

    private val parts = entries.map { Part(it) }
    private val directoryOffset: Long
    override val size: Long
    override val fid: String

    init {
        var pos = 0L
        for (p in parts) {
            p.offset = pos
            pos += localHeader(p).size + p.packed + descriptor(p).size
        }
        directoryOffset = pos
        size = pos + directory().size
        fid = Protocol.sha256Hex((listOf("$size") + entries.map { "${it.name}|${it.size}|${it.modified}" })
            .joinToString("\u0000").toByteArray())
    }

    override fun copyTo(skip: Long, sink: (ByteArray, Int, Int) -> Unit) {
        // גם בהמשך העברה הכול נקרא מההתחלה (צריך את ה-CRC), אבל מה שכבר הגיע לא נשלח שוב
        var left = skip
        val out = { b: ByteArray, off: Int, len: Int ->
            val drop = minOf(left, len.toLong()).toInt()
            left -= drop
            if (drop < len) sink(b, off + drop, len - drop)
        }
        fun put(b: ByteArray) = out(b, 0, b.size)
        for (p in parts) {
            put(localHeader(p))
            if (p.isDir) put(byteArrayOf(3, 0)) else packFile(p, out)
            put(descriptor(p))
        }
        put(directory())
    }

    private fun packFile(p: Part, out: (ByteArray, Int, Int) -> Unit) {
        if (p.e.size == 0L) { out(byteArrayOf(1, 0, 0, -1, -1), 0, 5); return }
        val crc = CRC32()
        val buf = ByteArray(5 + BLOCK)
        (p.e.open!!() ?: throw SourceChanged(p.e.name)).use { input ->
            var left = p.e.size
            while (left > 0) {
                val want = minOf(BLOCK.toLong(), left).toInt()
                var got = 0
                while (got < want) {
                    val n = input.read(buf, 5 + got, want - got)
                    if (n < 0) throw SourceChanged(p.e.name)
                    got += n
                }
                left -= want
                crc.update(buf, 5, want)
                buf[0] = if (left == 0L) 1 else 0
                buf[1] = want.toByte(); buf[2] = (want shr 8).toByte()
                buf[3] = want.inv().toByte(); buf[4] = (want.inv() shr 8).toByte()
                out(buf, 0, 5 + want)
            }
        }
        p.crc = crc.value
    }

    private fun localHeader(p: Part): ByteArray = bytes(64 + p.name.size) {
        int(0x04034b50); short(if (p.big) 45 else 20); short(FLAGS); short(8); int(p.time); int(0)
        val sizes = if (p.big) MAX32 else 0L
        int(sizes); int(sizes); short(p.name.size); short(if (p.big) 20 else 0); put(p.name)
        if (p.big) { short(1); short(16); putLong(0); putLong(0) }
    }

    private fun descriptor(p: Part): ByteArray = bytes(24) {
        int(0x08074b50); int(p.crc)
        if (p.big) { putLong(p.packed); putLong(p.e.size) } else { int(p.packed); int(p.e.size) }
    }

    private fun directory(): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        for (p in parts) out.write(bytes(80 + p.name.size) {
            val wide = listOf(p.e.size, p.packed, p.offset).filter { it >= MAX32 }
            int(0x02014b50); repeat(2) { short(if (wide.isEmpty()) 20 else 45) }
            short(FLAGS); short(8); int(p.time); int(p.crc)
            int(minOf(p.packed, MAX32)); int(minOf(p.e.size, MAX32))
            short(p.name.size); short(if (wide.isEmpty()) 0 else 4 + wide.size * 8); short(0); short(0); short(0)
            int(if (p.isDir) 0x10 else 0); int(minOf(p.offset, MAX32)); put(p.name)
            if (wide.isNotEmpty()) { short(1); short(wide.size * 8); wide.forEach { putLong(it) } }
        })
        val count = parts.size.toLong()
        val length = out.size().toLong()
        out.write(bytes(100) {
            if (count >= 0xFFFF || length >= MAX32 || directoryOffset >= MAX32) {
                int(0x06064b50); putLong(44); short(45); short(45); int(0); int(0)
                putLong(count); putLong(count); putLong(length); putLong(directoryOffset)
                int(0x07064b50); int(0); putLong(directoryOffset + length); int(1)
            }
            int(0x06054b50); short(0); short(0)
            repeat(2) { short(minOf(count, 0xFFFFL).toInt()) }
            int(minOf(length, MAX32)); int(minOf(directoryOffset, MAX32)); short(0)
        })
        return out.toByteArray()
    }

    private companion object {
        const val BLOCK = 65535
        const val MAX32 = 0xFFFFFFFFL
        const val FLAGS = 0x0808

        fun bytes(capacity: Int, fill: ByteBuffer.() -> Unit): ByteArray {
            val b = ByteBuffer.allocate(capacity).order(ByteOrder.LITTLE_ENDIAN)
            b.fill()
            return b.array().copyOf(b.position())
        }

        fun ByteBuffer.short(v: Int) { putShort(v.toShort()) }
        fun ByteBuffer.int(v: Int) { putInt(v) }
        fun ByteBuffer.int(v: Long) { putInt(v.toInt()) }

        /** ZIP תומך רק בשנים 1980–2107; תאריך אחר לא צריך להפיל את השליחה. */
        fun dosTime(ms: Long): Int {
            val c = Calendar.getInstance().apply { timeInMillis = ms }
            val year = c.get(Calendar.YEAR)
            if (year !in 1980..2107) return 0x21 shl 16
            return ((year - 1980) shl 25) or ((c.get(Calendar.MONTH) + 1) shl 21) or (c.get(Calendar.DAY_OF_MONTH) shl 16) or
                (c.get(Calendar.HOUR_OF_DAY) shl 11) or (c.get(Calendar.MINUTE) shl 5) or (c.get(Calendar.SECOND) / 2)
        }
    }
}
