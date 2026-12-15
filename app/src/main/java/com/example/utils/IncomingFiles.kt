package com.example.utils

import android.Manifest
import android.content.ContentValues
import android.content.Context
import android.content.pm.PackageManager
import android.media.MediaScannerConnection
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import android.webkit.MimeTypeMap
import androidx.annotation.RequiresApi
import androidx.core.content.ContextCompat
import com.example.network.IncomingStore
import com.example.network.IncomingStore.Saved
import com.example.network.Protocol
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.util.zip.ZipInputStream

/**
 * שמירת מה שמתקבל ל-Download/Wi-Fi Share.
 *
 * קובץ נכתב ישר ליעד הסופי כפריט "ממתין" (IS_PENDING) שלא נראה לאפליקציות אחרות עד שהושלם,
 * ולכן המשך העברה לא דורש עותק נוסף. תיקייה מגיעה כ-ZIP, ומחולצת רק אחרי שהגיעה במלואה.
 */
class IncomingFiles(private val context: Context) : IncomingStore {
    private val resolver = context.contentResolver
    private val partials = context.getSharedPreferences("partial_transfers", Context.MODE_PRIVATE)
    private val work = File(context.getExternalFilesDir(null) ?: context.filesDir, "partial").apply { mkdirs() }

    init { removeAbandoned() }

    override fun freeBytes(): Long = work.usableSpace.takeIf { it > 0 } ?: Long.MAX_VALUE

    override fun begin(name: String, folder: Boolean, size: Long, key: String?): IncomingStore.Incoming = when {
        folder -> FileIncoming(File(work, key ?: "tmp-${Protocol.newNonce()}"), size, key) { zip -> extract(zip, name) }
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q -> MediaIncoming(name, size, key)
        else -> FileIncoming(File(work, key ?: "tmp-${Protocol.newNonce()}"), size, key) { part -> moveLegacy(part, name) }
    }

    // ------------------------- אנדרואיד 10+ : ישר לתיקיית ההורדות -------------------------
    @RequiresApi(Build.VERSION_CODES.Q)
    private inner class MediaIncoming(name: String, size: Long, private val key: String?) : IncomingStore.Incoming {
        private val uri: Uri
        override val done: Long
        override val output: OutputStream

        init {
            val previous = key?.let { partials.getString(it, null) }?.substringAfter('|')?.let { Uri.parse(it) }
            val arrived = previous?.let { lengthOf(it) } ?: -1
            if (previous != null && arrived in 0..size) {
                uri = previous
                done = arrived
            } else {
                previous?.let { deleteQuietly(it) }
                uri = insertPending(name, "")
                done = 0
            }
            output = resolver.openOutputStream(uri, if (done > 0) "wa" else "w") ?: throw IOException("no output stream")
            key?.let { partials.edit().putString(it, "${System.currentTimeMillis()}|$uri").apply() }
        }

        override fun commit(): Saved {
            val saved = publish(uri)
            key?.let { partials.edit().remove(it).apply() }
            return saved
        }

        override fun suspend(): Boolean {
            runCatching { output.close() }
            if (key == null) deleteQuietly(uri)
            return key != null
        }

        override fun discard() {
            runCatching { output.close() }
            deleteQuietly(uri)
            key?.let { partials.edit().remove(it).apply() }
        }
    }

    private fun lengthOf(uri: Uri): Long = runCatching {
        resolver.openFileDescriptor(uri, "r")?.use { it.statSize } ?: -1L
    }.getOrDefault(-1L)

    @RequiresApi(Build.VERSION_CODES.Q)
    private fun insertPending(name: String, subDir: String): Uri {
        val values = ContentValues().apply {
            put(MediaStore.MediaColumns.DISPLAY_NAME, name)
            put(MediaStore.MediaColumns.MIME_TYPE, mimeOf(name))
            put(MediaStore.MediaColumns.RELATIVE_PATH, relativePath(subDir))
            put(MediaStore.MediaColumns.IS_PENDING, 1)
        }
        return resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values) ?: throw IOException("insert failed")
    }

    @RequiresApi(Build.VERSION_CODES.Q)
    private fun publish(uri: Uri): Saved {
        resolver.update(uri, ContentValues().apply { put(MediaStore.MediaColumns.IS_PENDING, 0) }, null, null)
        // MediaStore משנה את השם אם כבר קיים קובץ כזה; מחזירים את השם בפועל
        val name = resolver.query(uri, arrayOf(MediaStore.MediaColumns.DISPLAY_NAME), null, null, null)
            ?.use { c -> if (c.moveToFirst()) c.getString(0) else null } ?: throw IOException("file disappeared")
        return Saved(name, uri.toString())
    }

    private fun deleteQuietly(uri: Uri) { runCatching { resolver.delete(uri, null, null) } }

    private fun relativePath(subDir: String) =
        listOf(Environment.DIRECTORY_DOWNLOADS, APP_DIR, subDir).filter { it.isNotEmpty() }.joinToString("/") + "/"

    // ------------------------- קובץ עבודה פרטי (תיקיות, ואנדרואיד 7–9) -------------------------
    private class FileIncoming(private val part: File, size: Long, private val key: String?,
                               private val finish: (File) -> Saved) : IncomingStore.Incoming {
        init { if (part.length() > size) part.delete() }
        override val done: Long = part.length()
        override val output: OutputStream = FileOutputStream(part, true)

        override fun commit(): Saved = try { finish(part) } finally { part.delete() }
        override fun suspend(): Boolean {
            runCatching { output.close() }
            if (key == null) part.delete()
            return key != null
        }
        override fun discard() { runCatching { output.close() }; part.delete() }
    }

    private fun moveLegacy(part: File, name: String): Saved {
        val target = uniqueFile(legacyDir(""), name)
        if (!part.renameTo(target)) {
            try { part.copyTo(target) } catch (e: IOException) { target.delete(); throw e }
        }
        MediaScannerConnection.scanFile(context, arrayOf(target.absolutePath), null, null)
        return Saved(target.name, Uri.fromFile(target).toString())
    }

    /** מחלץ לתיקייה חדשה (לא מתערבב עם תיקייה קיימת באותו שם). אם נכשל באמצע, לא נשאר כלום. */
    private fun extract(zip: File, name: String): Saved {
        val folder = uniqueFolder(name)
        val written = mutableListOf<() -> Unit>()
        var total = 0L
        var count = 0
        try {
            ZipInputStream(zip.inputStream().buffered(Protocol.CHUNK)).use { z ->
                while (true) {
                    val entry = z.nextEntry ?: break
                    if (++count > MAX_ENTRIES) throw IOException("too many entries")
                    if (entry.isDirectory) continue
                    // רכיבי הנתיב מנוקים אחד אחד: אין ".." ואין נתיב מוחלט
                    val parts = entry.name.replace('\\', '/').split('/').filter { it.isNotEmpty() && it != "." && it != ".." }
                        .map { Protocol.safeFileName(it, "_") }.let { if (it.size > 1 && it[0] == name) it.drop(1) else it }
                    if (parts.isEmpty()) continue
                    val sub = (listOf(folder) + parts.dropLast(1)).joinToString("/")
                    total += writeInto(sub, parts.last(), z, Protocol.MAX_TRANSFER_BYTES - total) { written.add(it) }
                }
            }
        } catch (e: Exception) {
            written.forEach { undo -> runCatching(undo) }
            throw e
        }
        return Saved(folder, null)
    }

    private fun writeInto(subDir: String, name: String, input: InputStream, limit: Long, onCreated: (() -> Unit) -> Unit): Long {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val uri = insertPending(name, subDir)
            onCreated { deleteQuietly(uri) }
            val n = (resolver.openOutputStream(uri) ?: throw IOException("no output stream")).use { copy(input, it, limit) }
            publish(uri)
            return n
        }
        val target = uniqueFile(legacyDir(subDir), name)
        onCreated { target.delete() }
        val n = FileOutputStream(target).use { copy(input, it, limit) }
        MediaScannerConnection.scanFile(context, arrayOf(target.absolutePath), null, null)
        return n
    }

    private fun copy(input: InputStream, out: OutputStream, limit: Long): Long {
        val buf = ByteArray(Protocol.CHUNK)
        var total = 0L
        while (true) {
            val n = input.read(buf)
            if (n < 0) return total
            total += n
            if (total > limit) throw IOException("archive too large")
            out.write(buf, 0, n)
        }
    }

    private fun uniqueFolder(name: String): String {
        var candidate = name
        var i = 1
        while (folderExists(candidate)) candidate = "$name (${i++})"
        return candidate
    }

    private fun folderExists(name: String): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return File(legacyRoot(), name).exists()
        val path = relativePath(name)
        val escaped = path.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        return resolver.query(MediaStore.Downloads.EXTERNAL_CONTENT_URI, arrayOf(MediaStore.MediaColumns._ID),
            "${MediaStore.MediaColumns.RELATIVE_PATH} LIKE ? ESCAPE '\\'", arrayOf("$escaped%"), null)?.use { it.count > 0 } ?: false
    }

    /** תיקיית ההורדות הציבורית; בלי הרשאה (או אם היא לא נגישה כרגע) תיקיית ההורדות של האפליקציה. */
    private fun legacyRoot(): File {
        val allowed = ContextCompat.checkSelfPermission(context, Manifest.permission.WRITE_EXTERNAL_STORAGE) == PackageManager.PERMISSION_GRANTED
        if (allowed) {
            @Suppress("DEPRECATION")
            val dir = File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), APP_DIR)
            if ((dir.isDirectory || dir.mkdirs()) && dir.canWrite()) return dir
        }
        return File(context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS) ?: context.filesDir, APP_DIR)
    }

    private fun legacyDir(subDir: String): File {
        val dir = if (subDir.isEmpty()) legacyRoot() else File(legacyRoot(), subDir)
        if (!dir.isDirectory && !dir.mkdirs()) throw IOException("cannot create $dir")
        return dir
    }

    private fun uniqueFile(dir: File, name: String): File {
        var f = File(dir, name)
        val dot = name.lastIndexOf('.')
        val base = if (dot > 0) name.substring(0, dot) else name
        val ext = if (dot > 0) name.substring(dot) else ""
        var i = 1
        while (f.exists()) f = File(dir, "$base (${i++})$ext")
        return f
    }

    // ------------------------- שונות -------------------------
    /** קובץ שלם בגודל ידוע מזרם כלשהו (העלאה מהדפדפן). */
    fun save(name: String, size: Long, input: InputStream, onBytes: (Int) -> Unit): Saved {
        val incoming = begin(name, false, size, null)
        try {
            val buf = ByteArray(Protocol.CHUNK)
            var left = size
            while (left > 0) {
                val n = input.read(buf, 0, minOf(buf.size.toLong(), left).toInt())
                if (n < 0) throw IOException("cut off")
                incoming.output.write(buf, 0, n)
                left -= n
                onBytes(n)
            }
            incoming.output.close()
            return incoming.commit()
        } catch (e: Exception) {
            incoming.discard()
            throw e
        }
    }

    fun delete(uri: String) {
        val u = Uri.parse(uri)
        if (u.scheme == "file") File(u.path ?: return).delete() else deleteQuietly(u)
    }

    /** העברות שנקטעו ואיש לא חזר אליהן יממה: מפנים את המקום. */
    private fun removeAbandoned() {
        val limit = System.currentTimeMillis() - KEEP_MS
        work.listFiles()?.filter { it.name.startsWith("tmp-") || it.lastModified() < limit }?.forEach { it.delete() }
        for ((key, value) in partials.all) {
            val (time, uri) = (value as? String)?.split('|', limit = 2)?.takeIf { it.size == 2 } ?: continue
            if ((time.toLongOrNull() ?: 0) < limit) {
                deleteQuietly(Uri.parse(uri))
                partials.edit().remove(key).apply()
            }
        }
    }

    companion object {
        const val APP_DIR = "Wi-Fi Share"
        private const val MAX_ENTRIES = 200_000
        private const val KEEP_MS = 24 * 3600 * 1000L

        fun mimeOf(name: String): String =
            MimeTypeMap.getSingleton().getMimeTypeFromExtension(name.substringAfterLast('.', "").lowercase()) ?: "application/octet-stream"
    }
}
