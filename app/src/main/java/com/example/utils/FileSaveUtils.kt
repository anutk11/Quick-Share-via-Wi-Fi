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
import android.util.Log
import android.webkit.MimeTypeMap
import androidx.core.content.ContextCompat
import com.example.network.Protocol
import java.io.EOFException
import java.io.File
import java.io.FileOutputStream
import java.io.FilterInputStream
import java.io.InputStream
import java.io.OutputStream
import java.util.zip.ZipInputStream

/**
 * שמירת קבצים שהתקבלו לתיקיית ההורדות: Download/Wi-Fi Share.
 *
 * תיקונים לעומת הגרסה הקודמת:
 *  - העברה שנקטעה באמצע נמחקת ומדווחת ככישלון (קודם נשמר קובץ חלקי והוצג "הצליח").
 *  - סוג הקובץ (MIME) לפי הסיומת — כך תמונות מופיעות בגלריה וקבצים נפתחים באפליקציה הנכונה.
 *  - שם הקובץ מנוקה (בגרסאות אנדרואיד 7–9 שם כמו "../../x" היה נכתב מחוץ לתיקייה).
 *  - לא דורס קובץ קיים באותו שם.
 *  - באנדרואיד 7–9 בלי הרשאת אחסון — שומר בתיקיית ההורדות של האפליקציה במקום להיכשל.
 *  - תמיכה בקבלת תיקייה (zip שמחולץ לתת-תיקייה).
 */
object FileSaveUtils {
    private const val TAG = "FileSaveUtils"
    private const val APP_DIR = "Wi-Fi Share"
    private const val BUFFER = 64 * 1024
    private const val MAX_EXTRACT_BYTES = 100L * 1024 * 1024 * 1024
    private const val MAX_EXTRACT_ENTRIES = 200_000

    data class SavedFile(val displayName: String, val uri: Uri?)

    /** תאימות לקוד הקיים. */
    fun savePublicFile(context: Context, fileName: String, inputStream: InputStream, fileSize: Long = -1L): Boolean =
        saveFile(context, fileName, inputStream, fileSize) != null

    /** שומר קובץ בגודל ידוע. מחזיר null אם נכשל או שההעברה נקטעה. */
    fun saveFile(context: Context, rawName: String, input: InputStream, size: Long, subDir: String = ""): SavedFile? {
        val name = Protocol.safeFileName(rawName, "file_${System.currentTimeMillis()}")
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            saveQ(context, name, subDir) { out -> copyExact(input, out, size) }
        } else {
            saveLegacy(context, name, subDir) { out -> copyExact(input, out, size) }
        }
    }

    /**
     * מקבל תיקייה (zip בגודל size) ומחלץ אותה ל-Download/Wi-Fi Share/<folderName>/...
     * מחזיר את שם התיקייה, או null אם נכשל.
     */
    fun saveFolderFromZip(context: Context, rawFolderName: String, input: InputStream, size: Long): String? {
        val folderName = Protocol.safeFileName(rawFolderName, "folder_${System.currentTimeMillis()}")
        val bounded = BoundedInputStream(input, size)
        var total = 0L
        var count = 0
        return try {
            ZipInputStream(bounded).use { zip ->
                while (true) {
                    val entry = zip.nextEntry ?: break
                    if (++count > MAX_EXTRACT_ENTRIES) throw IllegalStateException("too many entries")
                    if (entry.isDirectory) continue
                    // רכיבי הנתיב מנוקים אחד-אחד: אין "..", אין נתיב מוחלט
                    val parts = entry.name.replace('\\', '/').split('/')
                        .filter { it.isNotEmpty() && it != "." && it != ".." }
                        .map { Protocol.safeFileName(it, "_") }
                        .let { if (it.size > 1 && it[0] == folderName) it.drop(1) else it }
                    if (parts.isEmpty()) continue
                    val sub = (listOf(folderName) + parts.dropLast(1)).joinToString("/")
                    val counting = object : FilterInputStream(zip) {
                        override fun close() { /* לא לסגור את ה-zip */ }
                    }
                    val written = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                        saveQ(context, parts.last(), sub) { out -> total += copyAll(counting, out, MAX_EXTRACT_BYTES - total) }
                    } else {
                        saveLegacy(context, parts.last(), sub) { out -> total += copyAll(counting, out, MAX_EXTRACT_BYTES - total) }
                    }
                    if (written == null) throw IllegalStateException("failed to save ${entry.name}")
                }
            }
            bounded.drain()
            if (bounded.remaining > 0) throw EOFException("folder transfer cut off")
            folderName
        } catch (e: Exception) {
            Log.e(TAG, "Failed to receive folder", e)
            null
        }
    }

    // ------------------------- כתיבה -------------------------
    private fun saveQ(context: Context, name: String, subDir: String, write: (OutputStream) -> Unit): SavedFile? {
        val resolver = context.contentResolver
        val relative = listOf(Environment.DIRECTORY_DOWNLOADS, APP_DIR, subDir).filter { it.isNotEmpty() }.joinToString("/")
        val values = ContentValues().apply {
            put(MediaStore.MediaColumns.DISPLAY_NAME, name)
            put(MediaStore.MediaColumns.MIME_TYPE, mimeOf(name))
            put(MediaStore.MediaColumns.RELATIVE_PATH, relative)
            put(MediaStore.MediaColumns.IS_PENDING, 1)
        }
        val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values) ?: return null
        return try {
            resolver.openOutputStream(uri)?.use { write(it) } ?: throw IllegalStateException("no output stream")
            values.clear()
            values.put(MediaStore.MediaColumns.IS_PENDING, 0)
            resolver.update(uri, values, null, null)
            // MediaStore עשוי לשנות את השם אם קיים קובץ זהה — מחזירים את השם בפועל
            val finalName = resolver.query(uri, arrayOf(MediaStore.MediaColumns.DISPLAY_NAME), null, null, null)
                ?.use { c -> if (c.moveToFirst()) c.getString(0) else null } ?: name
            SavedFile(finalName, uri)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to save $name", e)
            resolver.delete(uri, null, null)  // לא משאירים קובץ חלקי
            null
        }
    }

    private fun saveLegacy(context: Context, name: String, subDir: String, write: (OutputStream) -> Unit): SavedFile? {
        val canWritePublic = ContextCompat.checkSelfPermission(context, Manifest.permission.WRITE_EXTERNAL_STORAGE) ==
            PackageManager.PERMISSION_GRANTED
        val base = if (canWritePublic) {
            File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), APP_DIR)
        } else {
            File(context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS) ?: context.filesDir, APP_DIR)
        }
        val dir = if (subDir.isEmpty()) base else File(base, subDir)
        if (!dir.exists() && !dir.mkdirs()) return null
        val target = uniqueFile(dir, name)
        // הגנה נוספת: היעד חייב להישאר בתוך תיקיית האפליקציה
        if (!target.canonicalPath.startsWith(base.canonicalPath + File.separator)) return null
        return try {
            FileOutputStream(target).use { write(it) }
            MediaScannerConnection.scanFile(context, arrayOf(target.absolutePath), null, null)
            SavedFile(target.name, Uri.fromFile(target))
        } catch (e: Exception) {
            Log.e(TAG, "Failed to save legacy file", e)
            target.delete()
            null
        }
    }

    private fun uniqueFile(dir: File, name: String): File {
        var f = File(dir, name)
        if (!f.exists()) return f
        val dot = name.lastIndexOf('.')
        val base = if (dot > 0) name.substring(0, dot) else name
        val ext = if (dot > 0) name.substring(dot) else ""
        var i = 1
        while (f.exists()) f = File(dir, "$base ($i)$ext").also { i++ }
        return f
    }

    // ------------------------- העתקה -------------------------
    /** מעתיק בדיוק size בתים; זורק EOFException אם הזרם נגמר לפני כן. */
    private fun copyExact(input: InputStream, out: OutputStream, size: Long) {
        val buf = ByteArray(BUFFER)
        var left = size
        while (left > 0) {
            val n = input.read(buf, 0, minOf(buf.size.toLong(), left).toInt())
            if (n < 0) throw EOFException("transfer cut off: ${size - left}/$size bytes")
            out.write(buf, 0, n)
            left -= n
        }
        out.flush()
    }

    private fun copyAll(input: InputStream, out: OutputStream, limit: Long): Long {
        val buf = ByteArray(BUFFER)
        var total = 0L
        while (true) {
            val n = input.read(buf)
            if (n < 0) break
            total += n
            if (total > limit) throw IllegalStateException("archive too large")
            out.write(buf, 0, n)
        }
        out.flush()
        return total
    }

    fun mimeOf(name: String): String {
        val ext = name.substringAfterLast('.', "").lowercase()
        return MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext) ?: "application/octet-stream"
    }

    /** זרם שקורא לכל היותר size בתים (כדי לא לקרוא מעבר לגוף ההודעה ב-socket). */
    private class BoundedInputStream(input: InputStream, size: Long) : FilterInputStream(input) {
        var remaining = size
            private set

        override fun read(): Int {
            if (remaining <= 0) return -1
            val b = super.read()
            if (b >= 0) remaining--
            return b
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (remaining <= 0) return -1
            val n = super.read(b, off, minOf(len.toLong(), remaining).toInt())
            if (n > 0) remaining -= n
            return n
        }

        override fun close() { /* ה-socket נסגר בנפרד */ }

        fun drain() {
            val buf = ByteArray(BUFFER)
            while (remaining > 0 && read(buf, 0, buf.size) >= 0) { /* צורכים את השארית */ }
        }
    }
}
