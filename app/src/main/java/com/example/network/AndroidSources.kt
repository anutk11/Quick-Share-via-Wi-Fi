package com.example.network

import android.content.Context
import android.net.Uri
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import java.io.File
import java.io.IOException
import java.security.MessageDigest

/** הופך קבצים ותיקיות שנבחרו בטלפון (content://) למקורות שליחה בגודל ידוע. */
class AndroidSources(private val context: Context) {
    private val resolver = context.contentResolver

    class Picked(val name: String, val source: BodySource, val cleanup: () -> Unit = {})

    /** null אם אי אפשר לקרוא את הקובץ. */
    fun file(uri: Uri): Picked? = try {
        val (name, declared) = nameAndSize(uri)
        val size = measure(uri).takeIf { it >= 0 } ?: declared
        if (size >= 0) {
            Picked(name, StreamSource(size, fileId(uri, name, size)) { resolver.openInputStream(uri) })
        } else {
            // ספק תוכן שלא יודע את הגודל (ענן): מורידים קודם לקובץ זמני
            val temp = File.createTempFile("send", null, context.cacheDir)
            try {
                (resolver.openInputStream(uri) ?: throw IOException("cannot open")).use { i -> temp.outputStream().use { i.copyTo(it, Protocol.CHUNK) } }
            } catch (e: Exception) {
                temp.delete()
                throw e
            }
            Picked(name, StreamSource(temp.length(), Protocol.sha256Hex("$name|${temp.length()}|$uri".toByteArray())) { temp.inputStream() }) { temp.delete() }
        }
    } catch (_: Exception) {
        null
    }

    fun folder(treeUri: Uri, check: () -> Unit): Picked {
        val rootId = DocumentsContract.getTreeDocumentId(treeUri)
        val name = Protocol.safeFileName(rootId.substringAfterLast(':').substringAfterLast('/'), "תיקייה")
        val entries = mutableListOf<FolderZip.Entry>()
        val skipped = mutableListOf<String>()
        scan(treeUri, rootId, "$name/", entries, skipped, check)
        return Picked(name, FolderZip(entries, skipped))
    }

    private fun scan(tree: Uri, docId: String, prefix: String, out: MutableList<FolderZip.Entry>, skipped: MutableList<String>, check: () -> Unit) {
        val before = out.size
        val columns = arrayOf(DocumentsContract.Document.COLUMN_DOCUMENT_ID, DocumentsContract.Document.COLUMN_DISPLAY_NAME,
            DocumentsContract.Document.COLUMN_MIME_TYPE, DocumentsContract.Document.COLUMN_LAST_MODIFIED)
        val cursor = resolver.query(DocumentsContract.buildChildDocumentsUriUsingTree(tree, docId), columns, null, null, null)
            ?: throw IOException("cannot list folder")
        cursor.use { c ->
            while (c.moveToNext()) {
                check()
                val id = c.getString(0)
                val name = Protocol.safeFileName(c.getString(1), "file")
                if (c.getString(2) == DocumentsContract.Document.MIME_TYPE_DIR) {
                    scan(tree, id, "$prefix$name/", out, skipped, check)
                    continue
                }
                val uri = DocumentsContract.buildDocumentUriUsingTree(tree, id)
                val size = measure(uri)
                if (size < 0) { skipped.add(name); continue }
                out.add(FolderZip.Entry(prefix + name, size, c.getLong(3)) { resolver.openInputStream(uri) })
            }
        }
        if (out.size == before) out.add(FolderZip.Entry(prefix, 0, 0, null))
    }

    private fun nameAndSize(uri: Uri): Pair<String, Long> {
        var name: String? = null
        var size = -1L
        runCatching {
            resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use { c ->
                if (c.moveToFirst()) {
                    name = c.getString(0)
                    if (!c.isNull(1)) size = c.getLong(1)
                }
            }
        }
        return Protocol.safeFileName(name ?: uri.lastPathSegment, "file_${System.currentTimeMillis()}") to size
    }

    private fun measure(uri: Uri): Long = runCatching {
        resolver.openAssetFileDescriptor(uri, "r")?.use { it.length } ?: -1L
    }.getOrDefault(-1L)

    /** לא לכל ספק יש תאריך שינוי, ולכן גם תחילת התוכן נכנסת למזהה. */
    private fun fileId(uri: Uri, name: String, size: Long): String {
        val digest = MessageDigest.getInstance("SHA-256")
        digest.update("$name|$size|".toByteArray())
        resolver.openInputStream(uri)?.use { input ->
            val head = ByteArray(64 * 1024)
            var off = 0
            while (off < head.size) { val n = input.read(head, off, head.size - off); if (n < 0) break; off += n }
            digest.update(head, 0, off)
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }
}
