package com.example.network

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import android.util.Log
import com.example.model.WebShareUpload
import com.example.utils.IncomingFiles
import fi.iki.elonen.NanoHTTPD
import java.net.URLEncoder
import java.security.SecureRandom
import java.util.Collections
import java.util.UUID

/**
 * שרת הורדה/העלאה בדפדפן — לחברים בלי האפליקציה (פורט 8080).
 *
 * תיקונים לעומת הגרסה הקודמת:
 *  - נדרש קוד גישה בכתובת (?k=...) שמתחדש בכל הפעלה ומופיע ב-QR. קודם כל מי שבאותה רשת
 *    (למשל Wi-Fi של הישיבה) יכול היה להוריד את הקבצים המשותפים ולהעלות קבצים לטלפון.
 *  - שמות קבצים מוצגים ב-HTML אחרי escaping (שם עם " או < שבר את הדף).
 *  - שני קבצים באותו שם לא דורסים זה את זה (מזהה לכל קובץ).
 *  - שמות בעברית מגיעים נכון לדפדפן (filename* לפי RFC 5987) ועם גודל (פס התקדמות בדפדפן).
 *  - העלאה מוגבלת בגודל ובמקום הפנוי; שם הקובץ מנוקה מנתיבים.
 *  - קבצים שהועלו נכתבים ישר לתיקיית ההורדות, בלי עותק זמני ובלי הגבלת 2GB של הספרייה.
 */
class WebShareServer(
    private val context: Context,
    private val files: IncomingFiles,
    private val transfers: TransferBoard,
    port: Int = 8080,
) : NanoHTTPD(port) {

    private data class Hosted(val uri: Uri, val name: String, val size: Long)

    private val hostedFiles = Collections.synchronizedMap(LinkedHashMap<String, Hosted>())
    var onUploadReceived: ((WebShareUpload) -> Unit)? = null

    /** קוד הגישה — חלק מהכתובת שמוצגת/מקודדת ב-QR. */
    val accessKey: String = randomKey()

    /** הכתובת המלאה להצגה ול-QR. */
    fun urlFor(ip: String): String = "http://$ip:$listeningPort/?k=$accessKey"

    fun setHostedFiles(uris: List<Uri>) {
        hostedFiles.clear()
        for (uri in uris) {
            val (name, size) = metadata(uri)
            hostedFiles[UUID.randomUUID().toString().take(12)] = Hosted(uri, name, size)
        }
    }

    override fun serve(session: IHTTPSession): Response {
        if (session.uri == "/favicon.ico") return newFixedLengthResponse(Response.Status.NOT_FOUND, MIME_PLAINTEXT, "")
        val key = session.parameters["k"]?.firstOrNull() ?: ""
        if (key != accessKey) {
            return newFixedLengthResponse(Response.Status.FORBIDDEN, "text/html; charset=utf-8",
                page("<div class='card'><h2>נדרש קישור מלא</h2><p>בקש מהמשתף לסרוק את הברקוד שבאפליקציה, " +
                    "או להעתיק את הכתובת המלאה.</p></div>"))
        }
        return try {
            when {
                session.method == Method.GET && session.uri.startsWith("/download/") ->
                    serveDownload(session.uri.removePrefix("/download/"))
                session.method == Method.POST && session.uri == "/upload" -> handleUpload(session)
                session.method == Method.GET -> newFixedLengthResponse(Response.Status.OK, "text/html; charset=utf-8", indexHtml())
                else -> newFixedLengthResponse(Response.Status.METHOD_NOT_ALLOWED, MIME_PLAINTEXT, "Method Not Allowed")
            }
        } catch (e: Exception) {
            Log.e(TAG, "Request failed", e)
            newFixedLengthResponse(Response.Status.INTERNAL_ERROR, MIME_PLAINTEXT, "Error")
        }
    }

    private fun serveDownload(id: String): Response {
        val h = hostedFiles[id] ?: return newFixedLengthResponse(Response.Status.NOT_FOUND, MIME_PLAINTEXT, "File not found")
        val input = context.contentResolver.openInputStream(h.uri)
            ?: return newFixedLengthResponse(Response.Status.NOT_FOUND, MIME_PLAINTEXT, "File not found")
        val mime = IncomingFiles.mimeOf(h.name)
        val response = if (h.size >= 0) newFixedLengthResponse(Response.Status.OK, mime, input, h.size)
                       else newChunkedResponse(Response.Status.OK, mime, input)
        val ascii = h.name.filter { it.code in 32..126 && it != '"' && it != '\\' }.ifEmpty { "download" }
        response.addHeader("Content-Disposition",
            "attachment; filename=\"$ascii\"; filename*=UTF-8''${pct(h.name)}")
        return response
    }

    /** הקובץ הוא גוף הבקשה עצמו (POST /upload?name=...), והוא נכתב ליעד תוך כדי הקבלה. */
    private fun handleUpload(session: IHTTPSession): Response {
        val length = session.headers["content-length"]?.toLongOrNull() ?: -1L
        if (length < 0 || length > Protocol.MAX_TRANSFER_BYTES || length + PeerServer.RESERVE_BYTES > files.freeBytes()) {
            return refuse(Response.Status.PAYLOAD_TOO_LARGE)
        }
        val name = Protocol.safeFileName(session.parameters["name"]?.firstOrNull(), "upload_${System.currentTimeMillis()}")
        val transfer = transfers.create(true, name, "הדפדפן (${session.remoteIpAddress})", length, TransferStage.MOVING)
        val saved = try {
            files.save(name, length, session.inputStream) { transfer.advance(it) }
        } catch (e: Exception) {
            Log.w(TAG, "Upload failed", e)
            transfer.finish(false, "ההעלאה נקטעה")
            return refuse(Response.Status.INTERNAL_ERROR)
        }
        transfer.finish(true)
        onUploadReceived?.invoke(WebShareUpload(UUID.randomUUID().toString(), saved.name, saved.uri ?: "", System.currentTimeMillis()))
        return newFixedLengthResponse(Response.Status.OK, MIME_PLAINTEXT, "Success")
    }

    /** הגוף לא נקרא עד הסוף, ולכן אי אפשר להמשיך להשתמש בחיבור. */
    private fun refuse(status: Response.Status): Response =
        newFixedLengthResponse(status, MIME_PLAINTEXT, "Error").apply { addHeader("Connection", "close") }

    private fun metadata(uri: Uri): Pair<String, Long> {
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
        } catch (_: Exception) { }
        return Protocol.safeFileName(name, "file") to size
    }

    // ------------------------- HTML -------------------------
    private fun indexHtml(): String {
        val items = synchronized(hostedFiles) { hostedFiles.entries.toList() }
        val list = if (items.isEmpty()) "<div class='empty'>אין קבצים זמינים להורדה כרגע.</div>"
        else items.joinToString("", "<ul class='files'>", "</ul>") { (id, h) ->
            "<li><a href='/download/$id?k=$accessKey'><span class='n'>${esc(h.name)}</span>" +
                "<span class='s'>${human(h.size)}</span><span class='b'>⬇ הורדה</span></a></li>"
        }
        return page("""
            <div class="card"><h2>📥 הורדת קבצים</h2>$list</div>
            <div class="card"><h2>📤 שליחת קבצים לטלפון</h2>
              <label class="drop" id="drop"><input type="file" id="fi" multiple hidden>
                <div class="big">📁</div><div>לחץ לבחירה או גרור קבצים לכאן</div></label>
              <div id="sel"></div>
              <button id="btn" disabled>שלח קבצים</button>
              <div id="pw" hidden><div class="track"><div id="bar"></div></div><div id="pt">0%</div></div>
              <div id="msg"></div>
            </div>
            <script>
              const K = ${jsString(accessKey)};
              const fi = document.getElementById('fi'), btn = document.getElementById('btn'),
                    sel = document.getElementById('sel'), drop = document.getElementById('drop'),
                    pw = document.getElementById('pw'), bar = document.getElementById('bar'),
                    pt = document.getElementById('pt'), msg = document.getElementById('msg');
              let files = [];
              function setFiles(list) { files = Array.from(list); sel.textContent = files.length ? ('נבחרו ' + files.length + ' קבצים') : ''; btn.disabled = !files.length; }
              fi.onchange = () => setFiles(fi.files);
              ['dragenter','dragover'].forEach(e => drop.addEventListener(e, ev => { ev.preventDefault(); drop.classList.add('on'); }));
              ['dragleave','drop'].forEach(e => drop.addEventListener(e, ev => { ev.preventDefault(); drop.classList.remove('on'); }));
              drop.addEventListener('drop', ev => setFiles(ev.dataTransfer.files));
              btn.onclick = async () => {
                btn.disabled = true; pw.hidden = false; msg.textContent = '';
                const total = files.reduce((a, f) => a + f.size, 0) || 1; let done = 0, ok = 0;
                for (const f of files) {
                  await new Promise(res => {
                    const x = new XMLHttpRequest(); x.open('POST', '/upload?k=' + encodeURIComponent(K) + '&name=' + encodeURIComponent(f.name));
                    x.upload.onprogress = e => { const p = Math.round((done + e.loaded) / total * 100); bar.style.width = p + '%'; pt.textContent = p + '%'; };
                    x.onload = () => { done += f.size; if (x.status === 200) ok++; res(); };
                    x.onerror = () => res(); x.send(f.slice(0, f.size, 'application/octet-stream'));
                  });
                }
                msg.textContent = ok === files.length ? ('✅ נשלחו ' + ok + ' קבצים') : ('⚠️ נשלחו ' + ok + ' מתוך ' + files.length);
                pw.hidden = true; bar.style.width = '0%'; setFiles([]); fi.value = '';
              };
            </script>
        """.trimIndent())
    }

    private fun page(body: String): String = """
        <!DOCTYPE html><html lang="he" dir="rtl"><head><meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1"><title>שיתוף קבצים</title>
        <style>
          *{box-sizing:border-box} body{margin:0;padding:20px;font-family:system-ui,-apple-system,"Segoe UI",Arial,sans-serif;
          background:radial-gradient(circle at top right,#1e293b,#0b1120);color:#f1f5f9;min-height:100vh;display:flex;flex-direction:column;align-items:center;gap:16px}
          .card{width:100%;max-width:620px;background:rgba(30,41,59,.72);border:1px solid rgba(255,255,255,.12);border-radius:18px;padding:22px}
          h2{margin:0 0 14px;font-size:19px;color:#38bdf8}
          .files{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:10px}
          .files a{display:flex;align-items:center;gap:10px;padding:13px 16px;border-radius:12px;background:rgba(255,255,255,.05);
          border:1px solid rgba(255,255,255,.1);color:#f1f5f9;text-decoration:none}
          .n{flex:1;font-weight:700;word-break:break-all}.s{color:#94a3b8;font-size:13px}
          .b{background:linear-gradient(135deg,#38bdf8,#818cf8);padding:7px 13px;border-radius:9px;font-weight:700;white-space:nowrap}
          .empty{color:#94a3b8;text-align:center;padding:18px}
          .drop{display:flex;flex-direction:column;align-items:center;gap:6px;padding:26px;border:2px dashed rgba(129,140,248,.55);
          border-radius:12px;cursor:pointer;text-align:center}.drop.on{background:rgba(56,189,248,.15);border-color:#38bdf8}.big{font-size:30px}
          #sel{color:#a5b4fc;font-size:14px;margin:10px 0;min-height:1em}
          button{width:100%;padding:13px;border:0;border-radius:10px;font-size:16px;font-weight:700;color:#fff;
          background:linear-gradient(135deg,#818cf8,#6366f1)}button:disabled{opacity:.45}
          .track{height:12px;border-radius:99px;background:rgba(255,255,255,.1);overflow:hidden;margin-top:12px}
          #bar{height:100%;width:0;background:linear-gradient(135deg,#38bdf8,#818cf8);transition:width .15s}
          #pt,#msg{text-align:center;color:#a5b4fc;margin-top:8px}
        </style></head><body>$body</body></html>
    """.trimIndent()

    private fun esc(s: String) = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        .replace("\"", "&quot;").replace("'", "&#39;")

    private fun jsString(s: String) = "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"") + "\""

    private fun pct(s: String) = URLEncoder.encode(s, "UTF-8").replace("+", "%20")

    private fun human(bytes: Long): String {
        if (bytes < 0) return ""
        if (bytes < 1024) return "$bytes B"
        val units = "KMGT"
        var v = bytes.toDouble()
        var i = -1
        while (v >= 1024 && i < units.length - 1) { v /= 1024; i++ }
        return String.format(java.util.Locale.US, "%.1f %sB", v, units[i])
    }

    private companion object {
        const val TAG = "WebShareServer"
        fun randomKey(): String {
            val alphabet = "abcdefghijkmnpqrstuvwxyz23456789"
            val r = SecureRandom()
            return (1..10).map { alphabet[r.nextInt(alphabet.length)] }.joinToString("")
        }
    }
}
