package com.example.ui

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.net.Uri
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.FileProvider
import com.example.model.ReceiveProgress
import com.example.model.TransferProgress
import com.example.model.TransferState
import com.example.viewmodel.isActive
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.MultiFormatWriter
import com.journeyapps.barcodescanner.BarcodeEncoder
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

fun humanSize(bytes: Long): String {
    if (bytes < 1024) return "$bytes B"
    val units = "KMGT"
    var v = bytes.toDouble()
    var i = -1
    while (v >= 1024 && i < units.length - 1) { v /= 1024; i++ }
    return String.format(Locale.US, "%.1f %sB", v, units[i])
}

fun timeText(ts: Long): String {
    val now = System.currentTimeMillis()
    val sameDay = SimpleDateFormat("yyyyMMdd", Locale.US).let { it.format(Date(ts)) == it.format(Date(now)) }
    return SimpleDateFormat(if (sameDay) "HH:mm" else "dd/MM HH:mm", Locale.US).format(Date(ts))
}

/** QR ב-UTF-8 (שמות בעברית נשארים תקינים בסריקה במחשב). */
fun qrBitmap(text: String, size: Int = 600): Bitmap? = try {
    val matrix = MultiFormatWriter().encode(text, BarcodeFormat.QR_CODE, size, size,
        mapOf(EncodeHintType.CHARACTER_SET to "UTF-8", EncodeHintType.MARGIN to 1))
    BarcodeEncoder().createBitmap(matrix)
} catch (e: Exception) {
    null
}

@Composable
fun QrImage(text: String, modifier: Modifier = Modifier) {
    val bmp = remember(text) { qrBitmap(text) }
    if (bmp != null) {
        Box(modifier.clip(RoundedCornerShape(16.dp)).background(androidx.compose.ui.graphics.Color.White).padding(10.dp)) {
            Image(bmp.asImageBitmap(), contentDescription = "קוד QR", modifier = Modifier.size(220.dp))
        }
    } else {
        Text("לא ניתן ליצור קוד QR", color = MaterialTheme.colorScheme.error)
    }
}

/** פותח קובץ שהתקבל באפליקציה המתאימה. */
fun openUri(context: Context, uriString: String?, mime: String? = null) {
    if (uriString.isNullOrEmpty()) return
    try {
        var uri = Uri.parse(uriString)
        if (uri.scheme == "file") {
            uri = FileProvider.getUriForFile(context, context.packageName + ".files", File(uri.path ?: return))
        }
        val type = mime ?: context.contentResolver.getType(uri)
            ?: com.example.utils.FileSaveUtils.mimeOf(uri.lastPathSegment ?: "")
        context.startActivity(Intent(Intent.ACTION_VIEW).setDataAndType(uri, type)
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK))
    } catch (e: ActivityNotFoundException) {
        android.widget.Toast.makeText(context, "אין אפליקציה שיכולה לפתוח את הקובץ", android.widget.Toast.LENGTH_SHORT).show()
    } catch (e: Exception) {
        openDownloads(context)
    }
}

fun openDownloads(context: Context) {
    try {
        context.startActivity(Intent(android.app.DownloadManager.ACTION_VIEW_DOWNLOADS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    } catch (_: Exception) { }
}

@Composable
fun SectionCard(modifier: Modifier = Modifier, content: @Composable () -> Unit) {
    Card(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
    ) {
        Column(Modifier.padding(16.dp)) { content() }
    }
}

/** פס התקדמות קבוע בתחתית — שליחה וקבלה. */
@Composable
fun TransferBar(progress: TransferProgress, receive: ReceiveProgress?, onDismiss: () -> Unit) {
    val showSend = progress.state != TransferState.IDLE
    if (!showSend && receive == null) return
    SectionCard(Modifier.padding(horizontal = 12.dp, vertical = 6.dp)) {
        if (receive != null) {
            val f = if (receive.total > 0) receive.done.toFloat() / receive.total else 0f
            Text("⬇️ מקבל: ${receive.name}", fontWeight = FontWeight.Bold, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Spacer(Modifier.height(6.dp))
            LinearProgressIndicator(progress = { f }, modifier = Modifier.fillMaxWidth())
            Text("${(f * 100).toInt()}% · ${humanSize(receive.done)} / ${humanSize(receive.total)}",
                fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        if (showSend) {
            if (receive != null) Spacer(Modifier.height(10.dp))
            val title = when (progress.state) {
                TransferState.CONNECTING -> "מתחבר ל-${progress.targetName}..."
                TransferState.SENDING -> "⬆️ שולח ל-${progress.targetName}"
                TransferState.SUCCESS -> "✅ נשלח ל-${progress.targetName}"
                TransferState.FAILED -> "❌ השליחה נכשלה"
                TransferState.IDLE -> ""
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(title, fontWeight = FontWeight.Bold)
                    Text(progress.filenameOrTitle, maxLines = 1, overflow = TextOverflow.Ellipsis, fontSize = 13.sp)
                }
                if (!progress.isActive()) TextButton(onClick = onDismiss) { Text("סגור") }
            }
            if (progress.state == TransferState.FAILED && progress.errorMessage != null) {
                Text(progress.errorMessage, color = MaterialTheme.colorScheme.error, fontSize = 13.sp)
            }
            if (progress.isActive() && progress.totalBytes > 0) {
                val f = progress.bytesTransferred.toFloat() / progress.totalBytes
                Spacer(Modifier.height(6.dp))
                LinearProgressIndicator(progress = { f }, modifier = Modifier.fillMaxWidth())
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    Text("${(f * 100).toInt()}% · ${humanSize(progress.bytesTransferred)} / ${humanSize(progress.totalBytes)}",
                        fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    if (progress.speedBytesPerSec > 0) {
                        val left = (progress.totalBytes - progress.bytesTransferred) / progress.speedBytesPerSec
                        Text("${humanSize(progress.speedBytesPerSec)}/s · עוד ${left}s", fontSize = 12.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            } else if (progress.isActive()) {
                Spacer(Modifier.height(6.dp))
                LinearProgressIndicator(Modifier.fillMaxWidth())
            }
        }
    }
}

@Composable
fun Pill(text: String, color: androidx.compose.ui.graphics.Color) {
    Box(Modifier.clip(RoundedCornerShape(50)).background(color.copy(alpha = 0.18f)).padding(horizontal = 10.dp, vertical = 4.dp)) {
        Text(text, color = color, fontSize = 12.sp, fontWeight = FontWeight.Bold)
    }
}

@Composable
fun Gap(w: Int = 8) = Spacer(Modifier.width(w.dp))
