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
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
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
import com.example.model.ReceiveQuestion
import com.example.network.TransferItem
import com.example.network.TransferStage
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

/** בידוד כיווניות: בלעדיו המספר והיחידה (או שם באנגלית) מתהפכים בתוך משפט בעברית. */
fun ltr(text: String) = "\u2066$text\u2069"
fun isolated(text: String) = "\u2068$text\u2069"

fun timeLeft(seconds: Long): String = when {
    seconds < 60 -> "$seconds שניות"
    seconds < 3600 -> "${(seconds + 30) / 60} דקות"
    else -> String.format(Locale.US, "%.1f שעות", seconds / 3600.0)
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
            ?: com.example.utils.IncomingFiles.mimeOf(uri.lastPathSegment ?: "")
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

/** כל ההעברות בתחתית המסך, שליחה וקבלה, עם ביטול. */
@Composable
fun TransfersPanel(items: List<TransferItem>, onCancel: (String) -> Unit, onDismiss: (String) -> Unit) {
    if (items.isEmpty()) return
    Column(Modifier.heightIn(max = 260.dp).verticalScroll(rememberScrollState())) {
        items.forEach { t ->
            androidx.compose.runtime.key(t.id) {
                if (t.stage == TransferStage.DONE || t.stage == TransferStage.CANCELLED) {
                    androidx.compose.runtime.LaunchedEffect(t.stage) { kotlinx.coroutines.delay(4000); onDismiss(t.id) }
                }
                TransferRow(t, onCancel, onDismiss)
            }
        }
    }
}

@Composable
private fun TransferRow(t: TransferItem, onCancel: (String) -> Unit, onDismiss: (String) -> Unit) {
    SectionCard(Modifier.padding(horizontal = 12.dp, vertical = 4.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text((if (t.incoming) "⬇️ " else "⬆️ ") + isolated(t.name), fontWeight = FontWeight.Bold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(transferText(t), fontSize = 12.sp,
                    color = if (t.stage == TransferStage.FAILED) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant)
            }
            TextButton(onClick = { if (t.active) onCancel(t.id) else onDismiss(t.id) }) { Text(if (t.active) "ביטול" else "סגור") }
        }
        if (t.stage == TransferStage.MOVING && t.total > 0) {
            Spacer(Modifier.height(6.dp))
            LinearProgressIndicator(progress = { t.done.toFloat() / t.total }, modifier = Modifier.fillMaxWidth())
        } else if (t.active && t.stage != TransferStage.QUEUED) {
            Spacer(Modifier.height(6.dp))
            LinearProgressIndicator(Modifier.fillMaxWidth())
        }
    }
}

private fun transferText(t: TransferItem): String {
    val peer = if (t.incoming) "מאת ${isolated(t.peer)}" else "אל ${isolated(t.peer)}"
    return when (t.stage) {
        TransferStage.QUEUED -> "$peer · ממתין בתור"
        TransferStage.PREPARING -> "$peer · מכין את הקבצים..."
        TransferStage.CONNECTING -> "$peer · מתחבר..."
        TransferStage.WAITING -> "$peer · ממתין שהצד השני יאשר לקבל..."
        TransferStage.FINISHING -> if (t.incoming) "$peer · שומר..." else "$peer · ממתין שהצד השני יסיים לשמור..."
        TransferStage.RETRYING -> "$peer · החיבור נקטע. מנסה שוב וממשיך מאותה נקודה..."
        TransferStage.DONE -> "✅ $peer · " + if (t.incoming) "התקבל" else "נשלח"
        TransferStage.CANCELLED -> "$peer · בוטל"
        TransferStage.FAILED -> "⚠️ " + (t.error ?: "ההעברה נכשלה")
        TransferStage.MOVING -> buildList {
            if (t.total > 0) add("${t.done * 100 / t.total}%")
            add("${ltr(humanSize(t.done))} מתוך ${ltr(humanSize(t.total))}")
            if (t.bytesPerSec > 0) add("${ltr(humanSize(t.bytesPerSec))} לשנייה")
            t.secondsLeft?.let { add("נותרו ${timeLeft(it)}") }
        }.joinToString(" · ")
    }
}

/** "לקבל את הקובץ?" ממכשיר לא מוכר. */
@Composable
fun ReceiveDialog(q: ReceiveQuestion, onAnswer: (String) -> Unit) {
    AlertDialog(
        onDismissRequest = { },     // לחיצה מחוץ לחלון לא מחליטה במקום המשתמש
        title = { Text("לקבל את הקובץ?") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("${isolated(q.senderName)} רוצה לשלוח לך:")
                Text((if (q.folder) "📁 " else "📄 ") + isolated(q.fileName) + " (${ltr(humanSize(q.size))})", fontWeight = FontWeight.Bold)
                Text("כתובת: ${ltr(q.ip)}. בלי תשובה תוך דקה הבקשה נדחית.", fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        },
        confirmButton = {
            Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Button(onClick = { onAnswer("always") }, modifier = Modifier.fillMaxWidth()) { Text("קבל תמיד ממנו") }
                androidx.compose.material3.OutlinedButton(onClick = { onAnswer("once") }, modifier = Modifier.fillMaxWidth()) { Text("קבל הפעם") }
                TextButton(onClick = { onAnswer("reject") }, modifier = Modifier.fillMaxWidth()) { Text("דחה") }
            }
        },
    )
}

@Composable
fun Pill(text: String, color: androidx.compose.ui.graphics.Color) {
    Box(Modifier.clip(RoundedCornerShape(50)).background(color.copy(alpha = 0.18f)).padding(horizontal = 10.dp, vertical = 4.dp)) {
        Text(text, color = color, fontSize = 12.sp, fontWeight = FontWeight.Bold)
    }
}

@Composable
fun Gap(w: Int = 8) = Spacer(Modifier.width(w.dp))
