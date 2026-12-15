package com.example.ui

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Badge
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.model.DiscoveredDevice
import com.example.network.LocalHotspotManager
import com.example.ui.theme.Accent
import com.example.ui.theme.Brand
import com.example.ui.theme.Danger
import com.example.ui.theme.Success
import com.example.viewmodel.MainViewModel
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions

@Composable
fun HomeScreen(vm: MainViewModel, contentPadding: PaddingValues, onOpenChat: (DiscoveredDevice) -> Unit) {
    val context = LocalContext.current
    val devices by vm.devices.collectAsStateWithLifecycle()
    val myName by vm.myName.collectAsStateWithLifecycle()
    val ip by vm.localIp.collectAsStateWithLifecycle()
    val wifi by vm.wifiConnected.collectAsStateWithLifecycle()
    val hotspot by vm.hotspotInfo.collectAsStateWithLifecycle()
    val history by vm.history.collectAsStateWithLifecycle()
    val unread by vm.unread.collectAsStateWithLifecycle()
    val pending by vm.pendingShare.collectAsStateWithLifecycle()
    val pendingText by vm.pendingText.collectAsStateWithLifecycle()
    val hasPending = pending.isNotEmpty() || pendingText != null

    var showQr by remember { mutableStateOf(false) }
    var showManual by remember { mutableStateOf(false) }
    var showRename by remember { mutableStateOf(false) }
    var showWeb by remember { mutableStateOf(false) }
    var showAllHistory by remember { mutableStateOf(false) }

    val scanner = rememberLauncherForActivityResult(ScanContract()) { result ->
        result.contents?.let { text -> vm.handleScannedQr(text)?.let(onOpenChat) }
    }
    val hotspotPermission = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) {
        vm.startHotspot()   // גם בלי אישור: יחזיר הודעה ברורה שחסרה הרשאה
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(
            start = 14.dp, end = 14.dp,
            top = contentPadding.calculateTopPadding() + 8.dp,
            bottom = contentPadding.calculateBottomPadding() + 16.dp,
        ),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // ---------- כותרת: המכשיר שלי ----------
        item {
            SectionCard {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("שיתוף מהיר Wi-Fi", color = Brand, fontWeight = FontWeight.ExtraBold, fontSize = 22.sp)
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(myName, Modifier.weight(1f, fill = false), fontWeight = FontWeight.Bold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            IconButton(onClick = { showRename = true }, modifier = Modifier.size(32.dp)) {
                                Icon(Icons.Filled.Edit, contentDescription = "שנה שם", modifier = Modifier.size(16.dp))
                            }
                        }
                        Text("כתובת: ${ltr(ip)}", fontSize = 13.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Pill(
                        when {
                            hotspot.isActive -> "נקודה חמה פעילה"
                            wifi -> "מחובר לרשת"
                            else -> "לא מחובר"
                        },
                        if (hotspot.isActive || wifi) Success else Danger,
                    )
                }
                if (!wifi && !hotspot.isActive) {
                    Spacer(Modifier.height(8.dp))
                    Text("התחבר ל-Wi-Fi של המחשב, או הפעל נקודה חמה וסרוק את הקוד מהמחשב.",
                        fontSize = 13.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }

        // ---------- שיתוף שממתין ליעד ----------
        if (hasPending) {
            item {
                Card(colors = CardDefaults.cardColors(containerColor = Accent.copy(alpha = 0.2f)), shape = RoundedCornerShape(16.dp)) {
                    Row(Modifier.padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text("📎 " + (if (pending.isEmpty()) "הטקסט מוכן" else if (pending.size == 1) "קובץ אחד מוכן" else "${pending.size} קבצים מוכנים") + " לשליחה. בחר מכשיר מהרשימה", Modifier.weight(1f), fontWeight = FontWeight.Bold)
                        TextButton(onClick = { vm.setPendingShare(emptyList()) }) { Text("בטל") }
                    }
                }
            }
        }

        // ---------- פעולות ----------
        item {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    ActionTile("📷", "סרוק קוד", Modifier.weight(1f)) {
                        scanner.launch(ScanOptions().setPrompt("כוון אל הקוד שבמחשב").setBeepEnabled(false)
                            .setOrientationLocked(false).setDesiredBarcodeFormats(ScanOptions.QR_CODE))
                    }
                    ActionTile("🔳", "הקוד שלי", Modifier.weight(1f)) { showQr = true }
                    ActionTile("➕", "הוסף ידנית", Modifier.weight(1f)) { showManual = true }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    ActionTile(if (hotspot.isActive) "📴" else "📶", if (hotspot.isActive) "כבה נקודה חמה" else "הפעל נקודה חמה",
                        Modifier.weight(1f)) {
                        if (hotspot.isActive) vm.stopHotspot()
                        else if (LocalHotspotManager.hasPermissions(context)) vm.startHotspot()
                        else hotspotPermission.launch(LocalHotspotManager.requiredPermissions())
                    }
                    ActionTile("🌐", "שיתוף בדפדפן", Modifier.weight(1f)) { showWeb = true }
                }
            }
        }

        // ---------- נקודה חמה פעילה ----------
        if (hotspot.isActive) {
            item {
                SectionCard {
                    Text("📶 הנקודה החמה פעילה", fontWeight = FontWeight.Bold, color = Brand)
                    Spacer(Modifier.height(6.dp))
                    Text("רשת: ${hotspot.ssid}")
                    Text("סיסמה: ${hotspot.password}")
                    Spacer(Modifier.height(6.dp))
                    Text("במחשב: לחץ 'סרוק QR' וסרוק את 'הקוד שלי' — המחשב יתחבר לרשת לבד.",
                        fontSize = 13.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        } else hotspot.error?.let { err ->
            item { Text("⚠️ $err", color = Danger, modifier = Modifier.padding(horizontal = 6.dp)) }
        }

        // ---------- מכשירים ----------
        item {
            Text("מכשירים ברשת", fontWeight = FontWeight.Bold, fontSize = 17.sp, modifier = Modifier.padding(top = 4.dp))
        }
        if (devices.isEmpty()) {
            item {
                SectionCard {
                    Text("🔍 מחפש מחשבים ומכשירים...", fontWeight = FontWeight.Bold)
                    Spacer(Modifier.height(4.dp))
                    Text("ודא שהתוכנה פתוחה במחשב ושאתם באותה רשת. אם המחשב לא מופיע — סרוק את הקוד שלו או הוסף את הכתובת ידנית.",
                        fontSize = 13.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
        items(devices, key = { it.id }) { d ->
            DeviceRow(d, vm.isVerified(d.id), vm.isEncrypted(d.id), unread[d.id] ?: 0) {
                if (hasPending) vm.sendPendingShare(d)
                onOpenChat(d)
            }
        }

        // ---------- היסטוריה ----------
        if (history.isNotEmpty()) {
            item {
                Row(Modifier.fillMaxWidth().padding(top = 6.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text("העברות אחרונות", fontWeight = FontWeight.Bold, fontSize = 17.sp, modifier = Modifier.weight(1f))
                    TextButton(onClick = { vm.clearHistory() }) { Text("נקה") }
                }
            }
            items(if (showAllHistory) history else history.take(5), key = { it.id }) { h ->
                Row(Modifier.fillMaxWidth().padding(horizontal = 4.dp, vertical = 2.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text(if (!h.isSuccess) "❌" else if (h.incoming) "⬇️" else "⬆️")
                    Gap()
                    Column(Modifier.weight(1f)) {
                        Text(isolated(h.payloadInfo), maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Text("${if (h.incoming) "מאת" else "אל"} ${isolated(h.targetName)} · ${timeText(h.timestamp)}" +
                            (if (h.sizeBytes > 0 && h.type == com.example.model.TransferType.FILE) " · ${ltr(humanSize(h.sizeBytes))}" else ""),
                            fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
            if (history.size > 5) {
                item {
                    TextButton(onClick = { showAllHistory = !showAllHistory }) {
                        Text(if (showAllHistory) "הצג פחות" else "הצג הכל (${history.size})")
                    }
                }
            }
            item {
                TextButton(onClick = { openDownloads(context) }) { Text("📂 פתח את תיקיית ההורדות") }
            }
        }
    }

    if (showQr) MyQrDialog(vm) { showQr = false }
    if (showManual) ManualAddDialog(onAdd = { ipText, name -> vm.addManualDevice(ipText, name); showManual = false }) { showManual = false }
    if (showRename) RenameDialog(myName, onSave = { vm.rename(it); showRename = false }) { showRename = false }
    if (showWeb) WebShareDialog(vm) { showWeb = false }
}

@Composable
private fun ActionTile(emoji: String, label: String, modifier: Modifier = Modifier, onClick: () -> Unit) {
    Surface(
        modifier = modifier.clip(RoundedCornerShape(16.dp)).clickable(onClick = onClick),
        color = MaterialTheme.colorScheme.surface,
        shape = RoundedCornerShape(16.dp),
    ) {
        Column(Modifier.padding(vertical = 14.dp, horizontal = 6.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            Text(emoji, fontSize = 24.sp)
            Spacer(Modifier.height(4.dp))
            Text(label, fontSize = 13.sp, textAlign = TextAlign.Center, maxLines = 2)
        }
    }
}

@Composable
private fun DeviceRow(d: DiscoveredDevice, verified: Boolean, encrypted: Boolean, unread: Int, onClick: () -> Unit) {
    val isPhone = d.id.startsWith("android")
    Surface(
        modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).clickable(onClick = onClick),
        color = MaterialTheme.colorScheme.surface,
    ) {
        Row(Modifier.padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(44.dp).clip(CircleShape), contentAlignment = Alignment.Center) {
                Surface(color = Brand.copy(alpha = 0.18f), modifier = Modifier.fillMaxSize()) {}
                Text(if (isPhone) "📱" else "💻", fontSize = 22.sp, modifier = Modifier.alpha(if (d.online) 1f else 0.4f))
            }
            Gap(12)
            Column(Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(d.name, Modifier.weight(1f, fill = false), fontWeight = FontWeight.Bold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    if (verified) {
                        Gap(4)
                        Icon(Icons.Filled.Lock, contentDescription = "מאומת", tint = Success, modifier = Modifier.size(14.dp))
                    }
                }
                Text((if (d.online) "מחובר" else "לא מחובר") + (if (verified && encrypted) " · מוצפן" else "") + " · ${ltr(d.ipAddress)}",
                    fontSize = 12.sp, color = if (d.online) Success else MaterialTheme.colorScheme.onSurfaceVariant)
            }
            if (unread > 0) Badge { Text("$unread") }
        }
    }
}

@Composable
fun MyQrDialog(vm: MainViewModel, onDismiss: () -> Unit) {
    val hotspot by vm.hotspotInfo.collectAsStateWithLifecycle()
    val text = remember(hotspot) { vm.myQrText() }
    AlertDialog(
        onDismissRequest = onDismiss,
        confirmButton = { TextButton(onClick = onDismiss) { Text("סגור") } },
        title = { Text("הקוד שלי") },
        text = {
            Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.fillMaxWidth()) {
                QrImage(text)
                Spacer(Modifier.height(10.dp))
                Text(if (hotspot.isActive) "סרוק מהמחשב או מטלפון אחר — הוא יתחבר לנקודה החמה ויוסיף אותך."
                     else "סרוק מהמחשב (כפתור 'סרוק QR') או מטלפון אחר כדי להתחבר ישירות.",
                    textAlign = TextAlign.Center, fontSize = 13.sp)
            }
        },
    )
}

@Composable
fun ManualAddDialog(onAdd: (String, String) -> Unit, onDismiss: () -> Unit) {
    var ip by remember { mutableStateOf("") }
    var name by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("הוסף מחשב ידנית") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("אם המחשב לא מופיע לבד (יש רשתות שחוסמות גילוי), הקלד את הכתובת שמופיעה בתוכנה במחשב.", fontSize = 13.sp)
                OutlinedTextField(ip, { ip = it }, label = { Text("כתובת IP, למשל 192.168.137.1") }, singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Decimal))
                OutlinedTextField(name, { name = it }, label = { Text("שם (לא חובה)") }, singleLine = true)
            }
        },
        confirmButton = { Button(onClick = { onAdd(ip, name) }, enabled = ip.isNotBlank()) { Text("הוסף") } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("ביטול") } },
    )
}

@Composable
fun RenameDialog(current: String, onSave: (String) -> Unit, onDismiss: () -> Unit) {
    var name by remember { mutableStateOf(current) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("שם הטלפון") },
        text = {
            Column {
                Text("כך הטלפון יופיע במחשב ובמכשירים אחרים.", fontSize = 13.sp)
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(name, { name = it.take(60) }, singleLine = true)
            }
        },
        confirmButton = { Button(onClick = { onSave(name) }, enabled = name.isNotBlank()) { Text("שמור") } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("ביטול") } },
    )
}

@Composable
fun WebShareDialog(vm: MainViewModel, onDismiss: () -> Unit) {
    val context = LocalContext.current
    val running by vm.webRunning.collectAsStateWithLifecycle()
    val url by vm.webUrl.collectAsStateWithLifecycle()
    val hosted by vm.webHostedCount.collectAsStateWithLifecycle()
    val uploads by vm.webUploads.collectAsStateWithLifecycle()
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.GetMultipleContents()) { uris: List<Uri> ->
        if (uris.isNotEmpty()) vm.setHostedFiles(uris)
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("🌐 שיתוף בדפדפן") },
        text = {
            LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                item {
                    Text("לחברים בלי האפליקציה: הם נכנסים לכתובת מכל דפדפן (במחשב או בטלפון) באותה רשת, " +
                        "מורידים את הקבצים שבחרת ושולחים לך קבצים.", fontSize = 13.sp)
                }
                if (!running) {
                    item {
                        Button(onClick = { vm.startWebShare() }, modifier = Modifier.fillMaxWidth()) { Text("הפעל שיתוף") }
                    }
                } else {
                    item {
                        Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.fillMaxWidth()) {
                            QrImage(url)
                            Spacer(Modifier.height(6.dp))
                            Text(url, fontWeight = FontWeight.Bold, color = Brand, textAlign = TextAlign.Center, fontSize = 13.sp)
                        }
                    }
                    item {
                        OutlinedButton(onClick = {
                            context.startActivity(android.content.Intent.createChooser(android.content.Intent(android.content.Intent.ACTION_SEND)
                                .setType("text/plain").putExtra(android.content.Intent.EXTRA_TEXT, url), "שלח את הקישור"))
                        }, modifier = Modifier.fillMaxWidth()) { Text("שתף את הקישור") }
                    }
                    item {
                        OutlinedButton(onClick = { picker.launch("*/*") }, modifier = Modifier.fillMaxWidth()) {
                            Text(if (hosted == 0) "בחר קבצים לשיתוף" else "משותפים $hosted קבצים — החלף")
                        }
                    }
                    if (uploads.isNotEmpty()) {
                        item { Text("התקבלו מהדפדפן:", fontWeight = FontWeight.Bold) }
                        items(uploads, key = { it.id }) { up ->
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(up.filename, Modifier.weight(1f).clickable {
                                    openUri(context, up.uri)
                                }, maxLines = 1, overflow = TextOverflow.Ellipsis, color = Brand)
                                TextButton(onClick = { vm.removeUpload(up, true) }) { Text("מחק") }
                            }
                        }
                    }
                    item {
                        Button(onClick = { vm.stopWebShare() }, modifier = Modifier.fillMaxWidth(),
                            colors = ButtonDefaults.buttonColors(containerColor = Danger)) { Text("עצור שיתוף") }
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("סגור") } },
    )
}
