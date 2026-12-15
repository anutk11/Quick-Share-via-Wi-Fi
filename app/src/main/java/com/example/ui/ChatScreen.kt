package com.example.ui

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.Notifications
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilledIconButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.model.ChatMessage
import com.example.model.DiscoveredDevice
import com.example.ui.theme.BubbleIncomingDark
import com.example.ui.theme.BubbleOutgoingDark
import com.example.ui.theme.Danger
import com.example.ui.theme.Success
import com.example.viewmodel.MainViewModel

@Composable
fun ChatScreen(vm: MainViewModel, device: DiscoveredDevice, contentPadding: PaddingValues) {
    val context = LocalContext.current
    val chats by vm.chats.collectAsStateWithLifecycle()
    val devices by vm.devices.collectAsStateWithLifecycle()
    // הכתובת העדכנית של המכשיר (אם השתנתה בזמן שהשיחה פתוחה)
    val target = remember(devices, device) { vm.current(device) }
    val messages = chats[device.id].orEmpty()
    var text by rememberSaveable(device.id) { mutableStateOf("") }
    var menu by remember { mutableStateOf(false) }
    var attach by remember { mutableStateOf(false) }
    var confirmReset by remember { mutableStateOf(false) }
    val listState = rememberLazyListState()

    val filePicker = rememberLauncherForActivityResult(ActivityResultContracts.GetMultipleContents()) { uris: List<Uri> ->
        vm.sendFiles(target, uris)
    }
    val folderPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri: Uri? ->
        uri?.let { vm.sendFolder(target, it) }
    }

    LaunchedEffect(messages.size) {
        if (messages.isNotEmpty()) listState.animateScrollToItem(messages.size - 1)
        vm.markRead(device.id)
    }

    Column(Modifier.fillMaxSize().padding(contentPadding).imePadding()) {
        // ---------- סרגל עליון ----------
        Row(Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(target.name, Modifier.weight(1f, fill = false), fontWeight = FontWeight.Bold, fontSize = 18.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    if (vm.isVerified(target.id)) {
                        Gap(4)
                        Icon(Icons.Filled.Lock, contentDescription = "מאומת", tint = Success, modifier = Modifier.height(14.dp))
                    }
                }
                val status = listOfNotNull(if (target.online) "מחובר" else "לא מחובר", ltr(target.ipAddress),
                    "מוצפן".takeIf { vm.isVerified(target.id) && vm.isEncrypted(target.id) })
                Text(status.joinToString(" · "), fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            IconButton(onClick = { vm.sendPing(target) }) { Icon(Icons.Filled.Notifications, contentDescription = "פינג") }
            Box {
                IconButton(onClick = { menu = true }) { Icon(Icons.Filled.MoreVert, contentDescription = "עוד") }
                DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                    DropdownMenuItem(text = { Text("נקה שיחה") }, onClick = { menu = false; vm.clearChat(target.id) })
                    DropdownMenuItem(text = { Text("אפס אבטחה") }, onClick = { menu = false; confirmReset = true })
                    DropdownMenuItem(text = { Text("הסר מהרשימה") }, onClick = { menu = false; vm.forget(target) })
                }
            }
        }

        // ---------- הודעות ----------
        LazyColumn(
            state = listState,
            modifier = Modifier.weight(1f).fillMaxWidth(),
            contentPadding = PaddingValues(12.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            if (messages.isEmpty()) {
                item {
                    Text("עוד אין הודעות. שלח טקסט, קישור, קבצים או תיקייה.", color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.fillMaxWidth().padding(24.dp))
                }
            }
            items(messages, key = { it.id }) { m -> Bubble(m, onOpenFile = { openUri(context, m.uri) }, onResend = { vm.resend(target, m) }) }
        }

        // ---------- שורת כתיבה ----------
        Row(Modifier.fillMaxWidth().padding(8.dp), verticalAlignment = Alignment.CenterVertically) {
            Box {
                IconButton(onClick = { attach = true }) { Icon(Icons.Filled.Add, contentDescription = "צרף") }
                DropdownMenu(expanded = attach, onDismissRequest = { attach = false }) {
                    DropdownMenuItem(text = { Text("📄 קבצים / תמונות") }, onClick = { attach = false; filePicker.launch("*/*") })
                    DropdownMenuItem(text = { Text("📁 תיקייה שלמה") }, onClick = { attach = false; folderPicker.launch(null) })
                }
            }
            OutlinedTextField(
                value = text, onValueChange = { text = it },
                modifier = Modifier.weight(1f),
                placeholder = { Text("הודעה או קישור") },
                maxLines = 4,
                shape = RoundedCornerShape(22.dp),
            )
            Gap(6)
            FilledIconButton(onClick = { vm.sendText(target, text); text = "" }, enabled = text.isNotBlank()) {
                Icon(Icons.AutoMirrored.Filled.Send, contentDescription = "שלח")
            }
        }
    }

    if (confirmReset) {
        AlertDialog(
            onDismissRequest = { confirmReset = false },
            title = { Text("לאפס אבטחה?") },
            text = { Text("השתמש בזה רק אם ${target.name} הותקן מחדש והודעות ממנו נחסמות. ההיכרות תתבצע מחדש.") },
            confirmButton = { TextButton(onClick = { confirmReset = false; vm.resetSecurity(target) }) { Text("אפס") } },
            dismissButton = { TextButton(onClick = { confirmReset = false }) { Text("ביטול") } },
        )
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun Bubble(m: ChatMessage, onOpenFile: () -> Unit, onResend: () -> Unit) {
    val context = LocalContext.current
    val clipboard = androidx.compose.ui.platform.LocalClipboardManager.current
    val canResend = m.failed && (!m.isFile || m.uri != null)
    val uriHandler = LocalUriHandler.current
    val isLink = !m.isFile && (m.textOrFileName.startsWith("http://") || m.textOrFileName.startsWith("https://") || m.textOrFileName.startsWith("www."))
    Row(Modifier.fillMaxWidth(), horizontalArrangement = if (m.isFromMe) Arrangement.Start else Arrangement.End) {
        Column(
            Modifier.widthIn(max = 290.dp)
                .clip(RoundedCornerShape(16.dp))
                .background(if (m.isFromMe) BubbleOutgoingDark else BubbleIncomingDark)
                .combinedClickable(
                    onLongClick = {
                        clipboard.setText(androidx.compose.ui.text.AnnotatedString(m.textOrFileName))
                        android.widget.Toast.makeText(context, "הועתק", android.widget.Toast.LENGTH_SHORT).show()
                    },
                    onClick = {
                        when {
                            canResend -> onResend()
                            isLink -> runCatching { uriHandler.openUri(if (m.textOrFileName.startsWith("www.")) "http://${m.textOrFileName}" else m.textOrFileName) }
                            m.isFile && m.uri != null -> onOpenFile()
                            m.isFile && !m.isFromMe -> openDownloads(context)
                        }
                    },
                )
                .padding(horizontal = 12.dp, vertical = 8.dp),
        ) {
            if (m.isFile) {
                Text((if (m.textOrFileName.endsWith("/")) "📁 " else "📄 ") + m.textOrFileName, fontWeight = FontWeight.Bold, color = androidx.compose.ui.graphics.Color.White)
                if (!m.isFromMe) Text("נשמר בהורדות, בתיקייה Wi-Fi Share · הקש לפתיחה", fontSize = 11.sp, color = androidx.compose.ui.graphics.Color(0xFFCBD5E1))
            } else {
                Text(m.textOrFileName, color = if (isLink) androidx.compose.ui.graphics.Color(0xFF7DD3FC) else androidx.compose.ui.graphics.Color.White)
            }
            Spacer(Modifier.height(2.dp))
            Text(timeText(m.timestamp) + if (canResend) " · לא נשלח, הקש לשליחה חוזרת" else if (m.failed) " · לא נשלח" else "", fontSize = 10.sp,
                color = if (m.failed) Danger else androidx.compose.ui.graphics.Color(0xFF94A3B8))
        }
    }
}
