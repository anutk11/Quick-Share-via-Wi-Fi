package com.example

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.LayoutDirection
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.ui.ChatScreen
import com.example.ui.HomeScreen
import com.example.ui.ReceiveDialog
import com.example.ui.TransfersPanel
import com.example.ui.theme.MyApplicationTheme
import com.example.viewmodel.MainViewModel
import kotlinx.coroutines.flow.collectLatest

class MainActivity : ComponentActivity() {
    private val vm: MainViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // הממשק כהה תמיד, ולכן השעון והסמלים של המערכת צריכים להיות בהירים גם בטלפון במצב בהיר
        val bars = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT)
        enableEdgeToEdge(bars, bars)
        Notifications.createChannels(this)
        // ביצירה מחדש (סיבוב המסך) או בפתיחה מרשימת האחרונות זו אותה כוונה ישנה, והקבצים כבר טופלו
        val replay = savedInstanceState != null || (intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY) != 0
        if (!replay && !handleExit(intent)) handleShareIntent(intent)
        if (savedInstanceState == null) askPermissions()
        setContent {
            MyApplicationTheme(darkTheme = true) {
                // כל הממשק בעברית — מימין לשמאל גם בטלפון שהשפה שלו אנגלית
                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Rtl) {
                    AppRoot(vm)
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        if (!handleExit(intent)) handleShareIntent(intent)
    }

    override fun onStart() {
        super.onStart()
        vm.inForeground = true
        if (!isFinishing) KeepAliveService.start(this)
    }

    override fun onStop() {
        super.onStop()
        vm.inForeground = false
    }

    /** "יציאה" מההתראה הקבועה. */
    private fun handleExit(intent: Intent?): Boolean {
        if (intent?.action != Notifications.ACTION_EXIT) return false
        KeepAliveService.stop(this)
        finishAndRemoveTask()
        return true
    }

    private val permissions = registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { }

    /** התראות (אנדרואיד 13+), ושמירה בתיקיית ההורדות (אנדרואיד 7 עד 9). */
    private fun askPermissions() {
        val wanted = when {
            Build.VERSION.SDK_INT >= 33 -> Manifest.permission.POST_NOTIFICATIONS
            Build.VERSION.SDK_INT <= 28 -> Manifest.permission.WRITE_EXTERNAL_STORAGE
            else -> return
        }
        if (checkSelfPermission(wanted) != PackageManager.PERMISSION_GRANTED) permissions.launch(arrayOf(wanted))
    }

    /** "שתף" מהגלריה/קבצים → הקבצים ממתינים לבחירת מכשיר. */
    @Suppress("DEPRECATION")
    private fun handleShareIntent(intent: Intent?) {
        intent ?: return
        val uris: List<Uri> = when (intent.action) {
            Intent.ACTION_SEND -> listOfNotNull(
                if (Build.VERSION.SDK_INT >= 33) intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
                else intent.getParcelableExtra(Intent.EXTRA_STREAM)
            )
            Intent.ACTION_SEND_MULTIPLE ->
                (if (Build.VERSION.SDK_INT >= 33) intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM, Uri::class.java)
                else intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM)) ?: emptyList()
            else -> emptyList()
        }
        val text = intent.getStringExtra(Intent.EXTRA_TEXT)?.takeIf { uris.isEmpty() && it.isNotBlank() && intent.action == Intent.ACTION_SEND }
        if (uris.isNotEmpty() || text != null) {
            vm.closeChat()      // כדי לבחור למי לשלוח
            vm.setPendingShare(uris, text)
        }
    }
}

@androidx.compose.runtime.Composable
private fun AppRoot(vm: MainViewModel) {
    val snackbar = remember { SnackbarHostState() }
    val openDevice by vm.openDevice.collectAsStateWithLifecycle()
    val transfers by vm.transfers.collectAsStateWithLifecycle()
    val questions by vm.questions.collectAsStateWithLifecycle()

    LaunchedEffect(Unit) {
        vm.events.collectLatest { snackbar.showSnackbar(it) }
    }
    BackHandler(enabled = openDevice != null) {
        vm.closeChat()
    }

    Scaffold(
        modifier = Modifier.fillMaxSize(),
        containerColor = MaterialTheme.colorScheme.background,
        snackbarHost = { SnackbarHost(snackbar) },
        bottomBar = {
            Column(Modifier.navigationBarsPadding()) {
                TransfersPanel(transfers, vm::cancelTransfer, vm::dismissTransfer)
            }
        },
    ) { padding ->
        val device = openDevice
        if (device == null) {
            HomeScreen(vm, padding) { vm.openChat(it) }
        } else {
            ChatScreen(vm, device, padding)
        }
    }
    questions.firstOrNull()?.let { q -> ReceiveDialog(q) { vm.answer(q, it) } }
}
