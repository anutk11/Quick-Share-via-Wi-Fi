package com.example

import android.content.Intent
import android.graphics.Bitmap
import android.net.Uri
import android.os.Build
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.ViewModelProvider
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.example.network.FolderZip
import com.example.network.PeerClient
import com.example.network.PeerSecurity
import com.example.network.Protocol
import com.example.network.SendError
import com.example.network.StreamSource
import com.example.network.TransferBoard
import com.example.utils.IncomingFiles
import com.example.viewmodel.MainViewModel
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.util.Random
import java.util.UUID
import kotlin.concurrent.thread

/** על אמולטור: שמירה אמיתית בתיקיית ההורדות, ומחשב מדומה שמדבר עם האפליקציה הפועלת. */
@RunWith(AndroidJUnit4::class)
class OnDeviceTest {
    private val context = ApplicationProvider.getApplicationContext<android.content.Context>()
    private val unique = UUID.randomUUID().toString().take(6)
    private fun bytes(n: Int) = ByteArray(n).also { Random(n.toLong()).nextBytes(it) }
    private fun read(uri: String) = context.contentResolver.openInputStream(Uri.parse(uri))!!.use { it.readBytes() }

    @Before
    fun grant() {
        val permission = if (Build.VERSION.SDK_INT >= 33) "android.permission.POST_NOTIFICATIONS"
            else if (Build.VERSION.SDK_INT <= 28) "android.permission.WRITE_EXTERNAL_STORAGE" else return
        InstrumentationRegistry.getInstrumentation().uiAutomation.grantRuntimePermission(context.packageName, permission)
    }

    @Test
    fun fileContinuesAfterSuspend() {
        val data = bytes(700_000)
        val key = "k$unique"
        val first = IncomingFiles(context).begin("דוח $unique.pdf", false, data.size.toLong(), key)
        assertEquals(0, first.done)
        first.output.write(data, 0, 300_000)
        assertTrue(first.suspend())
        val second = IncomingFiles(context).begin("דוח $unique.pdf", false, data.size.toLong(), key)
        assertEquals(300_000, second.done)
        second.output.write(data, 300_000, 400_000)
        second.output.close()
        val saved = second.commit()
        assertEquals("דוח $unique.pdf", saved.name)
        assertArrayEquals(data, read(saved.uri!!))
        assertEquals(0, IncomingFiles(context).begin("דוח $unique.pdf", false, data.size.toLong(), key).also { it.discard() }.done)
    }

    @Test
    fun foldersWithSameNameStaySeparate() {
        val data = bytes(100_000)
        val zip = FolderZip(listOf(
            FolderZip.Entry("שיעורים$unique/א/x.txt", data.size.toLong(), 0) { data.inputStream() },
        ))
        fun receive() = IncomingFiles(context).begin("שיעורים$unique", true, zip.size, null).let { i ->
            zip.copyTo(0) { b, o, n -> i.output.write(b, o, n) }
            i.output.close()
            i.commit().name
        }
        assertEquals("שיעורים$unique", receive())
        assertEquals("שיעורים$unique (1)", receive())
    }

    private fun screenshot(name: String) {
        Thread.sleep(1200)
        val shot = InstrumentationRegistry.getInstrumentation().uiAutomation.takeScreenshot() ?: return
        context.openFileOutput("$name.png", 0).use { shot.compress(Bitmap.CompressFormat.PNG, 100, it) }
        val soft = shot.copy(Bitmap.Config.ARGB_8888, false)
        context.openFileOutput("$name.jpg", 0).use { Bitmap.createScaledBitmap(soft, 360, 360 * soft.height / soft.width, true).compress(Bitmap.CompressFormat.JPEG, 65, it) }
    }

    private fun eventually(what: String, test: () -> Boolean) {
        val end = System.currentTimeMillis() + 15_000
        while (System.currentTimeMillis() < end) { if (test()) return; Thread.sleep(100) }
        error("timeout: $what")
    }

    @Test
    fun runningAppReceivesFromStrangerAfterApproval() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            lateinit var vm: MainViewModel
            scenario.onActivity { vm = ViewModelProvider(it)[MainViewModel::class.java] }
            screenshot("1-home")

            val memory = HashMap<String, String>()
            val pcId = "pc-$unique"
            val security = PeerSecurity(object : PeerSecurity.Store {
                override fun get(key: String) = memory[key]
                override fun put(key: String, value: String) { memory[key] = value }
            }, pcId)
            security.markProto(vm.myId, 2)
            security.announceCaps(vm.myId, Protocol.CAPS)
            val board = TransferBoard()
            val pc = PeerClient(pcId, { "המחשב של משה" }, security, retryDelaysMs = listOf(200))
            val port = JSONObject(vm.myQrText().removePrefix("YCONNECT:")).getInt("port")
            val phone = PeerClient.Address("127.0.0.1", port)
            val data = bytes(2_000_000)
            fun send(): SendError? = pc.sendBody({ phone }, vm.myId, "file", "סיכום $unique.pdf",
                StreamSource(data.size.toLong(), "fid") { data.inputStream() }, board.create(false, "x", "phone"))

            var first: SendError? = null
            val sending = thread { first = send() }
            eventually("question") { vm.questions.value.isNotEmpty() }
            screenshot("2-approve")
            vm.answer(vm.questions.value.first(), "reject")
            sending.join()
            assertEquals(SendError.DECLINED, first)

            val again = thread { first = send() }
            eventually("question") { vm.questions.value.isNotEmpty() }
            vm.answer(vm.questions.value.first(), "always")
            again.join()
            assertNull(first)
            assertNull("אחרי 'תמיד' לא שואלים שוב", send())
            val received = vm.chats.value[pcId]!!.filter { it.isFile }
            assertEquals(2, received.size)
            assertArrayEquals(data, read(received[0].uri!!))

            assertNull(pc.sendSmall(phone, vm.myId, "text", "שלום, קיבלת את הקובץ?".toByteArray()))
            scenario.onActivity { a -> vm.openChat(vm.devices.value.first { it.id == pcId }) }
            screenshot("3-chat")

            // סיבוב המסך לא סוגר את השיחה, ורקע לא מפסיק את הקבלה
            scenario.recreate()
            assertEquals(pcId, vm.openDevice.value?.id)
            scenario.moveToState(Lifecycle.State.CREATED)
            Thread.sleep(3000)
            assertNull(pc.sendSmall(phone, vm.myId, "text", "הודעה ברקע".toByteArray()))
            assertEquals(1, vm.unread.value[pcId])
            scenario.moveToState(Lifecycle.State.RESUMED)
        }
    }

    @Test
    fun sharedTextWaitsForDevice() {
        val intent = Intent(context, MainActivity::class.java).setAction(Intent.ACTION_SEND).setType("text/plain")
            .putExtra(Intent.EXTRA_TEXT, "https://example.org")
        ActivityScenario.launch<MainActivity>(intent).use { scenario ->
            scenario.onActivity { assertEquals("https://example.org", ViewModelProvider(it)[MainViewModel::class.java].pendingText.value) }
            screenshot("4-share")
        }
    }
}
