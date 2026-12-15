package com.example.network

import org.json.JSONObject
import java.io.File
import java.io.RandomAccessFile
import java.net.ServerSocket
import java.net.Socket
import java.nio.file.Files
import java.util.Collections
import kotlin.concurrent.thread

/** תרחישי תאימות מול תוכנת המחשב האמיתית (desktop/main.py), על אותו קוד שרץ בטלפון. */
class Interop : AutoCloseable {
    private val dir = Files.createTempDirectory("interop").toFile()
    val phone = Phone(File(dir, "phone"))
    private val process = ProcessBuilder(python(), script().path, File(dir, "pc").apply { mkdirs() }.path)
        .redirectError(File(dir, "pc.log")).start()
    private val reader = process.inputStream.bufferedReader()
    private val writer = process.outputStream.bufferedWriter()
    private val hello = JSONObject(reader.readLine() ?: error(File(dir, "pc.log").readText()))
    val pcId: String = hello.getString("id")
    val pcPort = hello.getInt("port")

    fun pc(action: String, vararg args: Pair<String, Any>): JSONObject {
        val o = JSONObject().put("do", action).put("id", phone.id)
        args.forEach { o.put(it.first, it.second) }
        writer.write(o.toString() + "\n"); writer.flush()
        return JSONObject(reader.readLine() ?: error(File(dir, "pc.log").readText()))
    }

    override fun close() {
        process.destroy()
        phone.server.stop()
        dir.deleteRecursively()
    }

    fun file(name: String, size: Int): File = File(dir, name).apply { writeBytes(ByteArray(size).also { java.util.Random(size.toLong()).nextBytes(it) }) }

    fun source(f: File) = StreamSource(f.length(), Protocol.sha256Hex("${f.name}${f.length()}".toByteArray())) { f.inputStream() }

    private fun pair(port: Int = pcPort) {
        phone.security.markProto(pcId, 2)
        phone.security.announceCaps(pcId, Protocol.CAPS)
        phone.pcAddress = PeerClient.Address("127.0.0.1", port)
        pc("discover", "port" to phone.port, "caps" to Protocol.CAPS)
        eventually("pairing") { phone.security.isConfirmed(pcId) && pc("contact").getBoolean("confirmed") }
    }

    // ------------------------- תרחישים -------------------------
    fun encryptedTextBothWays() {
        val wire = Wire(pcPort)
        pair()
        check(Protocol.CAP_ENCRYPT in phone.security.caps(pcId)) { "caps ${phone.security.caps(pcId)}" }
        check(phone.client.sendSmall(PeerClient.Address("127.0.0.1", wire.port), pcId, "text", "סוד מהטלפון 😀".toByteArray()) == null)
        check(pc("history").getString("last") == "סוד מהטלפון 😀")
        check("סוד מהטלפון" !in String(wire.seen(), Charsets.UTF_8)) { "readable on the wire" }
        check(pc("contact").getString("secret").toByteArray().let { s -> !String(wire.seen(), Charsets.ISO_8859_1).contains(String(s)) })
        val r = pc("send", "type" to "text", "content" to "מהמחשב")
        check(r.getBoolean("ok")) { r.toString() }
        check(phone.messages.last().text == "מהמחשב")
    }

    fun filesAndFoldersBothWays() {
        pair()
        val f = file("וידאו.bin", 3_000_000)
        check(phone.send(pcId, "file", f.name, source(f)) == null)
        check(File(pc("history").getString("last")).readBytes().contentEquals(f.readBytes()))

        val entries = listOf(0, 1, 65535, 65536, 700_001).map { n ->
            val x = file("e$n", n)
            FolderZip.Entry("תיקייה/א/$n.bin", n.toLong(), if (n == 1) 0L else 1_700_000_000_000L) { x.inputStream() }
        } + FolderZip.Entry("תיקייה/ריקה/", 0, 0, null)
        check(phone.send(pcId, "folder", "תיקייה", FolderZip(entries)) == null)
        val got = File(pc("history").getString("last"))
        check(got.name == "תיקייה" && File(got, "ריקה").isDirectory) { got.path }
        for (n in listOf(0, 1, 65535, 65536, 700_001)) check(File(got, "א/$n.bin").readBytes().contentEquals(File(dir, "e$n").readBytes())) { "$n" }

        check(pc("send", "type" to "file", "content" to f.path).getBoolean("ok"))
        check(File(phone.messages.last().uri!!).readBytes().contentEquals(f.readBytes()))
        check(pc("send", "type" to "folder", "content" to got.path).getBoolean("ok"))
        check(phone.messages.last().text == "תיקייה/") { phone.messages.last().text }
        check(File(phone.messages.last().uri!!, "א/700001.bin").length() == 700_001L)
    }

    fun resumeAfterCuts() {
        pair()
        val f = file("big.bin", 8_000_000)
        // מהטלפון למחשב
        val up = Wire(pcPort, mutableListOf(3_000_000, 3_000_000))
        phone.pcAddress = PeerClient.Address("127.0.0.1", up.port)
        check(phone.send(pcId, "file", f.name, source(f)) == null)
        check(File(pc("history").getString("last")).readBytes().contentEquals(f.readBytes()))
        check(up.connections == 3 && up.seen().size < 11_000_000) { "${up.connections} ${up.seen().size}" }
        // מהמחשב לטלפון, קובץ ותיקייה
        for (type in listOf("file", "folder")) {
            val content = if (type == "file") f else File(dir, "d").apply { mkdirs(); f.copyTo(File(this, "in.bin")) }
            val down = Wire(phone.port, mutableListOf(3_000_000))
            pc("address", "port" to down.port)
            val r = pc("send", "type" to type, "content" to content.path)
            check(r.getBoolean("ok")) { r.toString() }
            val saved = File(phone.messages.last().uri!!)
            check((if (type == "file") saved else File(saved, "in.bin")).readBytes().contentEquals(f.readBytes()))
            check(down.connections == 2) { "${down.connections}" }
            check(down.seen().size < 9_500_000) { "sent again: ${down.seen().size}" }
        }
        check(phone.messages.count { it.isFile } == 2)
    }

    fun approvalOnBothSides() {
        pair()
        val f = file("a.bin", 1_000)
        phone.server.approve = { false }
        check(pc("send", "type" to "file", "content" to f.path).getString("error") == "declined")
        phone.server.approve = { it.name == "a.bin" && it.size == 1000L }
        check(pc("send", "type" to "file", "content" to f.path).getBoolean("ok"))
        pc("ask", "answer" to "reject")
        check(phone.send(pcId, "file", f.name, source(f)) == SendError.DECLINED)
        pc("ask", "answer" to "once")
        check(phone.send(pcId, "file", f.name, source(f)) == null)
    }

    fun cancelFromPhone() {
        pair()
        val endless = object : BodySource {
            override val size = 20L * 1024 * 1024 * 1024
            override val fid: String? = null
            override fun copyTo(skip: Long, sink: (ByteArray, Int, Int) -> Unit) { val b = ByteArray(65536); while (true) sink(b, 0, b.size) }
        }
        thread { eventually("moving") { phone.board.items.value.any { it.done > 1_000_000 } }; phone.board.cancel(phone.board.items.value.last().id) }
        check(phone.send(pcId, "file", "x", endless) == SendError.CANCELLED)

        val big = File(dir, "sparse").apply { RandomAccessFile(this, "rw").use { it.setLength(3L * 1024 * 1024 * 1024) } }
        thread { eventually("receiving") { phone.board.items.value.any { it.incoming && it.done > 1_000_000 } }
            phone.board.cancel(phone.board.items.value.last { it.incoming }.id) }
        check(pc("send", "type" to "file", "content" to big.path).getString("error") == "peer_cancelled")
        check(phone.files.walk().none { it.isFile }) { phone.files.walk().toList().toString() }
    }

    fun strangerCannotImpersonate() {
        pair()
        val evil = Phone(File(dir, "evil"), phone.id)
        evil.security.markProto(pcId, 2)
        evil.security.announceCaps(pcId, Protocol.CAPS)
        check(evil.client.sendSmall(phone.pcAddress, pcId, "text", "אני הטלפון".toByteArray()) == SendError.AUTH)
        check(pc("history").getInt("count") == 0)
        evil.server.stop()
    }

    /** מחשב בגרסה הקודמת: בלי הצפנה ובלי המשך העברה. */
    fun olderDesktopStillWorks() {
        phone.security.markProto(pcId, 2)
        phone.pcAddress = PeerClient.Address("127.0.0.1", pcPort)
        pc("discover", "port" to phone.port)
        eventually("pairing") { phone.security.isConfirmed(pcId) }
        val f = file("f.bin", 100_000)
        check(phone.send(pcId, "file", f.name, StreamSource(f.length(), null) { f.inputStream() }) == null)
        check(File(pc("history").getString("last")).length() == 100_000L)
    }

    class Phone(val files: File, val id: String = "android-test") {
        private val memory = Collections.synchronizedMap(HashMap<String, String>())
        val security = PeerSecurity(object : PeerSecurity.Store {
            override fun get(key: String) = memory[key]
            override fun put(key: String, value: String) { memory[key] = value }
        }, id)
        val board = TransferBoard()
        val server = PeerServer(security, PlainStore(files.apply { mkdirs() }), board)
        val port = server.start(0)
        val client = PeerClient(id, { "טלפון" }, security, retryDelaysMs = List(8) { 100L }, listenPort = { port })
        var pcAddress = PeerClient.Address("127.0.0.1", 1)
        val messages: MutableList<PeerServer.Message> = Collections.synchronizedList(mutableListOf())

        init {
            server.onMessage = { messages.add(it) }
            server.sendHello = { peer, _, p, reply ->
                thread { client.sendSmall(PeerClient.Address("127.0.0.1", p), peer, "hello", JSONObject().put("want_reply", reply).toString().toByteArray()) }
            }
        }

        fun send(peer: String, type: String, name: String, source: BodySource) =
            client.sendBody({ pcAddress }, peer, type, name, source, board.create(false, name, "PC"))
    }

    /** שמירה בתיקייה רגילה, באותה לוגיקה של המשך העברה. */
    class PlainStore(private val dir: File) : IncomingStore {
        override fun freeBytes() = dir.usableSpace
        override fun begin(name: String, folder: Boolean, size: Long, key: String?): IncomingStore.Incoming {
            val part = File(dir, ".part-" + (key ?: Protocol.newNonce()))
            if (part.length() > size) part.delete()
            return object : IncomingStore.Incoming {
                override val done = part.length()
                override val output = java.io.FileOutputStream(part, true)
                override fun commit(): IncomingStore.Saved {
                    var target = File(dir, name)
                    var i = 1
                    while (target.exists()) target = File(dir, "$name (${i++})")
                    if (!folder) part.renameTo(target) else {
                        java.util.zip.ZipInputStream(part.inputStream()).use { z ->
                            while (true) {
                                val e = z.nextEntry ?: break
                                val f = File(target, e.name.substringAfter('/'))
                                if (e.isDirectory) f.mkdirs() else { f.parentFile.mkdirs(); f.outputStream().use { z.copyTo(it) } }
                            }
                        }
                        part.delete()
                    }
                    return IncomingStore.Saved(target.name, target.path)
                }
                override fun suspend(): Boolean { output.close(); if (key == null) part.delete(); return key != null }
                override fun discard() { output.close(); part.delete() }
            }
        }
    }

    /** מתווך שמקליט, ומנתק אחרי מספר בתים. */
    class Wire(private val target: Int, private val cuts: MutableList<Int> = mutableListOf()) {
        private val server = ServerSocket(0)
        val port: Int = server.localPort
        private val recorded = java.io.ByteArrayOutputStream()
        @Volatile var connections = 0
        fun seen(): ByteArray = synchronized(recorded) { recorded.toByteArray() }

        init {
            thread(isDaemon = true) {
                while (true) {
                    val a = server.accept()
                    connections++
                    val limit = cuts.removeFirstOrNull()
                    val b = Socket("127.0.0.1", target)
                    thread(isDaemon = true) { pump(a, b, limit, true) }
                    thread(isDaemon = true) { pump(b, a, null, false) }
                }
            }
        }

        private fun pump(from: Socket, to: Socket, limit: Int?, record: Boolean) {
            val buf = ByteArray(65536)
            var passed = 0
            try {
                while (true) {
                    val n = from.getInputStream().read(buf)
                    if (n < 0) { to.shutdownOutput(); return }
                    if (record) synchronized(recorded) { recorded.write(buf, 0, n) }
                    passed += n
                    if (limit != null && passed > limit) break
                    to.getOutputStream().write(buf, 0, n)
                }
            } catch (_: java.io.IOException) { }
            from.close(); to.close()
        }
    }

    companion object {
        fun eventually(what: String, test: () -> Boolean) {
            val end = System.currentTimeMillis() + 10_000
            while (System.currentTimeMillis() < end) { if (test()) return; Thread.sleep(20) }
            error("timeout: $what")
        }

        private fun python() = System.getenv("PYTHON") ?: "python3"
        private fun script(): File = listOf("src/test/python/peer.py", "app/src/test/python/peer.py").map { File(it) }.first { it.exists() }

        val scenarios: List<Pair<String, (Interop) -> Unit>> = listOf(
            "encryptedTextBothWays" to Interop::encryptedTextBothWays,
            "filesAndFoldersBothWays" to Interop::filesAndFoldersBothWays,
            "resumeAfterCuts" to Interop::resumeAfterCuts,
            "approvalOnBothSides" to Interop::approvalOnBothSides,
            "cancelFromPhone" to Interop::cancelFromPhone,
            "strangerCannotImpersonate" to Interop::strangerCannotImpersonate,
            "olderDesktopStillWorks" to Interop::olderDesktopStillWorks,
        )
    }
}
