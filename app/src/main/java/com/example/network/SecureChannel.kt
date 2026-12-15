package com.example.network

import org.json.JSONObject
import java.io.DataInputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.math.BigInteger
import java.nio.ByteBuffer
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.interfaces.ECPublicKey
import java.security.spec.ECFieldFp
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * ערוץ מוצפן, זהה ל-desktop/secure.py: מפתח חדש לכל חיבור (ECDH על P-256) והתוכן ב-AES-256-GCM.
 * כשכבר יש סוד משותף, שני הצדדים חותמים איתו על לחיצת היד, ולכן אי אפשר להתחזות באמצע.
 */
class SecureChannel private constructor(input: InputStream, output: OutputStream, recvKey: ByteArray, sendKey: ByteArray) {
    val input: InputStream = OpenStream(DataInputStream(input), recvKey)
    val output: OutputStream = SealStream(output, sendKey)

    private class SealStream(private val out: OutputStream, key: ByteArray) : OutputStream() {
        private val key = SecretKeySpec(key, "AES")
        private val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        private var counter = 0L

        override fun write(b: Int) = write(byteArrayOf(b.toByte()), 0, 1)

        override fun write(b: ByteArray, off: Int, len: Int) {
            var at = off
            val end = off + len
            while (at < end) {
                val n = minOf(MAX_RECORD, end - at)
                cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, nonce(counter++)))
                val sealed = cipher.doFinal(b, at, n)
                out.write(ByteBuffer.allocate(4).putInt(sealed.size).array() + sealed)
                at += n
            }
        }

        override fun flush() = out.flush()
    }

    private class OpenStream(private val src: DataInputStream, key: ByteArray) : InputStream() {
        private val key = SecretKeySpec(key, "AES")
        private val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        private var counter = 0L
        private var buf = ByteArray(0)
        private var pos = 0

        override fun read(): Int {
            val one = ByteArray(1)
            return if (read(one, 0, 1) < 0) -1 else one[0].toInt() and 0xff
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (len == 0) return 0
            if (pos == buf.size && !fill()) return -1
            val n = minOf(len, buf.size - pos)
            System.arraycopy(buf, pos, b, off, n)
            pos += n
            return n
        }

        private fun fill(): Boolean {
            val head = ByteArray(4)
            if (!Protocol.readFully(src, head)) return false
            val len = ByteBuffer.wrap(head).int
            if (len <= 16 || len > MAX_RECORD + 16) throw IOException("bad record length")
            val sealed = ByteArray(len)
            if (!Protocol.readFully(src, sealed)) return false
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, nonce(counter++)))
            buf = try { cipher.doFinal(sealed) } catch (e: java.security.GeneralSecurityException) {
                throw IOException("record was modified", e)
            }
            pos = 0
            return true
        }

        override fun available(): Int = (buf.size - pos).let { if (it > 0) it else src.available() }
    }

    class KeyExchange {
        private val pair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        private val mine = pair.public as ECPublicKey
        val publicHex: String = "04" + hex(mine.w.affineX) + hex(mine.w.affineY)

        /** (מפתח מהיוזם, מפתח מהעונה) */
        fun keys(peerHex: String, transcript: ByteArray, secret: String?): Pair<ByteArray, ByteArray> {
            val agreement = KeyAgreement.getInstance("ECDH")
            agreement.init(pair.private)
            agreement.doPhase(decode(peerHex), true)
            val salt = hmac((secret ?: "").toByteArray().ifEmptyKey(), transcript)
            val prk = hmac(salt, agreement.generateSecret())
            val info = "YeshivaConnect enc1".toByteArray()
            val t1 = hmac(prk, info + 1)
            val t2 = hmac(prk, t1 + info + 2)
            return t1 to t2
        }

        private fun decode(text: String): ECPublicKey {
            if (text.length != 130 || !text.startsWith("04")) throw IOException("bad key")
            val x = BigInteger(text.substring(2, 66), 16)
            val y = BigInteger(text.substring(66), 16)
            // נקודה שלא על העקומה יכולה לחשוף את המפתח; לא כל ספק בודק זאת בעצמו
            val curve = mine.params.curve
            val p = (curve.field as ECFieldFp).p
            val onCurve = x < p && y < p &&
                y.multiply(y).mod(p) == (x.pow(3) + curve.a * x + curve.b).mod(p)
            if (!onCurve) throw IOException("bad key")
            return KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ECPoint(x, y), mine.params)) as ECPublicKey
        }

        private fun hex(n: BigInteger) = n.toString(16).padStart(64, '0')
    }

    companion object {
        const val MAX_RECORD = 1024 * 1024

        private fun nonce(counter: Long): ByteArray = ByteBuffer.allocate(12).putInt(0).putLong(counter).array()

        // Mac לא מקבל מפתח ריק; לפי HMAC מפתח של אפסים שקול לו
        private fun ByteArray.ifEmptyKey() = if (isEmpty()) ByteArray(1) else this

        private fun hmac(key: ByteArray, data: ByteArray): ByteArray =
            Mac.getInstance("HmacSHA256").run { init(SecretKeySpec(key, "HmacSHA256")); doFinal(data) }

        private fun transcript(hello: JSONObject, answerKey: String) =
            (Protocol.canonical(hello) + "|" + answerKey).toByteArray(Charsets.UTF_8)

        private fun sign(secret: String, transcript: ByteArray) =
            hmac(secret.toByteArray(), transcript).joinToString("") { "%02x".format(it) }

        /** צד השולח. זורק Refused אם הצד השני דחה. */
        fun open(input: InputStream, output: OutputStream, myId: String, peerId: String?, secret: String?): SecureChannel {
            val exchange = KeyExchange()
            val hello = JSONObject().put("type", Protocol.TYPE_SECURE).put("sender_id", myId)
                .put("recipient_id", peerId ?: JSONObject.NULL).put("epk", exchange.publicHex).put("nonce", Protocol.newNonce())
            if (secret != null) hello.put("auth", Protocol.hmacHex(secret, hello))
            Protocol.writeHeader(output, hello)
            output.flush()
            when (input.read()) {
                Protocol.ACK_REJECTED -> throw Refused(SendError.fromReason(input.read()))
                Protocol.SECURE_READY -> Unit
                else -> throw Refused(SendError.IO)
            }
            val answer = Protocol.readHeader(input) ?: throw Refused(SendError.IO)
            val t = transcript(hello, answer.optString("epk"))
            if (secret != null && !MessageDigest.isEqual(answer.optString("auth").toByteArray(), sign(secret, t).toByteArray())) {
                throw Refused(SendError.AUTH)
            }
            val (toPeer, fromPeer) = exchange.keys(answer.optString("epk"), t, secret)
            return SecureChannel(input, output, recvKey = fromPeer, sendKey = toPeer)
        }

        /** צד המקבל, אחרי שה-hello אושר. secret רק אם ה-hello היה חתום בו. */
        fun accept(input: InputStream, output: OutputStream, hello: JSONObject, secret: String?): SecureChannel {
            val exchange = KeyExchange()
            val t = transcript(hello, exchange.publicHex)
            val (fromPeer, toPeer) = exchange.keys(hello.optString("epk"), t, secret)
            val answer = JSONObject().put("epk", exchange.publicHex)
            if (secret != null) answer.put("auth", sign(secret, t))
            output.write(Protocol.SECURE_READY)
            Protocol.writeHeader(output, answer)
            output.flush()
            return SecureChannel(input, output, recvKey = fromPeer, sendKey = toPeer)
        }
    }
}

class Refused(val error: SendError) : IOException(error.name)
