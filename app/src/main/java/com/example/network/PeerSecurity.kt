package com.example.network

import org.json.JSONObject
import java.security.SecureRandom

/**
 * היכרות ואימות מול מכשירים אחרים — אותו אלגוריתם בדיוק כמו בתוכנה למחשב (main.py).
 *
 * בפעם הראשונה ששני מכשירים מדברים, אחד מציע סוד אקראי (pair_secret) והשני שומר אותו.
 * מאז כל הודעה נחתמת ב-HMAC עם הסוד. מי שרק "טוען" שהוא מכשיר מוכר (ה-id משודר לכולם)
 * לא יכול לחתום, ולכן לא יכול להתחזות או להסיט אליו את ההודעות שלך.
 */
class PeerSecurity(private val store: Store, private val myId: String) {

    /** אחסון פשוט (SharedPreferences בטלפון, Map בבדיקות). */
    interface Store {
        fun get(key: String): String?
        fun put(key: String, value: String)
    }

    data class Peer(
        val secret: String?,
        val owner: String?,      // "me" = אני הצעתי את הסוד, "them" = הצד השני
        val confirmed: Boolean,  // הצד השני כבר הוכיח שהוא מכיר את הסוד
        val verifiedIp: String?, // הכתובת האחרונה שממנה הגיעה הודעה חתומה
        val proto: Int,
        val caps: String = "",       // יכולות שהגיעו בהודעה מאומתת
        val trusted: Boolean = false, // מותר לקבל ממנו קבצים בלי לשאול
    )

    sealed class Decision {
        object Accept : Decision()
        object Reject : Decision()
        /** קבל, וגם שלח ל-peer hello עם הסוד שלי (פתרון מצב שבו שני הצדדים הציעו יחד) */
        object AcceptAndSendMySecret : Decision()
    }

    /** יכולות משידור או מ-QR. לא מאומתות, ולכן רק מוסיפות ולעולם לא מבטלות הצפנה. */
    private val announcedCaps = java.util.concurrent.ConcurrentHashMap<String, String>()
    private val random = SecureRandom()
    private val lock = Any()

    fun get(peerId: String): Peer? {
        val raw = synchronized(lock) { store.get(peerId) } ?: return null
        return try {
            val o = JSONObject(raw)
            Peer(
                secret = o.optString("secret").ifEmpty { null },
                owner = o.optString("owner").ifEmpty { null },
                confirmed = o.optBoolean("confirmed", false),
                verifiedIp = o.optString("ip").ifEmpty { null },
                proto = o.optInt("proto", 1),
                caps = o.optString("caps"),
                // מי שכבר היה מאומת לפני העדכון נחשב מוכר
                trusted = o.optBoolean("trusted", o.optBoolean("confirmed", false)),
            )
        } catch (e: Exception) {
            null
        }
    }

    private fun put(peerId: String, p: Peer) = synchronized(lock) {
        val o = JSONObject()
            .put("secret", p.secret ?: "")
            .put("owner", p.owner ?: "")
            .put("confirmed", p.confirmed)
            .put("ip", p.verifiedIp ?: "")
            .put("proto", p.proto)
            .put("caps", p.caps)
            .put("trusted", p.trusted)
        store.put(peerId, o.toString())
    }

    private fun update(peerId: String, f: (Peer) -> Peer) = synchronized(lock) {
        put(peerId, f(get(peerId) ?: Peer(null, null, false, null, 1)))
    }

    fun supportsHello(peerId: String): Boolean = (get(peerId)?.proto ?: 1) >= 2

    fun markProto(peerId: String, proto: Int) = update(peerId) { if (proto > it.proto) it.copy(proto = proto) else it }

    fun announceCaps(peerId: String, caps: String) { if (caps.isNotEmpty()) announcedCaps[peerId] = caps.take(200) }

    fun caps(peerId: String?): Set<String> {
        if (peerId.isNullOrEmpty()) return emptySet()
        return ((get(peerId)?.caps ?: "") + "," + (announcedCaps[peerId] ?: "")).split(',').filter { it.isNotEmpty() }.toSet()
    }

    fun isTrusted(peerId: String): Boolean = get(peerId)?.trusted == true

    fun trust(peerId: String) { if (!peerId.startsWith("manual") && !isTrusted(peerId)) update(peerId) { it.copy(trusted = true) } }

    /** הסוד לחתימת לחיצת היד: רק אם הצד השני כבר הוכיח שהוא מכיר אותו. */
    fun handshakeSecret(peerId: String?): String? =
        peerId?.let { get(it) }?.takeUnless { it.owner == "me" && !it.confirmed }?.secret

    sealed class Handshake {
        object Reject : Handshake()
        class Accept(val secret: String?) : Handshake()
    }

    /** האם לקבל לחיצת יד מוצפנת. ההודעה שבתוך הערוץ עדיין עוברת authorize. */
    fun authorizeHandshake(hello: JSONObject, senderIp: String): Handshake = synchronized(lock) {
        val senderId = hello.optString("sender_id", "")
        if (senderId.isEmpty() || senderId == myId) return Handshake.Reject
        if (!hello.isNull("recipient_id") && hello.optString("recipient_id") != myId) return Handshake.Reject
        if (!hello.has("auth")) return Handshake.Accept(null)
        val secret = get(senderId)?.secret ?: return Handshake.Reject
        if (Protocol.verifyMac(secret, hello)) return Handshake.Accept(secret)
        reject(senderId, senderIp)
        Handshake.Reject
    }

    fun isConfirmed(peerId: String): Boolean = get(peerId)?.confirmed == true

    fun verifiedIp(peerId: String): String? = get(peerId)?.verifiedIp

    fun reset(peerId: String) = update(peerId) { it.copy(secret = null, owner = null, confirmed = false) }

    /**
     * שדות אימות להוספה ל-header של הודעה יוצאת (pair_secret או auth).
     * חובה לקרוא לזה אחרון — אחרי שכל שאר השדות כבר ב-header (החתימה מכסה אותם).
     */
    fun applyAuth(peerId: String?, header: JSONObject) {
        if (peerId.isNullOrEmpty() || peerId.startsWith("manual")) return
        synchronized(lock) { applyAuthLocked(peerId, header) }
    }

    private fun applyAuthLocked(peerId: String, header: JSONObject) {
        header.put("recipient_id", peerId)
        val p = get(peerId)
        val secret = p?.secret
        if (p == null || secret == null) {
            // מכשיר שלא הוכיח שהוא מבין את הפרוטוקול — לא מציעים סוד (כדי שלא יציג זאת כטקסט)
            if ((p?.proto ?: 1) < 2) return
            val fresh = newSecret()
            update(peerId) { it.copy(secret = fresh, owner = "me", confirmed = false) }
            header.put("pair_secret", fresh)
            return
        }
        if (p.owner == "me" && !p.confirmed) {
            header.put("pair_secret", secret)  // עוד לא אושר — ממשיכים להציע
        } else {
            header.put("auth", Protocol.hmacHex(secret, header))
        }
    }

    /** האם לקבל הודעה נכנסת. נקרא לפני קבלת גוף הקובץ. */
    fun authorize(header: JSONObject, senderIp: String): Decision = synchronized(lock) {
        val decision = authorizeLocked(header, senderIp)
        if (decision !is Decision.Reject && (header.has("auth") || header.has("pair_secret"))) {
            val caps = header.optString("caps").take(200)
            val id = header.optString("sender_id")
            if (get(id)?.caps != caps) update(id) { it.copy(caps = caps) }
            if (caps.isEmpty()) announcedCaps.remove(id)
        }
        decision
    }

    private fun authorizeLocked(header: JSONObject, senderIp: String): Decision {
        val senderId = header.optString("sender_id", "")
        if (senderId.isEmpty() || senderId == myId) return Decision.Reject
        val recipient = header.optString("recipient_id", "")
        if (recipient.isNotEmpty() && recipient != myId) return Decision.Reject  // נועדה למכשיר אחר
        if (header.optString("type") == Protocol.TYPE_DISCOVER) return Decision.Accept

        val pair = header.optString("pair_secret", "").takeIf { it.length in 16..256 }
        val hasAuth = header.has("auth")
        if (pair != null || hasAuth || header.optInt("proto", 1) >= 2) markProto(senderId, 2)

        val p = get(senderId)
        val secret = p?.secret
        if (p != null && secret != null) {
            if (hasAuth) {
                if (Protocol.verifyMac(secret, header)) {
                    update(senderId) { it.copy(confirmed = true, verifiedIp = senderIp) }
                    return Decision.Accept
                }
                return reject(senderId, senderIp)
            }
            if (pair != null) {
                if (pair == secret) {
                    update(senderId) { it.copy(confirmed = true, verifiedIp = senderIp) }
                    return Decision.Accept
                }
                if (p.confirmed) return reject(senderId, senderIp)
                // שני הצדדים הציעו יחד — נשאר הסוד של בעל ה-id הקטן (אותו כלל כמו במחשב)
                if (p.owner == "me" && myId < senderId) return Decision.AcceptAndSendMySecret
                update(senderId) { it.copy(secret = pair, owner = "them", confirmed = true, verifiedIp = senderIp) }
                return Decision.Accept
            }
            if (p.confirmed) return reject(senderId, senderIp)
            return Decision.Accept  // עוד לא הוכיח את עצמו — כנראה גרסה ישנה
        }
        if (pair != null) {
            update(senderId) { it.copy(secret = pair, owner = "them", confirmed = true, verifiedIp = senderIp) }
        }
        return Decision.Accept
    }

    private fun reject(senderId: String, ip: String): Decision {
        onRejected?.invoke(senderId, ip)
        return Decision.Reject
    }

    /** נקרא כשנחסמה הודעה מזויפת — כדי להציג התראה למשתמש. */
    var onRejected: ((peerId: String, ip: String) -> Unit)? = null

    private fun newSecret(): String {
        val b = ByteArray(32)
        random.nextBytes(b)
        return b.joinToString("") { "%02x".format(it) }
    }
}
