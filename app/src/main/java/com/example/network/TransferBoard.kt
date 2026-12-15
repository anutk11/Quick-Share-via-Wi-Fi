package com.example.network

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

enum class TransferStage { QUEUED, PREPARING, CONNECTING, WAITING, MOVING, FINISHING, RETRYING, DONE, FAILED, CANCELLED }

data class TransferItem(
    val id: String,
    val incoming: Boolean,
    val name: String,
    val peer: String,
    val stage: TransferStage,
    val done: Long = 0,
    val total: Long = 0,
    val bytesPerSec: Long = 0,
    val error: String? = null,
) {
    val active get() = stage < TransferStage.DONE
    val secondsLeft: Long? get() = if (bytesPerSec > 0) (total - done).coerceAtLeast(0) / bytesPerSec else null
}

class TransferCancelled : Exception("cancelled")

/** כל ההעברות, בשני הכיוונים: התקדמות לפי זמן (לא לפי אחוזים), מהירות בשניות האחרונות וביטול. */
class TransferBoard {
    private val _items = MutableStateFlow<List<TransferItem>>(emptyList())
    val items: StateFlow<List<TransferItem>> = _items.asStateFlow()
    private val handles = ConcurrentHashMap<String, Handle>()

    fun create(incoming: Boolean, name: String, peer: String, total: Long = 0,
               stage: TransferStage = TransferStage.QUEUED, id: String = UUID.randomUUID().toString().replace("-", "")): Handle {
        val h = Handle(TransferItem(id, incoming, name, peer, stage, total = total))
        handles[id] = h
        publish(h.item)
        return h
    }

    fun cancel(id: String) { handles[id]?.cancel() }

    fun dismiss(id: String) = _items.update { list -> list.filter { it.id != id || it.active } }

    private fun publish(item: TransferItem) = _items.update { list ->
        if (list.any { it.id == item.id }) list.map { if (it.id == item.id) item else it } else list + item
    }

    inner class Handle internal constructor(item: TransferItem) {
        @Volatile var item: TransferItem = item
            private set
        val id: String get() = item.id
        @Volatile var cancelled = false
            private set
        @Volatile private var onCancel: (() -> Unit)? = null
        private val samples = ArrayDeque<Pair<Long, Long>>()
        private var lastPublish = 0L
        /** מתי התקדם לאחרונה (לזיהוי חיבור תקוע). */
        @Volatile var lastProgress = System.nanoTime()
            private set

        fun check() { if (cancelled) throw TransferCancelled() }

        fun stage(stage: TransferStage, total: Long = item.total, done: Long = item.done) {
            check()
            if (done != item.done) samples.clear()
            lastProgress = System.nanoTime()
            item = item.copy(stage = stage, total = total, done = done, bytesPerSec = 0)
            publish(item)
        }

        fun rename(name: String) { item = item.copy(name = name); publish(item) }

        fun advance(count: Int) {
            check()
            val now = System.nanoTime()
            lastProgress = now
            val done = item.done + count
            item = item.copy(done = done)
            if (now - lastPublish < PUBLISH_NANOS) return
            lastPublish = now
            samples.addLast(now to done)
            while (samples.size > 2 && now - samples.first().first > WINDOW_NANOS) samples.removeFirst()
            val (t0, b0) = samples.first()
            item = item.copy(bytesPerSec = if (now > t0) (done - b0) * 1_000_000_000L / (now - t0) else 0)
            publish(item)
        }

        fun onCancel(action: (() -> Unit)?) {
            onCancel = action
            if (cancelled) action?.invoke()
        }

        fun cancel() {
            cancelled = true
            runCatching { onCancel?.invoke() }
            if (item.stage == TransferStage.QUEUED) finish(false)
        }

        fun finish(ok: Boolean, error: String? = null) {
            if (!item.active) return
            onCancel = null
            item = item.copy(
                stage = if (ok) TransferStage.DONE else if (cancelled) TransferStage.CANCELLED else TransferStage.FAILED,
                done = if (ok) item.total else item.done, bytesPerSec = 0, error = if (ok || cancelled) null else error,
            )
            handles.remove(id, this)
            publish(item)
        }
    }

    private companion object {
        const val PUBLISH_NANOS = 250_000_000L
        const val WINDOW_NANOS = 4_000_000_000L
    }
}
