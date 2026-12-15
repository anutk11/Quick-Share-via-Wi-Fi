"""מעקב אחרי העברות: התקדמות בבתים, מהירות, זמן שנותר וביטול — לפי זמן ולא לפי אחוזים."""
import threading
import time
import uuid
from collections import deque

EMIT_INTERVAL = 0.25      # לכל היותר ארבעה עדכונים בשנייה לכל העברה
SPEED_WINDOW = 4.0        # המהירות מחושבת על השניות האחרונות

ACTIVE_STATES = ('queued', 'preparing', 'connecting', 'waiting', 'sending', 'receiving', 'finishing',
                 'retrying')


class TransferCancelled(Exception):
    """המשתמש ביטל את ההעברה."""


class Transfer:
    def __init__(self, registry, direction, name='', peer='', total=0, state='queued', transfer_id=None):
        self.id = transfer_id or uuid.uuid4().hex
        self.direction = direction      # 'send' | 'receive'
        self.name = name
        self.peer = peer
        self.total = total
        self.done = 0
        self.state = state
        self.error = None
        self.cancelled = False
        self._registry = registry
        self._samples = deque()
        self._last_emit = 0.0
        self._on_cancel = None
        self._lock = threading.Lock()

    def set_state(self, state, total=None, reset=False):
        """מעבר שלב. תמיד מדווח מיד לממשק."""
        self.check()
        self.state = state
        if total is not None:
            self.total = total
        if reset:
            self.done = 0
            self._samples.clear()
        self._emit(force=True)

    def advance(self, count):
        self.check()
        self.done += count
        self._emit()

    def jump(self, done):
        """המשך מנקודה קיימת. הדילוג לא נחשב במהירות."""
        self.done = done
        self._samples.clear()
        self._emit(force=True)

    def check(self):
        if self.cancelled:
            raise TransferCancelled()

    def finish(self, ok, error=None):
        if self.state in ('done', 'failed', 'cancelled'):
            return
        self._on_cancel = None
        if ok:
            self.done, self.state = self.total, 'done'
        else:
            self.state = 'cancelled' if self.cancelled else 'failed'
            self.error = error
        self._emit(force=True)
        self._registry._forget(self.id)

    def on_cancel(self, callback):
        """פעולה שמשחררת קריאה חסומה (סגירת socket) כשהמשתמש מבטל."""
        with self._lock:
            self._on_cancel = callback
            already = self.cancelled
        if already and callback:
            callback()

    def cancel(self):
        with self._lock:
            self.cancelled = True
            callback = self._on_cancel
        if callback:
            try:
                callback()
            except Exception:
                pass
        if self.state == 'queued':
            self.finish(False)

    def speed(self):
        if len(self._samples) < 2:
            return 0
        (t0, b0), (t1, b1) = self._samples[0], self._samples[-1]
        return (b1 - b0) / (t1 - t0) if t1 > t0 else 0

    def snapshot(self):
        speed = self.speed()
        left = (self.total - self.done) / speed if speed > 0 else None
        return {"id": self.id, "direction": self.direction, "name": self.name, "peer": self.peer,
                "done": self.done, "total": self.total, "state": self.state, "error": self.error,
                "speed": int(speed), "eta": int(left) if left is not None else None}

    def _emit(self, force=False):
        now = time.monotonic()
        if not force and now - self._last_emit < EMIT_INTERVAL:
            return
        self._last_emit = now
        self._samples.append((now, self.done))
        while len(self._samples) > 2 and now - self._samples[0][0] > SPEED_WINDOW:
            self._samples.popleft()
        self._registry._publish(self.snapshot())


class TransferRegistry:
    def __init__(self, sink=None):
        self.sink = sink                # callable(snapshot)
        self._active = {}
        self._lock = threading.Lock()

    def create(self, direction, name='', peer='', total=0, state='queued', transfer_id=None):
        transfer = Transfer(self, direction, name, peer, total, state, transfer_id)
        with self._lock:
            self._active[transfer.id] = transfer
        transfer._emit(force=True)
        return transfer

    def cancel(self, transfer_id):
        with self._lock:
            transfer = self._active.get(transfer_id)
        if transfer:
            transfer.cancel()
        return bool(transfer)

    def active(self):
        with self._lock:
            return [t.snapshot() for t in self._active.values()]

    def _forget(self, transfer_id):
        with self._lock:
            self._active.pop(transfer_id, None)

    def _publish(self, snapshot):
        if self.sink:
            try:
                self.sink(snapshot)
            except Exception as exc:
                print(f"[Transfer] ui error: {exc}")
