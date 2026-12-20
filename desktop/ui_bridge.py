"""
גשר בטוח בין תהליכוני הרקע לממשק.

Eel רץ בלולאת gevent אחת, וכתיבה ל-websocket ישירות מתהליכון אחר עלולה להיתקע או לערבב
הודעות כשהחיבור עמוס (בדיוק בזמן העברה גדולה). לכן כל קריאה לממשק נכנסת לתור, והלולאה
של Eel שולחת אותו. עדכוני התקדמות של אותה העברה מתמזגים, כך שהממשק לא מפגר אחריהם.
"""
import queue
import threading
from collections import OrderedDict

import eel

PUMP_INTERVAL = 0.05


class UiBridge:
    def __init__(self):
        self._lock = threading.Lock()
        self._pending = OrderedDict()
        self._serial = 0
        self._pumping = False
        self._calls = queue.Queue()

    def __getattr__(self, name):
        if name.startswith('_'):
            raise AttributeError(name)

        def call(*args):
            if not self._pumping:
                getattr(eel, name)(*args)
                return
            with self._lock:
                if name == 'update_transfer':
                    key = (name, args[0]['id'])
                else:
                    self._serial += 1
                    key = (name, self._serial)
                self._pending[key] = args
        return call

    def _flush(self):
        with self._lock:
            batch, self._pending = self._pending, OrderedDict()
        for (name, _), args in batch.items():
            try:
                # ה-callback הריק גורם ל-Eel לשחרר את ערך ההחזרה במקום לצבור אותו בזיכרון
                getattr(eel, name)(*args)(lambda _value: None)
            except Exception as exc:
                print(f"[UI] {name}: {exc}")

    def _pump(self):
        while True:
            self._flush()
            while not self._calls.empty():
                func, box, done = self._calls.get()
                try:
                    box.append(func())
                except Exception as exc:
                    print(f"[UI] call failed: {exc}")
                    box.append(None)
                done.set()
            eel.sleep(PUMP_INTERVAL)

    def start(self):
        self._pumping = True
        eel.spawn(self._pump)

    def call_in_loop(self, func, timeout=600):
        """מריץ פעולה בתהליכון של הממשק (למשל חלון בחירת קובץ) מתוך תהליכון אחר, ומחכה לתוצאה."""
        if not self._pumping:
            return func()
        box, done = [], threading.Event()
        self._calls.put((func, box, done))
        done.wait(timeout)
        return box[0] if box else None

    def run_blocking(self, func, *args):
        """מריץ פעולה ארוכה (העתקה, סריקת תיקייה) בלי להקפיא את הממשק, ומחזיר את התוצאה."""
        if not self._pumping:
            return func(*args)
        import gevent
        return gevent.get_hub().threadpool.apply(func, args)


ui = UiBridge()
