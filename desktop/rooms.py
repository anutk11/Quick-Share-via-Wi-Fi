"""
חדרים: קבוצה עם צ'אט, שיתוף מסך וצפייה משותפת בסרט, שאפשר להצטרף אליה מהתוכנה או מכל דפדפן.

החדר יושב בשרת "שיתוף בדפדפן" של המחשב שפתח אותו. השרת מעביר רק הודעות קטנות (צ'אט, ותיאום
החיבור). הווידאו של שיתוף מסך עובר ישירות בין הדפדפנים (WebRTC), מוצפן, בלי לעבור דרך השרת.
בצפייה משותפת כל משתתף מוריד את קובץ הסרט עצמו מהמחשב המארח, והשרת רק מסנכרן ניגון ועצירה,
ולכן אין קידוד מחדש ואין השהיות גם כשצופים חמישה מחשבים.
"""
import ipaddress
import json
import os
import queue
import re
import secrets
import threading
import time

MAX_MESSAGES = 200
MAX_TEXT = 2000
MAX_MEMBERS = 30
MAX_SIGNAL_BYTES = 64 * 1024
QUEUE_LIMIT = 1000
LEAVE_GRACE = 8           # שניות: רענון דף או ניתוק רגעי לא מוציאים מהחדר
HEARTBEAT = 15
VIDEO_TYPES = {'.mp4': 'video/mp4', '.m4v': 'video/mp4', '.webm': 'video/webm', '.mkv': 'video/x-matroska',
               '.mov': 'video/mp4', '.ogv': 'video/ogg'}

_MDNS = re.compile(r'\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.local\b', re.I)


def now_ms():
    return int(time.time() * 1000)


def is_local(ip):
    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False


class Member:
    def __init__(self, name, ip, app):
        self.id = secrets.token_hex(6)
        self.token = secrets.token_urlsafe(16)
        self.name = name
        self.ip = ip
        self.app = app              # מצטרף מהתוכנה (יכול לשתף מסך גם כשהוא אורח)
        self.queue = queue.Queue()
        self.connected = 0          # כמה זרמי אירועים פתוחים
        self.left_at = time.monotonic()

    def public(self):
        return {"id": self.id, "name": self.name, "app": self.app}


class Room:
    def __init__(self, name, host_name):
        self.id = secrets.token_hex(4)
        self.key = secrets.token_urlsafe(12)
        self.name = name
        self.host_name = host_name
        self.created = now_ms()
        self.members = {}
        self.messages = []
        self.share = None           # {"by": member_id, "mode": "movie"|"detail"}
        self.watch = None           # {"name","path","version","playing","position","at"}
        self.lock = threading.RLock()

    # ------------------------- חברים -------------------------
    def join(self, name, ip, app=False):
        with self.lock:
            self._expire()
            if len(self.members) >= MAX_MEMBERS:
                return None
            name = clean_name(name) or 'אורח'
            member = Member(name, ip, app)
            self.members[member.id] = member
            self._broadcast({"type": "joined", "member": member.public()}, skip=member.id)
            return member

    def leave(self, member_id):
        with self.lock:
            member = self.members.pop(member_id, None)
            if not member:
                return
            member.queue.put(None)
            if self.share and self.share["by"] == member_id:
                self.share = None
                self._broadcast({"type": "share", "share": None})
            self._broadcast({"type": "left", "id": member_id})

    def _expire(self):
        """מי שהתנתק ולא חזר תוך כמה שניות יוצא מהחדר."""
        limit = time.monotonic() - LEAVE_GRACE
        for m in list(self.members.values()):
            if not m.connected and m.left_at < limit:
                self.leave(m.id)

    def auth(self, member_id, token):
        member = self.members.get(member_id or '')
        if member and token and secrets.compare_digest(member.token, token):
            return member
        return None

    def state(self, member):
        with self.lock:
            return {"room": {"id": self.id, "name": self.name, "host": self.host_name},
                    "me": {"id": member.id, "token": member.token, "name": member.name},
                    "members": [m.public() for m in self.members.values()],
                    "messages": self.messages[-80:], "share": self.share,
                    "watch": self._watch_public(), "t": now_ms()}

    # ------------------------- אירועים -------------------------
    def _broadcast(self, event, skip=None):
        for m in list(self.members.values()):
            if m.id != skip:
                self._deliver(m, event)

    def _deliver(self, member, event):
        if member.queue.qsize() > QUEUE_LIMIT:      # דפדפן תקוע: לא נצבור לו זיכרון בלי סוף
            self.leave(member.id)
            return
        member.queue.put(event)

    def handle(self, member, data):
        """פעולה של משתתף. מחזיר תשובה (dict) או None אם הבקשה לא תקינה."""
        kind = data.get("kind")
        with self.lock:
            if kind == "chat":
                text = str(data.get("text") or "").strip()[:MAX_TEXT]
                if not text:
                    return None
                msg = {"id": secrets.token_hex(5), "from": member.id, "name": member.name, "text": text, "t": now_ms()}
                self.messages = (self.messages + [msg])[-MAX_MESSAGES:]
                self._broadcast({"type": "chat", "message": msg})
                return {"ok": True}

            if kind == "signal":
                target = self.members.get(str(data.get("to") or ''))
                payload = data.get("data")
                text = json.dumps(payload)
                if not target or len(text) > MAX_SIGNAL_BYTES:
                    return None
                if not is_local(member.ip):
                    # דפדפן רגיל מסתיר את הכתובת שלו מאחורי שם .local, שלא תמיד מתורגם בנקודה חמה.
                    # השרת יודע מאיזו כתובת הגיעה הבקשה, ומחליף בה.
                    payload = json.loads(_MDNS.sub(member.ip, text))
                self._deliver(target, {"type": "signal", "from": member.id, "data": payload})
                return {"ok": True}

            if kind == "share":
                if data.get("on"):
                    if self.share and self.share["by"] != member.id and self.share["by"] in self.members:
                        return {"ok": False, "error": "busy", "by": self.members[self.share["by"]].name}
                    mode = "detail" if data.get("mode") == "detail" else "movie"
                    self.share = {"by": member.id, "mode": mode, "name": member.name}
                elif self.share and self.share["by"] == member.id:
                    self.share = None
                else:
                    return {"ok": True}
                self._broadcast({"type": "share", "share": self.share})
                return {"ok": True}

            if kind == "watch":
                return self._watch_action(member, data)

            if kind == "rename":
                name = clean_name(data.get("name"))
                if not name:
                    return None
                member.name = name
                self._broadcast({"type": "renamed", "id": member.id, "name": name})
                return {"ok": True}
        return None

    # ------------------------- צפייה משותפת -------------------------
    def set_video(self, path):
        with self.lock:
            version = (self.watch or {}).get("version", 0) + 1
            self.watch = {"name": os.path.basename(path), "path": path, "version": version,
                          "playing": False, "position": 0.0, "at": now_ms(), "by": self.host_name,
                          "subs": find_subtitles(path) is not None}
            self._broadcast({"type": "watch", "watch": self._watch_public()})

    def stop_video(self):
        with self.lock:
            self.watch = None
            self._broadcast({"type": "watch", "watch": None})

    def _watch_action(self, member, data):
        if not self.watch:
            return None
        if int(data.get("version") or 0) != self.watch["version"]:
            return {"ok": False}
        action = data.get("action")
        try:
            position = max(0.0, float(data.get("position") or 0))
        except (TypeError, ValueError):
            return None
        if action not in ("play", "pause", "seek"):
            return None
        if action == "play":
            self.watch["playing"] = True
        elif action == "pause":
            self.watch["playing"] = False
        self.watch.update(position=position, at=now_ms(), by=member.name)
        self._broadcast({"type": "watch", "watch": self._watch_public(), "action": action})
        return {"ok": True}

    def _watch_public(self):
        if not self.watch:
            return None
        return {k: v for k, v in self.watch.items() if k != "path"}


class RoomHub:
    def __init__(self, host_name=lambda: 'מארח'):
        self.rooms = {}
        self.host_name = host_name
        self.pick_video = None      # callable() -> נתיב, נקרא בבקשה מהמחשב המארח בלבד
        self.lock = threading.Lock()

    def create(self, name):
        room = Room(clean_name(name, 60) or 'קבוצה', self.host_name())
        with self.lock:
            self.rooms[room.id] = room
        return room

    def get(self, room_id, key):
        room = self.rooms.get(room_id or '')
        if room and key and secrets.compare_digest(room.key, key):
            return room
        return None

    def delete(self, room_id):
        with self.lock:
            room = self.rooms.pop(room_id, None)
        if room:
            with room.lock:
                room._broadcast({"type": "closed"})
                for m in list(room.members.values()):
                    m.queue.put(None)

    def close_all(self):
        for room_id in list(self.rooms):
            self.delete(room_id)

    def summary(self):
        return [{"id": r.id, "name": r.name, "key": r.key, "members": len(r.members),
                 "sharing": bool(r.share), "watching": (r.watch or {}).get("name")} for r in self.rooms.values()]

    # ------------------------- HTTP -------------------------
    def serve(self, handler, method, parts, query, page_html, serve_file):
        """
        parts: רכיבי הנתיב אחרי /room. מחזיר True אם הבקשה טופלה.
        page_html(room) -> bytes ; serve_file(handler, path, content_type)
        """
        room = self.get(parts[0] if parts else None, query.get('k'))
        if not room:
            _json(handler, {"error": "not_found"}, 404)
            return True
        action = parts[1] if len(parts) > 1 else ''
        ip = handler.client_address[0]

        if method == 'GET' and action == '':
            body = page_html(room)
            handler.send_response(200)
            handler.send_header('Content-Type', 'text/html; charset=utf-8')
            handler.send_header('Content-Length', str(len(body)))
            handler.send_header('Cache-Control', 'no-store')
            handler.end_headers()
            handler.wfile.write(body)
            return True

        if method == 'POST' and action == 'join':
            data = _read_json(handler) or {}
            member = room.join(data.get("name"), ip, app=bool(data.get("app")))
            if not member:
                _json(handler, {"error": "full"}, 429)
            else:
                _json(handler, room.state(member))
            return True

        if action == 'ping':
            _json(handler, {"t": now_ms()})
            return True

        if method == 'GET' and action in ('video', 'subs'):
            watch = room.watch
            if not watch or not os.path.isfile(watch["path"]):
                _json(handler, {"error": "no_video"}, 404)
            elif action == 'video':
                ext = os.path.splitext(watch["path"])[1].lower()
                serve_file(handler, watch["path"], VIDEO_TYPES.get(ext, 'application/octet-stream'))
            else:
                vtt = subtitles_vtt(watch["path"])
                body = (vtt or 'WEBVTT\n').encode('utf-8')
                handler.send_response(200 if vtt else 404)
                handler.send_header('Content-Type', 'text/vtt; charset=utf-8')
                handler.send_header('Content-Length', str(len(body)))
                handler.end_headers()
                handler.wfile.write(body)
            return True

        member = room.auth(query.get('m'), query.get('token'))
        if not member:
            _json(handler, {"error": "auth"}, 403)
            return True

        if method == 'GET' and action == 'events':
            self._stream(handler, room, member)
            return True

        if method == 'POST' and action == 'send':
            reply = room.handle(member, _read_json(handler) or {})
            _json(handler, reply or {"error": "bad_request"}, 200 if reply else 400)
            return True

        if method == 'POST' and action == 'leave':
            room.leave(member.id)
            _json(handler, {"ok": True})
            return True

        if method == 'POST' and action == 'pick-video':
            # רק המחשב המארח בוחר קובץ מהדיסק שלו
            if not is_local(ip) or not self.pick_video:
                _json(handler, {"error": "forbidden"}, 403)
                return True
            path = self.pick_video()
            if path and os.path.isfile(path):
                room.set_video(path)
                _json(handler, {"ok": True})
            else:
                _json(handler, {"ok": False})
            return True

        if method == 'POST' and action == 'stop-video':
            if not is_local(ip):
                _json(handler, {"error": "forbidden"}, 403)
            else:
                room.stop_video()
                _json(handler, {"ok": True})
            return True

        _json(handler, {"error": "not_found"}, 404)
        return True

    @staticmethod
    def _stream(handler, room, member):
        """אירועים לדפדפן (Server-Sent Events): חיבור אחד פתוח, השרת כותב כשיש משהו חדש."""
        handler.close_connection = True
        handler.send_response(200)
        handler.send_header('Content-Type', 'text/event-stream; charset=utf-8')
        handler.send_header('Cache-Control', 'no-store')
        handler.send_header('X-Accel-Buffering', 'no')
        handler.end_headers()
        with room.lock:
            member.connected += 1
            # זרם חדש לאותו משתתף (רענון): אירועים ישנים שלא נקראו נשארים בתור ויישלחו עכשיו
        try:
            handler.wfile.write(b'retry: 2000\n\n')
            handler.wfile.flush()
            while True:
                try:
                    event = member.queue.get(timeout=HEARTBEAT)
                except queue.Empty:
                    handler.wfile.write(b': ping\n\n')
                    handler.wfile.flush()
                    continue
                if event is None:
                    return
                event = dict(event, t=now_ms())     # אותו אירוע נשלח לכולם; לא משנים את המקור
                handler.wfile.write(b'data: ' + json.dumps(event, ensure_ascii=False).encode('utf-8') + b'\n\n')
                handler.wfile.flush()
        except (OSError, ValueError):
            pass
        finally:
            with room.lock:
                member.connected -= 1
                member.left_at = time.monotonic()
            threading.Timer(LEAVE_GRACE + 0.5, lambda: _expire_safe(room)).start()


def _expire_safe(room):
    with room.lock:
        room._expire()


def clean_name(value, limit=40):
    text = re.sub(r'[\x00-\x1f\u202a-\u202e\u2066-\u2069]', '', str(value or '')).strip()
    return text[:limit]


def _read_json(handler, limit=MAX_SIGNAL_BYTES + 4096):
    try:
        length = int(handler.headers.get('Content-Length') or 0)
        if not 0 < length <= limit:
            return None
        data = json.loads(handler.rfile.read(length).decode('utf-8'))
        return data if isinstance(data, dict) else None
    except (ValueError, OSError):
        return None


def _json(handler, data, status=200):
    body = json.dumps(data, ensure_ascii=False).encode('utf-8')
    handler.send_response(status)
    handler.send_header('Content-Type', 'application/json; charset=utf-8')
    handler.send_header('Content-Length', str(len(body)))
    handler.send_header('Cache-Control', 'no-store')
    handler.end_headers()
    handler.wfile.write(body)


# ------------------------- כתוביות -------------------------
def find_subtitles(path):
    base = os.path.splitext(path)[0]
    for ext in ('.vtt', '.srt', '.he.srt', '.heb.srt'):
        if os.path.isfile(base + ext):
            return base + ext
    return None


def subtitles_vtt(path):
    """קובץ כתוביות באותו שם כמו הסרט (.srt או .vtt), כ-WebVTT שהדפדפן מבין."""
    sub = find_subtitles(path)
    if not sub:
        return None
    raw = open(sub, 'rb').read(5 * 1024 * 1024)
    for encoding in ('utf-8-sig', 'cp1255', 'latin-1'):
        try:
            text = raw.decode(encoding)
            break
        except UnicodeDecodeError:
            continue
    text = text.replace('\r\n', '\n').replace('\r', '\n')
    if sub.endswith('.vtt'):
        return text
    # SRT: פסיק לפני האלפיות במקום נקודה, ובלי כותרת
    text = re.sub(r'(\d{2}:\d{2}:\d{2}),(\d{3})', r'\1.\2', text)
    return 'WEBVTT\n\n' + text.strip() + '\n'
