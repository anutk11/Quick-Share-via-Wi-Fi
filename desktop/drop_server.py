"""
קליטת קבצים שנגררו לחלון. הדפדפן לא חושף את נתיב הקובץ, ולכן התוכן חייב לעבור דרכו.
בעבר הוא עבר ב-websocket כטקסט base64 ונכתב לדיסק לפני שהשליחה בכלל התחילה. כאן הוא
מגיע ב-HTTP מקומי רגיל, וקובץ בודד מוזרם ישירות למחשב השני בלי עותק זמני.
"""
import hmac
import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse


class DropServer:
    def __init__(self, on_file):
        self._on_file = on_file         # callable(session_id, rel_path, reader, size) -> bool
        self.token = secrets.token_urlsafe(24)
        self._server = None

    def start(self):
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _reply(self, status, ok):
                body = json.dumps({"ok": ok}).encode()
                self.send_response(status)
                # הגישה מוגנת בקוד הסודי; בלי הכותרת הזו הדף (פורט אחר) לא יכול לקרוא את התשובה
                self.send_header('Access-Control-Allow-Origin', '*')
                self.send_header('Access-Control-Allow-Headers', 'Content-Type')
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_OPTIONS(self):
                self._reply(200, True)

            def do_POST(self):
                query = {k: v[0] for k, v in parse_qs(urlparse(self.path).query).items()}
                if not hmac.compare_digest(query.get('t', '').encode(), owner.token.encode()):
                    self._reply(403, False)
                    return
                try:
                    size = int(self.headers.get('Content-Length', ''))
                    ok = size >= 0 and owner._on_file(query.get('s', ''), query.get('p', ''), self.rfile, size)
                except (ValueError, OSError) as exc:
                    print(f"[Drop] {exc}")
                    ok = False
                try:
                    self._reply(200, bool(ok))
                except OSError:
                    pass

        self._server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self._server.daemon_threads = True
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    @property
    def url(self):
        return f"http://127.0.0.1:{self._server.server_address[1]}/drop?t={self.token}" if self._server else None

    def stop(self):
        server, self._server = self._server, None
        if server:
            server.shutdown()
            server.server_close()
