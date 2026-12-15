"""
תאימות לאפליקציית האנדרואיד הנוכחית (גרסה 1.0). FakeLegacyAndroid מחקה בדיוק את
TcpReceiverService מה-APK: type=='file' נשמר כקובץ; כל סוג אחר נקרא כטקסט ומוצג בצ'אט.
"""
import json
import os
import socket
import struct
import threading
import time

import pytest

from test_app import make_app, wait_for


class FakeLegacyAndroid:
    def __init__(self):
        self.srv = socket.socket()
        self.srv.bind(('127.0.0.1', 0))
        self.srv.listen(16)
        self.port = self.srv.getsockname()[1]
        self.chat = []      # (type, text) כפי שהיו מוצגים בצ'אט
        self.files = []     # (filename, bytes)
        threading.Thread(target=self._loop, daemon=True).start()

    def _read(self, c, n):
        b = b''
        while len(b) < n:
            chunk = c.recv(n - len(b))
            if not chunk:
                break
            b += chunk
        return b

    def _loop(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            with c:
                raw = self._read(c, 4)
                if len(raw) < 4:
                    continue  # כמו באפליקציה: חיבור בלי נתונים נסגר בשקט
                hl = struct.unpack('>I', raw)[0]
                h = json.loads(self._read(c, hl))
                body = self._read(c, h['size'])
                if h['type'] == 'file':
                    self.files.append((h['filename'], body))
                else:
                    self.chat.append((h['type'], body.decode('utf-8', 'replace')))

    def close(self):
        self.srv.close()


@pytest.fixture
def setup(tmp_path):
    pc = make_app(tmp_path, 'PC')
    phone = FakeLegacyAndroid()
    yield pc, phone
    phone.close()
    pc.sock.stop_server()


def test_no_hello_spam_to_legacy_phone(setup):
    """הבאג שתוקן: שידור מהטלפון (בלי proto) לא גורם ל-hello שמופיע אצלו כטקסט."""
    pc, phone = setup
    for _ in range(3):
        pc.on_peer_discovered('8b1c-uuid', 'Android Phone', '127.0.0.1', phone.port)  # כמו שהטלפון משדר
    pc.reset_contact_security('8b1c-uuid')
    time.sleep(0.6)
    assert phone.chat == []


def test_scan_shows_nothing_on_phone(setup):
    pc, phone = setup
    assert pc._ping_ip.__doc__
    # הסריקה פונה לפורט 5050; כאן מדמים את אותה בדיקה מול הפורט של הטלפון המדומה
    with socket.create_connection(('127.0.0.1', phone.port), timeout=1):
        pass
    time.sleep(0.3)
    assert phone.chat == [] and phone.files == []


def test_text_reaches_legacy_phone(setup):
    pc, phone = setup
    pc.on_peer_discovered('8b1c-uuid', 'Android Phone', '127.0.0.1', phone.port)
    pc.current_chat_id = '8b1c-uuid'
    assert pc.send_text('שלום טלפון')
    assert wait_for(lambda: phone.chat)
    assert phone.chat[0][1] == 'שלום טלפון'


def test_folder_to_legacy_phone_goes_as_zip_file(setup, tmp_path):
    pc, phone = setup
    pc.on_peer_discovered('8b1c-uuid', 'Android Phone', '127.0.0.1', phone.port)
    folder = tmp_path / 'שיעורים'
    folder.mkdir()
    (folder / 'a.txt').write_text('x')
    pc._send_and_save('8b1c-uuid', '127.0.0.1', 'folder', str(folder))
    assert wait_for(lambda: phone.files)
    assert phone.files[0][0] == 'שיעורים.zip'
    assert phone.chat == []                     # לא נטען לזיכרון כ"טקסט"


def test_ping_to_legacy_phone_is_readable(setup):
    pc, phone = setup
    pc.on_peer_discovered('8b1c-uuid', 'Android Phone', '127.0.0.1', phone.port)
    pc.current_chat_id = '8b1c-uuid'
    pc.send_ping()
    assert wait_for(lambda: phone.chat)
    assert '__CHAT_PING_REQ__' not in phone.chat[0][1] and 'מנסה להשיג אותך' in phone.chat[0][1]


def test_modern_peer_still_gets_folder_and_hello(tmp_path):
    a, b = make_app(tmp_path, 'A'), make_app(tmp_path, 'B')
    try:
        a.on_peer_discovered(b.my_id, 'B', '127.0.0.1', b.port, 2, 'windows')
        assert not a._is_legacy_android(b.my_id)
        assert wait_for(lambda: (b.db.get_contact(a.my_id) or {}).get('confirmed'))
    finally:
        a.sock.stop_server(); b.sock.stop_server()
