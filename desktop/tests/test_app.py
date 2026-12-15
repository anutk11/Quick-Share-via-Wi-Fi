"""בדיקות קצה-לקצה: שני מופעים של התוכנה מדברים זה עם זה דרך localhost."""
import json
import os
import time
import urllib.request
import urllib.error

import pytest

import eel
import main
from socket_manager import SocketManager


def wait_for(predicate, timeout=6.0):
    end = time.time() + timeout
    while time.time() < end:
        if predicate():
            return True
        time.sleep(0.03)
    return False


def make_app(tmp_path, name):
    base = tmp_path / name
    base.mkdir()
    app = main.ChatApp(base_dir=str(base), start_services=False)
    app.my_name = name
    app.settings['ask_before_receive'] = False     # לאישור יש בדיקות משלו
    import threading
    threading.Thread(target=app._transfer_worker, daemon=True).start()
    app.sock.start_server()
    app.port = app.sock.port
    app.popups = []
    app._show_ping_popup = lambda n: app.popups.append(n)
    return app


@pytest.fixture
def pair(tmp_path):
    a = make_app(tmp_path, 'A')
    b = make_app(tmp_path, 'B')
    yield a, b
    for app in (a, b):
        app.sock.stop_server()
        app._transfer_queue.put(None)


def both_confirmed(a, b):
    ca, cb = a.db.get_contact(b.my_id), b.db.get_contact(a.my_id)
    return bool(ca and cb and ca['confirmed'] and cb['confirmed'] and ca['secret'] == cb['secret'])


def test_discovery_pairs_both_sides(pair):
    a, b = pair
    a.on_peer_discovered(b.my_id, 'B', '127.0.0.1', b.port, 2)
    assert wait_for(lambda: both_confirmed(a, b))


def test_simultaneous_discovery_converges(pair):
    a, b = pair
    a.on_peer_discovered(b.my_id, 'B', '127.0.0.1', b.port, 2)
    b.on_peer_discovered(a.my_id, 'A', '127.0.0.1', a.port, 2)
    assert wait_for(lambda: both_confirmed(a, b))


def test_message_delivered_after_pairing(pair):
    a, b = pair
    a.on_peer_discovered(b.my_id, 'B', '127.0.0.1', b.port, 2)
    assert wait_for(lambda: both_confirmed(a, b))
    a.current_chat_id = b.my_id
    assert a.send_text('שלום B')
    assert wait_for(lambda: b.db.get_chat_history(a.my_id))
    assert b.db.get_chat_history(a.my_id)[0]['content'] == 'שלום B'


def test_impersonator_is_rejected(pair, tmp_path):
    """מחשב שמכיר רק את ה-id של A (משודר לכולם) לא יכול לשלוח בשמו."""
    a, b = pair
    a.on_peer_discovered(b.my_id, 'B', '127.0.0.1', b.port, 2)
    assert wait_for(lambda: both_confirmed(a, b))
    attacker = SocketManager(port=0, save_dir=str(tmp_path / 'evil'))
    for auth in (None, {'pair_secret': 'f' * 64}, {'secret': 'wrong-secret'}):
        ok = attacker.send_data('127.0.0.1', 'text', 'אני A', a.my_id, 'A', port=b.port, auth=auth)
        assert ok is False
    assert b.db.get_chat_history(a.my_id) == []


def test_spoofed_broadcast_does_not_move_verified_contact(pair):
    a, b = pair
    a.on_peer_discovered(b.my_id, 'B', '127.0.0.1', b.port, 2)
    assert wait_for(lambda: both_confirmed(a, b))
    b.on_peer_discovered(a.my_id, 'A', '10.66.66.66', 6666, 2)   # שידור מזויף
    time.sleep(0.3)
    contact = b.db.get_contact(a.my_id)
    assert contact['ip'] == '127.0.0.1' and contact['port'] == a.port


def test_message_for_other_recipient_rejected(pair):
    """באג 1 (צד השולח): מחשב אחר שקיבל את הכתובת לא יקבל הודעה שלא נועדה לו."""
    a, b = pair
    a.db.add_or_update_contact('old-device', 'Old', '127.0.0.1', b.port)
    a.current_chat_id = 'old-device'
    a._send_and_save('old-device', '127.0.0.1', 'text', 'secret stuff')
    assert a.sock.last_send_error == 'auth'
    assert b.db.get_contacts() == [] or b.db.get_chat_history(a.my_id) == []


def test_incoming_discover_is_silent_and_pairs(pair):
    """בקשת discover (מגרסת ביניים) לא מקפיצה חלון, והמחשבים מכירים זה את זה."""
    a, b = pair
    b._mark_modern(a.my_id)
    assert a.sock.send_data('127.0.0.1', 'discover', '', a.my_id, a.my_name, port=b.port)
    assert wait_for(lambda: both_confirmed(a, b))
    assert b.popups == [] and a.popups == []


def test_ping_still_pops_up(pair):
    a, b = pair
    a.on_peer_discovered(b.my_id, 'B', '127.0.0.1', b.port, 2)
    assert wait_for(lambda: both_confirmed(a, b))
    a.current_chat_id = b.my_id
    a.send_ping()
    assert wait_for(lambda: b.popups == ['A'])


def post_drop(session, path, data):
    import urllib.parse
    url = f"{session['url']}&s={session['id']}&p={urllib.parse.quote(path)}"
    with urllib.request.urlopen(urllib.request.Request(url, data=data, method='POST')) as r:
        return json.load(r)['ok']


def test_dropped_folder_keeps_its_name(pair):
    a, b = pair
    a.drop_server.start()
    a.on_peer_discovered(b.my_id, 'B', '127.0.0.1', b.port, 2)
    assert wait_for(lambda: both_confirmed(a, b))
    data = os.urandom(10_000)
    session = a.drop_begin(b.my_id, 'folder', 'תמונות', len(data))
    assert post_drop(session, 'תמונות/sub/x.bin', data)
    post_drop(session, 'תמונות/../../evil.txt', b'x')
    assert not os.path.exists(os.path.join(a.base_dir, 'evil.txt'))
    assert a.drop_finish(session['id'])
    assert wait_for(lambda: b.db.get_chat_history(a.my_id))
    received = b.db.get_chat_history(a.my_id)[0]
    assert received['type'] == 'folder'
    assert os.path.basename(received['content']) == 'תמונות'
    assert open(os.path.join(received['content'], 'sub', 'x.bin'), 'rb').read() == data
    assert wait_for(lambda: not os.listdir(a.drop_dir))           # הקבצים הזמניים נמחקו


def test_dropped_file_streams_without_temp_copy(pair):
    """קובץ שנגרר מתחיל להגיע למקבל לפני שהדפדפן סיים למסור אותו, ובלי עותק בדיסק."""
    import socket
    from urllib.parse import quote, urlparse
    a, b = pair
    a.drop_server.start()
    a.on_peer_discovered(b.my_id, 'B', '127.0.0.1', b.port, 2)
    assert wait_for(lambda: both_confirmed(a, b))
    data = os.urandom(3_000_000)
    session = a.drop_begin(b.my_id, 'file', 'סרט.bin', len(data))
    url = urlparse(session['url'])
    c = socket.create_connection((url.hostname, url.port))
    c.sendall(f"POST {url.path}?{url.query}&s={session['id']}&p={quote('x')} HTTP/1.0\r\n"
              f"Content-Length: {len(data)}\r\n\r\n".encode() + data[:1_000_000])
    assert wait_for(lambda: any(t['direction'] == 'receive' and t['done'] > 500_000
                                for t in b.sock.transfers.active()))
    assert not os.path.exists(a.drop_dir)
    c.sendall(data[1_000_000:])
    assert b'"ok": true' in c.makefile('rb').read()
    c.close()
    received = b.db.get_chat_history(a.my_id)[0]
    assert os.path.basename(received['content']) == 'סרט.bin'
    assert open(received['content'], 'rb').read() == data


def test_drop_server_requires_token(pair):
    a, _ = pair
    a.drop_server.start()
    with pytest.raises(urllib.error.HTTPError):
        urllib.request.urlopen(urllib.request.Request(a.drop_server.url[:-3] + 'xyz', data=b'x', method='POST'))


def test_failed_text_returns_to_input(pair):
    a, _ = pair
    a.db.add_or_update_contact('gone', 'Gone', '127.0.0.1', 1)
    eel.calls.clear()
    assert a._send_and_save('gone', '127.0.0.1', 'text', 'הודעה חשובה') is False
    assert ('restore_message', ('הודעה חשובה',)) in eel.calls


def test_port_returns_to_default(tmp_path):
    (tmp_path / 'my_identity.json').write_text('{"id": "x", "name": "n", "port": 6123}')
    assert 5050 <= main.ChatApp(base_dir=str(tmp_path), start_services=False).port < 5100


def test_settings_generate_unique_hotspot_credentials(tmp_path):
    a = main.ChatApp(base_dir=str(tmp_path), start_services=False)
    key = a.settings['hotspot_key']
    assert key != 'Yeshiva123' and len(key) >= 8
    saved = json.load(open(tmp_path / 'settings.json', encoding='utf-8'))
    assert saved['hotspot_key'] == key
    a.set_settings({'hotspot_key': 'bad&key"'})
    assert a.settings['hotspot_key'] == key                        # ערך לא תקין לא נשמר
    a.set_settings({'hotspot_key': 'GoodKey123'})
    assert a.settings['hotspot_key'] == 'GoodKey123' and a.net.default_key == 'GoodKey123'


def test_dangerous_file_needs_confirmation(tmp_path, monkeypatch):
    a = main.ChatApp(base_dir=str(tmp_path), start_services=False)
    exe = tmp_path / 'photo.jpg.exe'
    exe.write_bytes(b'MZ')
    opened = []
    monkeypatch.setattr(main.os, 'startfile', lambda p: opened.append(p), raising=False)
    monkeypatch.setattr(a, '_confirm_dangerous', lambda p: False)
    a.open_file(str(exe))
    assert opened == []
    monkeypatch.setattr(a, '_confirm_dangerous', lambda p: True)
    a.open_file(str(exe))
    assert opened == [str(exe)]


def test_on_close_is_idempotent(tmp_path):
    a = main.ChatApp(base_dir=str(tmp_path), start_services=False)
    a.on_close()
    a.on_close()


def test_find_free_port_skips_busy_port():
    import socket
    sock = socket.socket()
    try:
        sock.bind(('0.0.0.0', 0))
        busy = sock.getsockname()[1]
        sock.listen(1)
        assert main.ChatApp._find_free_port(start_port=busy, max_attempts=3) > busy
    finally:
        sock.close()
