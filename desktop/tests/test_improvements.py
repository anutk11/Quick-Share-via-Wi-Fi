"""הצפנה, המשך העברה, אישור קבלה, מצב חיבור ושמירה בסגירה."""
import os
import socket
import threading
import time

import pytest

import main
import socket_manager
from secure import KeyExchange, SecureChannelError, SecureConn
from sources import FileSource, FolderSource
from test_app import both_confirmed, make_app, pair, wait_for  # noqa: F401

ALL = socket_manager.CAPS


def connect_pair(a, b):
    a.on_peer_discovered(b.my_id, 'B', '127.0.0.1', b.port, 2, 'windows', ALL)
    assert wait_for(lambda: both_confirmed(a, b))


class Wire:
    """מתווך שמקליט את התעבורה, ויכול לנתק אחרי מספר בתים או לשנות מידע בדרך."""

    def __init__(self, target, cuts=(), tamper_at=None):
        self.target, self.cuts, self.tamper_at = target, list(cuts), tamper_at
        self.seen, self.connections = bytearray(), 0
        self.server = socket.create_server(('127.0.0.1', 0))
        self.port = self.server.getsockname()[1]
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            try:
                client, _ = self.server.accept()
            except OSError:
                return
            self.connections += 1
            limit = self.cuts.pop(0) if self.cuts else None
            upstream = socket.create_connection(('127.0.0.1', self.target))
            threading.Thread(target=self._pump, args=(client, upstream, limit, True), daemon=True).start()
            threading.Thread(target=self._pump, args=(upstream, client, None, False), daemon=True).start()
            del client, upstream        # אחרת החיבור נשאר פתוח ולא נוצר ניתוק אמיתי

    def _pump(self, src, dst, limit, record):
        passed = 0
        try:
            while data := src.recv(65536):
                if record:
                    self.seen += data
                    if self.tamper_at is not None and passed <= self.tamper_at < passed + len(data):
                        data = bytearray(data)
                        data[self.tamper_at - passed] ^= 1
                passed += len(data)
                if limit is not None and passed > limit:
                    break
                dst.sendall(data)
            else:
                dst.shutdown(socket.SHUT_WR)
                return
        except OSError:
            pass
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def close(self):
        self.server.close()


# ------------------------- הצפנה -------------------------
def test_nothing_readable_on_the_wire(pair, tmp_path):  # noqa: F811
    a, b = pair
    wire = Wire(b.port)
    a.on_peer_discovered(b.my_id, 'B', '127.0.0.1', wire.port, 2, 'windows', ALL)
    assert wait_for(lambda: both_confirmed(a, b))       # גם ההיכרות עצמה עוברת במתווך
    secret = a.db.get_contact(b.my_id)['secret']
    a.db.update_contact_address(b.my_id, '127.0.0.1', wire.port)
    f = tmp_path / 'secret-name.txt'
    f.write_text('VERY-PRIVATE-CONTENT')
    assert a._send_and_save(b.my_id, '127.0.0.1', 'text', 'PRIVATE-TEXT')
    a.db.update_contact_address(b.my_id, '127.0.0.1', wire.port)
    assert a._send_and_save(b.my_id, '127.0.0.1', 'file', str(f))
    assert wait_for(lambda: len(b.db.get_chat_history(a.my_id)) == 2)
    assert wire.connections >= 3
    for hidden in (secret, 'PRIVATE-TEXT', 'secret-name', 'VERY-PRIVATE-CONTENT'):
        assert hidden.encode() not in wire.seen
    wire.close()


def test_tampered_record_is_refused():
    left, right = socket.socketpair()
    one, two = KeyExchange(), KeyExchange()
    k1, k2 = one.keys(two.public, b't'), two.keys(one.public, b't')
    assert k1 == k2 and k1 != one.keys(two.public, b't', 'another secret')
    SecureConn(left, *k1).sendall(b'hello')
    raw = bytearray(right.recv(100))
    raw[-1] ^= 1
    left.sendall(bytes(raw))
    with pytest.raises(SecureChannelError):
        SecureConn(right, k2[1], k2[0]).recv(10)


def test_middleman_without_secret_is_rejected(pair):  # noqa: F811
    a, b = pair
    connect_pair(a, b)
    b.db.set_contact_secret(a.my_id, 'x' * 64, 'them', True)      # מישהו אחר בכתובת של B
    assert a._send_and_save(b.my_id, '127.0.0.1', 'text', 'hi') is False
    assert a.sock.last_send_error == 'auth'
    assert b.db.get_chat_history(a.my_id) == []


def test_unencrypted_peer_still_works(pair, monkeypatch):  # noqa: F811
    """האפליקציה לאנדרואיד: גרסה 2 בלי היכולות החדשות."""
    a, b = pair
    monkeypatch.setattr(b, '_learn_caps', lambda header: None)
    monkeypatch.setattr(a, '_caps_of', lambda *args: '')
    monkeypatch.setattr(b, '_caps_of', lambda *args: '')
    a.on_peer_discovered(b.my_id, 'B', '127.0.0.1', b.port, 2)
    assert wait_for(lambda: both_confirmed(a, b))
    assert a._send_and_save(b.my_id, '127.0.0.1', 'text', 'hi')


# ------------------------- המשך העברה -------------------------
@pytest.mark.parametrize('kind', ['file', 'folder'])
def test_cut_transfer_resumes_by_itself(pair, tmp_path, monkeypatch, kind):  # noqa: F811
    monkeypatch.setattr(main, 'RETRY_DELAYS', (0.1,) * 8)
    a, b = pair
    connect_pair(a, b)
    data = os.urandom(8_000_000)
    path = tmp_path / 'big'
    if kind == 'file':
        path.write_bytes(data)
    else:
        path.mkdir()
        (path / 'one.bin').write_bytes(data)
        (path / 'two.txt').write_text('two')
    wire = Wire(b.port, cuts=[3_000_000, 3_000_000])
    a.db.update_contact_address(b.my_id, '127.0.0.1', wire.port)
    assert a._send_and_save(b.my_id, '127.0.0.1', kind, str(path))
    got = b.db.get_chat_history(a.my_id)
    assert len(got) == 1
    target = got[0]['content'] if kind == 'file' else os.path.join(got[0]['content'], 'one.bin')
    assert open(target, 'rb').read() == data
    assert wire.connections == 3
    assert len(wire.seen) < 11_000_000                      # לא נשלח שוב מההתחלה
    assert not [n for n in os.listdir(b.staging_dir) if n.startswith('.')]
    wire.close()


def test_changed_file_starts_over(tmp_path):
    f = tmp_path / 'f'
    f.write_bytes(b'one')
    before = FileSource(str(f)).fid
    f.write_bytes(b'two')
    os.utime(f, (1, 1))
    assert FileSource(str(f)).fid != before
    (tmp_path / 'd').mkdir()
    (tmp_path / 'd' / 'x').write_text('x')
    folder = FolderSource(str(tmp_path / 'd'))
    whole = b''.join(folder.chunks())
    assert b''.join(FolderSource(str(tmp_path / 'd')).chunks(17)) == whole[17:]


def test_lost_receipt_does_not_duplicate(pair, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setattr(main, 'RETRY_DELAYS', (0.1,) * 8)
    a, b = pair
    connect_pair(a, b)
    original, dropped = b.sock._send_ack, []

    def lose_first(conn, ok, reason=None):
        if ok and not dropped:
            dropped.append(1)
            return
        original(conn, ok, reason)
    monkeypatch.setattr(b.sock, '_send_ack', lose_first)
    f = tmp_path / 'f.bin'
    f.write_bytes(os.urandom(100_000))
    assert a._send_and_save(b.my_id, '127.0.0.1', 'file', str(f))
    assert dropped and len(b.db.get_chat_history(a.my_id)) == 1


def test_partial_survives_restart_and_old_ones_are_cleaned(tmp_path):
    keep, old, junk = (tmp_path / n for n in ('.resume_a', '.resume_b', '.part_c'))
    for f in (keep, old, junk):
        f.write_bytes(b'x')
    os.utime(old, (1, 1))
    socket_manager.SocketManager(port=0, save_dir=str(tmp_path))
    assert keep.exists() and not old.exists() and not junk.exists()


# ------------------------- אישור לפני קבלה -------------------------
@pytest.mark.parametrize('answer,arrives', [('reject', False), ('once', True), ('always', True)])
def test_unknown_sender_needs_approval(pair, tmp_path, monkeypatch, answer, arrives):  # noqa: F811
    a, b = pair
    connect_pair(a, b)
    b.settings['ask_before_receive'] = True
    asked = []
    monkeypatch.setattr(main.ui, 'ask_receive', lambda q: (asked.append(q), b.answer_receive(q['id'], answer)), raising=False)
    f = tmp_path / 'f.txt'
    f.write_text('x')
    for _ in range(2):
        assert a._send_and_save(b.my_id, '127.0.0.1', 'file', str(f)) is arrives
    assert asked[0]['name'] == 'f.txt' and asked[0]['size'] == 1
    assert len(asked) == (1 if answer == 'always' else 2)
    if not arrives:
        assert a.sock.last_send_error == 'declined' and os.listdir(b.staging_dir) == []


def test_no_answer_means_no(pair, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setattr(main, 'APPROVAL_TIMEOUT', 0.2)
    a, b = pair
    connect_pair(a, b)
    b.settings['ask_before_receive'] = True
    f = tmp_path / 'f.txt'
    f.write_text('x')
    assert not a._send_and_save(b.my_id, '127.0.0.1', 'file', str(f))


def test_someone_i_wrote_to_is_known(pair, tmp_path):  # noqa: F811
    a, b = pair
    connect_pair(a, b)
    b.settings['ask_before_receive'] = True
    assert b._send_and_save(a.my_id, '127.0.0.1', 'text', 'שלח לי')
    f = tmp_path / 'f.txt'
    f.write_text('x')
    assert a._send_and_save(b.my_id, '127.0.0.1', 'file', str(f))


# ------------------------- מצב חיבור -------------------------
def test_online_follows_broadcasts(pair):  # noqa: F811
    a, b = pair
    a.on_peer_discovered(b.my_id, 'B', '127.0.0.1', b.port, 2)
    assert a.get_contacts()[0]['online'] is True
    a._last_seen[b.my_id] = (time.monotonic() - 60, '127.0.0.1')
    assert a.get_contacts()[0]['online'] is False


# ------------------------- קבצים שלא נשמרו -------------------------
@pytest.mark.parametrize('answer', ['save', 'delete', None])
def test_closing_asks_about_unsaved_files(tmp_path, monkeypatch, answer):
    app = make_app(tmp_path, 'C')
    app.settings['download_dir'] = str(tmp_path / 'out')
    path = os.path.join(app.staging_dir, 'doc.txt')
    open(path, 'w').write('x')
    app.handle_incoming_message('127.0.0.1', 'p', 'P', 'file', path)
    asked = []
    monkeypatch.setattr(app, '_ask_unsaved', lambda names: asked.append(names) or answer)
    app.on_close()
    assert asked == [['doc.txt']]
    assert (tmp_path / 'out' / 'doc.txt').exists() is (answer == 'save')
    assert os.path.exists(path) is (answer is None)


def test_auto_save(tmp_path):
    app = make_app(tmp_path, 'C')
    app.settings.update(auto_save=True, download_dir=str(tmp_path / 'out'))
    path = os.path.join(app.staging_dir, 'doc.txt')
    open(path, 'w').write('x')
    app.handle_incoming_message('127.0.0.1', 'p', 'P', 'file', path)
    message = app.db.get_chat_history('p')[0]
    assert message['saved'] and message['content'] == str(tmp_path / 'out' / 'doc.txt')
    app.sock.stop_server()


def test_only_deliberate_contacts_are_trusted(pair):  # noqa: F811
    """מי שרק שידר ברשת לא נחשב מוכר; מי שנסרק בברקוד או הוזן ידנית כן."""
    import json
    a, _ = pair
    a.on_peer_discovered('stranger', 'S', '10.0.0.5', 5050, 2)
    a.connect_from_qr(json.dumps({'id': 'scanned', 'name': 'Q', 'ip': '10.0.0.6', 'port': 5050}))
    a.add_contact('M', '10.0.0.7')
    assert {c['id']: c['trusted'] for c in a.db.get_contacts()} == \
        {'stranger': False, 'scanned': True, 'manual_10.0.0.7': True}
