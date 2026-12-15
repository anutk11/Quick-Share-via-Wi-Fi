import os
import threading
import time
import zipfile

import pytest

import socket_manager
from socket_manager import SocketManager


def wait_for(predicate, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        if predicate():
            return True
        time.sleep(0.02)
    return False


@pytest.fixture
def server(tmp_path):
    srv = SocketManager(port=0, save_dir=str(tmp_path / 'staging'))
    srv.received = []
    srv.set_callback(lambda ip, sid, name, t, content, port=None: srv.received.append((t, content)))
    srv.start_server()
    yield srv
    srv.stop_server()


def sender(tmp_path):
    return SocketManager(port=0, save_dir=str(tmp_path / 'sender_staging'))


def test_text_roundtrip(server, tmp_path):
    assert sender(tmp_path).send_data('127.0.0.1', 'text', 'שלום', 'sid', 'name', port=server.port) is True
    assert wait_for(lambda: server.received)
    assert server.received[0] == ('text', 'שלום')


def test_same_filename_does_not_overwrite(server, tmp_path):
    """באג 5: שני קבצים באותו שם נשמרים בנפרד."""
    src_dir = tmp_path / 'src'
    src_dir.mkdir()
    s = sender(tmp_path)
    for body in (b'first', b'second'):
        f = src_dir / 'report.txt'
        f.write_bytes(body)
        assert s.send_data('127.0.0.1', 'file', str(f), 'sid', 'name', port=server.port)
    assert wait_for(lambda: len(server.received) == 2)
    paths = [c for _, c in server.received]
    assert paths[0] != paths[1]
    assert open(paths[0], 'rb').read() == b'first'
    assert open(paths[1], 'rb').read() == b'second'


def test_folder_roundtrip_unique_and_zip_removed(server, tmp_path):
    folder = tmp_path / 'MyFolder'
    (folder / 'sub').mkdir(parents=True)
    (folder / 'a.txt').write_text('A')
    (folder / 'sub' / 'b.txt').write_text('B')
    (folder / 'empty').mkdir()
    s = sender(tmp_path)
    assert s.send_data('127.0.0.1', 'folder', str(folder), 'sid', 'name', port=server.port)
    assert s.send_data('127.0.0.1', 'folder', str(folder), 'sid', 'name', port=server.port)
    assert wait_for(lambda: len(server.received) == 2)
    first, second = (c for _, c in server.received)
    assert os.path.basename(first) == 'MyFolder'
    assert os.path.basename(second) == 'MyFolder (1)'          # לא נמחקה התיקייה הקודמת
    assert open(os.path.join(first, 'sub', 'b.txt')).read() == 'B'
    assert os.path.isdir(os.path.join(first, 'empty'))
    leftovers = [n for n in os.listdir(server.save_dir) if n.endswith('.zip') or n.startswith('.part_')]
    assert leftovers == []                                      # ה-zip נמחק אחרי החילוץ


def test_rejected_before_body_writes_nothing(server, tmp_path):
    server.set_authorize_callback(lambda header, ip: False)
    f = tmp_path / 'x.bin'
    f.write_bytes(os.urandom(1024))
    s = sender(tmp_path)
    assert s.send_data('127.0.0.1', 'file', str(f), 'sid', 'name', port=server.port) is False
    assert s.last_send_error == 'rejected'
    assert os.listdir(server.save_dir) == []
    assert s.send_data('127.0.0.1', 'text', 'hi', 'sid', 'name', port=server.port) is False
    assert server.received == []


def test_truncated_transfer_is_discarded(server):
    import json, socket, struct
    header = json.dumps({"type": "file", "size": 1000, "filename": "cut.bin", "sender_id": "s"}).encode()
    c = socket.create_connection(('127.0.0.1', server.port))
    c.sendall(struct.pack('>I', len(header)) + header + b'x' * 10)
    c.close()
    time.sleep(0.5)
    assert server.received == []
    assert os.listdir(server.save_dir) == []


def test_zip_slip_blocked(server, tmp_path):
    z = tmp_path / 'evil.zip'
    with zipfile.ZipFile(z, 'w') as zf:
        zf.writestr('../../outside.txt', 'bad')
        zf.writestr('ok/inside.txt', 'good')
    target = server._extract_zip_archive(str(z), 'ok')
    assert not (tmp_path / 'outside.txt').exists()
    found = [os.path.join(r, f) for r, _, fs in os.walk(target) for f in fs]
    assert all(os.path.realpath(p).startswith(os.path.realpath(target)) for p in found)


def test_zip_bomb_limit(server, tmp_path, monkeypatch):
    monkeypatch.setattr(socket_manager, 'MAX_EXTRACT_BYTES', 1000)
    z = tmp_path / 'bomb.zip'
    with zipfile.ZipFile(z, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr('bomb/zeros.bin', b'\0' * 100_000)
    with pytest.raises(ValueError):
        server._extract_zip_archive(str(z), 'bomb')
    assert os.listdir(server.save_dir) == []


def test_broadcast_targets_include_hotspot_subnet():
    targets = socket_manager.DiscoveryManager.broadcast_targets()
    assert '255.255.255.255' in targets and '192.168.137.255' in targets
