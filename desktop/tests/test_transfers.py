"""התקדמות, ביטול, סיבות כישלון ושליחת תיקיות בזרימה."""
import os
import socket
import threading
import time
import zipfile

import pytest

import socket_manager
import sources
from socket_manager import SocketManager
from sources import FolderSource
from test_socket import sender, server, wait_for  # noqa: F401


def collect(manager):
    events = []
    manager.transfers.sink = events.append
    return events


def zip_of(source, path):
    data = b''.join(source.chunks())
    assert len(data) == source.size             # הגודל שהוכרז מראש חייב להיות מדויק
    path.write_bytes(data)
    return zipfile.ZipFile(path)


def test_streamed_zip_is_valid(tmp_path):
    folder = tmp_path / 'שיעורים'
    (folder / 'ריקה').mkdir(parents=True)
    contents = {}
    for size in (0, 1, 65535, 65536, 262140, 262141, 700_001):
        contents[f'{size}.bin'] = os.urandom(size)
        (folder / f'{size}.bin').write_bytes(contents[f'{size}.bin'])
    with zip_of(FolderSource(str(folder)), tmp_path / 'z.zip') as z:
        assert z.testzip() is None
        assert 'שיעורים/ריקה/' in z.namelist()
        for name, data in contents.items():
            assert z.read(f'שיעורים/{name}') == data


def test_old_dates_and_locked_files_do_not_fail_the_folder(server, tmp_path, monkeypatch):  # noqa: F811
    folder = tmp_path / 'F'
    folder.mkdir()
    for name in ('old.txt', 'locked.txt', 'ok.txt'):
        (folder / name).write_text(name)
    os.utime(folder / 'old.txt', (0, 0))
    real_open = open

    def fake_open(path, *args, **kwargs):
        if str(path).endswith('locked.txt'):
            raise PermissionError('in use')
        return real_open(path, *args, **kwargs)
    monkeypatch.setattr(sources, 'open', fake_open, raising=False)
    source = FolderSource(str(folder))
    assert source.skipped == ['locked.txt']
    assert sender(tmp_path).send_data('127.0.0.1', 'folder', str(folder), 's', 'n', port=server.port, source=source)
    assert sorted(os.listdir(server.received[0][1])) == ['ok.txt', 'old.txt']


def test_folder_is_prepared_before_connecting(server, tmp_path, monkeypatch):  # noqa: F811
    """הבאג המקורי: החיבור נפתח לפני הדחיסה, והמקבל ניתק אחרי שתי דקות של שקט."""
    folder = tmp_path / 'F'
    folder.mkdir()
    (folder / 'a').write_text('a')
    connections = []
    original = server._handle_client
    monkeypatch.setattr(server, '_handle_client', lambda c, a: (connections.append(time.time()), original(c, a)))
    ready = []

    class Slow(FolderSource):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            time.sleep(0.4)
            ready.append(time.time())
    monkeypatch.setattr(socket_manager, 'FolderSource', Slow)
    assert sender(tmp_path).send_data('127.0.0.1', 'folder', str(folder), 's', 'n', port=server.port)
    assert connections[0] >= ready[0]


def test_progress_is_by_time_not_percent(server, tmp_path):  # noqa: F811
    """בקובץ ענק אחוז אחד הוא עשרות MB; העדכון חייב להגיע גם לפני שהושלם אחוז."""
    got = collect(server)
    total = 4 * 1024 ** 3
    import json
    import struct
    header = json.dumps({"type": "file", "size": total, "filename": "big", "sender_id": "s"}).encode()
    c = socket.create_connection(('127.0.0.1', server.port))
    c.sendall(struct.pack('>I', len(header)) + header)
    for _ in range(8):
        c.sendall(b'x' * 200_000)
        time.sleep(0.1)
    moving = [e for e in got if 0 < e['done'] < total // 100]
    c.close()
    assert len(moving) >= 2
    assert moving[-1]['speed'] > 0 and moving[-1]['eta'] > 0
    assert wait_for(lambda: got[-1]['state'] == 'failed')


def test_send_reports_all_stages(server, tmp_path):  # noqa: F811
    s = sender(tmp_path)
    sent, received = collect(s), collect(server)
    f = tmp_path / 'f.bin'
    f.write_bytes(os.urandom(500_000))
    assert s.send_data('127.0.0.1', 'file', str(f), 's', 'n', port=server.port)
    assert [e['state'] for e in sent if e['state'] != 'sending'] == ['queued', 'connecting', 'finishing', 'done']
    assert sent[-1]['done'] == 500_000
    assert received[0]['state'] == 'receiving' and received[-1]['state'] == 'done'


class Endless:
    size = 10 * 1024 ** 3
    skipped = ()

    def chunks(self, skip=0):
        while True:
            yield b'x' * 65536


@pytest.mark.parametrize('side', ['send', 'receive'])
def test_cancel_from_either_side(server, tmp_path, side):  # noqa: F811
    s = sender(tmp_path)
    result = {}

    def run():
        result['ok'] = s.send_data('127.0.0.1', 'file', 'big.bin', 's', 'n', port=server.port, source=Endless())
        result['error'] = s.last_send_error
    worker = threading.Thread(target=run)
    worker.start()
    manager = s if side == 'send' else server
    assert wait_for(lambda: any(t['done'] for t in manager.transfers.active()))
    manager.transfers.cancel(manager.transfers.active()[0]['id'])
    worker.join(10)
    assert result == {'ok': False, 'error': 'cancelled' if side == 'send' else 'peer_cancelled'}
    assert wait_for(lambda: not os.listdir(server.save_dir))     # לא נשאר קובץ חלקי


def test_reject_reason_reaches_sender_mid_transfer(server, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setattr(socket_manager, '_free_disk_bytes', lambda path: 1)
    s = sender(tmp_path)
    assert not s.send_data('127.0.0.1', 'file', 'big.bin', 's', 'n', port=server.port, source=Endless())
    assert s.last_send_error == 'space'


def test_crash_on_receiver_is_not_reported_as_success(server, tmp_path):  # noqa: F811
    def broken(*args):
        raise RuntimeError('database is locked')
    server.set_callback(broken)
    s = sender(tmp_path)
    assert not s.send_data('127.0.0.1', 'text', 'hi', 's', 'n', port=server.port, expect_ack=True)
