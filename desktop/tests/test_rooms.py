"""קבוצות: הצטרפות, צ'אט, תיאום שיתוף מסך וצפייה משותפת, דרך השרת האמיתי."""
import json
import os
import threading
import urllib.error
import urllib.request

import pytest

from web_share import WebShareManager


@pytest.fixture
def share(tmp_path):
    s = WebShareManager(host_ip_provider=lambda: '127.0.0.1', port=18900, upload_dir=str(tmp_path / 'up'))
    s.start()
    yield s
    s.stop()


def base(share, room):
    return f"http://127.0.0.1:{share._actual_port}/room/{room.id}"


def call(url, body=None, method=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method or ('POST' if data is not None else 'GET'))
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.loads(r.read())


def join(share, room, name, app=False):
    st = call(f"{base(share, room)}/join?k={room.key}", {"name": name, "app": app})
    return st, f"?k={room.key}&m={st['me']['id']}&token={st['me']['token']}"


class Events:
    def __init__(self, url):
        self.items = []
        self.r = urllib.request.urlopen(url, timeout=10)
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        try:
            for line in self.r:
                if line.startswith(b'data: '):
                    self.items.append(json.loads(line[6:]))
        except Exception:
            pass

    def wait(self, test, timeout=5):
        import time
        end = time.time() + timeout
        while time.time() < end:
            found = [e for e in self.items if test(e)]
            if found:
                return found[-1]
            time.sleep(0.02)
        raise AssertionError(f"no event; got {self.items}")


def test_page_and_wrong_key(share):
    room = share.rooms.create('חברותא </script>')
    with urllib.request.urlopen(f"{base(share, room)}?k={room.key}") as r:
        page = r.read().decode()
    assert '"name": "חברותא <\\/script>"' in page and '/*ROOM*/null' not in page
    with pytest.raises(urllib.error.HTTPError):
        urllib.request.urlopen(f"{base(share, room)}?k=wrong")


def test_chat_and_members(share):
    room = share.rooms.create('ח')
    a, qa = join(share, room, 'אבי')
    ev = Events(f"{base(share, room)}/events{qa}")
    b, qb = join(share, room, 'בני\u202e')
    assert ev.wait(lambda e: e['type'] == 'joined')['member']['name'] == 'בני'
    call(f"{base(share, room)}/send{qb}", {"kind": "chat", "text": "שלום"})
    msg = ev.wait(lambda e: e['type'] == 'chat')['message']
    assert msg['name'] == 'בני' and msg['text'] == 'שלום'
    with pytest.raises(urllib.error.HTTPError):
        call(f"{base(share, room)}/send?k={room.key}&m={b['me']['id']}&token=bad", {"kind": "chat", "text": "x"})
    c, _ = join(share, room, 'ג')
    assert [m['text'] for m in c['messages']] == ['שלום']


def test_one_presenter_and_signal_relay(share):
    room = share.rooms.create('ח')
    a, qa = join(share, room, 'א', app=True)
    b, qb = join(share, room, 'ב')
    eb = Events(f"{base(share, room)}/events{qb}")
    assert call(f"{base(share, room)}/send{qa}", {"kind": "share", "on": True, "mode": "movie"})['ok']
    assert eb.wait(lambda e: e['type'] == 'share')['share']['by'] == a['me']['id']
    busy = call(f"{base(share, room)}/send{qb}", {"kind": "share", "on": True})
    assert busy == {"ok": False, "error": "busy", "by": "א"}
    cand = {"candidate": "candidate:1 1 udp 2122260223 1f0b2c3d-aaaa-bbbb-cccc-0123456789ab.local 50000 typ host"}
    call(f"{base(share, room)}/send{qa}", {"kind": "signal", "to": b['me']['id'], "data": {"type": "ice", "candidate": cand}})
    got = eb.wait(lambda e: e['type'] == 'signal')
    # מהמחשב המארח (127.0.0.1) לא מחליפים: שם הכתובות האמיתיות כבר גלויות
    assert got['from'] == a['me']['id'] and '.local' in got['data']['candidate']['candidate']


def test_mdns_name_is_replaced_for_remote_browsers(share):
    room = share.rooms.create('ח')
    a, _ = join(share, room, 'א')
    member = room.join('רחוק', '192.168.137.55')
    room.handle(member, {"kind": "signal", "to": a['me']['id'],
                         "data": {"sdp": "a=candidate:1 1 udp 1 1f0b2c3d-aaaa-bbbb-cccc-0123456789ab.local 5 typ host"}})
    q = room.members[a['me']['id']].queue
    event = next(e for e in iter(q.get_nowait, None) if e['type'] == 'signal')
    assert '192.168.137.55 5 typ host' in event['data']['sdp']


def test_presenter_leaving_ends_share(share):
    room = share.rooms.create('ח')
    a, qa = join(share, room, 'א')
    b, qb = join(share, room, 'ב')
    eb = Events(f"{base(share, room)}/events{qb}")
    call(f"{base(share, room)}/send{qa}", {"kind": "share", "on": True})
    call(f"{base(share, room)}/leave{qa}", {})
    eb.wait(lambda e: e['type'] == 'share' and e['share'] is None)
    assert room.share is None


def test_watch_together(share, tmp_path):
    room = share.rooms.create('ח')
    movie = tmp_path / 'סרט.mp4'
    movie.write_bytes(os.urandom(100_000))
    (tmp_path / 'סרט.srt').write_bytes('1\n00:00:01,500 --> 00:00:03,000\nשלום\n'.encode('cp1255'))
    share.rooms.pick_video = lambda: str(movie)
    a, qa = join(share, room, 'א')
    b, qb = join(share, room, 'ב')
    assert call(f"{base(share, room)}/pick-video{qa}", {})['ok']          # מ-127.0.0.1: מותר
    assert room.watch['name'] == 'סרט.mp4' and 'path' not in b and room.watch['subs']
    req = urllib.request.Request(f"{base(share, room)}/video?k={room.key}", headers={'Range': 'bytes=10-19'})
    with urllib.request.urlopen(req) as r:
        assert r.status == 206 and r.read() == movie.read_bytes()[10:20]
    with urllib.request.urlopen(f"{base(share, room)}/subs?k={room.key}") as r:
        assert r.read().decode() == 'WEBVTT\n\n1\n00:00:01.500 --> 00:00:03.000\nשלום\n'
    eb = Events(f"{base(share, room)}/events{qb}")
    call(f"{base(share, room)}/send{qa}", {"kind": "watch", "action": "play", "position": 12.5, "version": 1})
    w = eb.wait(lambda e: e['type'] == 'watch')
    assert w['watch']['playing'] and w['watch']['position'] == 12.5 and w['action'] == 'play' and 'path' not in w['watch']
    stale = call(f"{base(share, room)}/send{qa}", {"kind": "watch", "action": "pause", "position": 1, "version": 0})
    assert stale == {"ok": False}


def test_only_host_picks_files(share):
    room = share.rooms.create('ח')
    member = room.join('רחוק', '192.168.137.55')
    called = []
    share.rooms.pick_video = lambda: called.append(1)

    class Fake:
        client_address = ('192.168.137.55', 1)
        headers = {}

        def send_response(self, code):
            self.code = code
        send_header = end_headers = lambda *a: None

        class wfile:
            write = staticmethod(lambda b: None)
    h = Fake()
    share.rooms.serve(h, 'POST', [room.id, 'pick-video'], {'k': room.key, 'm': member.id, 'token': member.token}, None, None)
    assert h.code == 403 and not called


def test_closing_sharing_closes_rooms(share):
    room = share.rooms.create('ח')
    _, qa = join(share, room, 'א')
    ev = Events(f"{base(share, room)}/events{qa}")
    share.stop()
    ev.wait(lambda e: e['type'] == 'closed')
