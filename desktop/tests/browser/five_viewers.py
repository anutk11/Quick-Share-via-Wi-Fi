# בדיקה ידנית בדפדפן Chrome אמיתי: מארח וארבעה צופים, שיתוף מסך, צ'אט וצפייה משותפת.
# הרצה: python tests/browser/five_viewers.py (צריך playwright, google-chrome ו-/tmp/room/movie.mp4)
import sys, os, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
from web_share import WebShareManager
from playwright.sync_api import sync_playwright
IP = os.popen('hostname -I').read().split()[0]
share = WebShareManager(host_ip_provider=lambda: IP, port=18950, upload_dir='/tmp/room/up')
share.start()
room = share.rooms.create('ערב סרט')
share.rooms.pick_video = lambda: '/tmp/room/movie.mp4'
local = share.room_url(room, local=True); remote = share.room_url(room)
FAKE = """
navigator.mediaDevices.getDisplayMedia = async () => {
  const c = document.createElement('canvas'); c.width = 640; c.height = 360;
  const g = c.getContext('2d');
  (function draw(){ const t = Date.now(); g.fillStyle = '#246'; g.fillRect(0,0,640,360);
    g.fillStyle = '#fff'; g.font = '40px sans-serif'; g.fillText('SHARE ' + (t % 100000), 40, 200);
    for (let i = 0; i < 20; i++) { g.fillStyle = (t >> i) & 1 ? '#fff' : '#000'; g.fillRect(i * 32, 0, 32, 32); }
    requestAnimationFrame(draw); })();
  const s = c.captureStream(30);
  const ac = new AudioContext(); const o = ac.createOscillator(); const d = ac.createMediaStreamDestination(); o.connect(d); o.start();
  s.addTrack(d.stream.getAudioTracks()[0]); return s; };
"""
LAT = """() => { const v = document.getElementById('share-video'); if (!v.videoWidth) return null;
  const c = document.createElement('canvas'); c.width = 640; c.height = 32; const g = c.getContext('2d');
  g.drawImage(v, 0, 0, 640, 360, 0, 0, 640, 360); const px = g.getImageData(0, 0, 640, 32).data; let n = 0;
  for (let i = 0; i < 20; i++) { const k = ((16 * 640) + i * 32 + 16) * 4; if (px[k] > 128) n |= (1 << i); }
  const now = Date.now(); let lat = (now & 0xFFFFF) - n; if (lat < 0) lat += 0x100000; return lat; }"""
errs = []
with sync_playwright() as p:
    host_b = p.chromium.launch(executable_path='/usr/bin/google-chrome', args=['--no-sandbox', '--autoplay-policy=no-user-gesture-required', '--disable-features=WebRtcHideLocalIpsWithMdns'])
    guest_b = p.chromium.launch(executable_path='/usr/bin/google-chrome', args=['--no-sandbox', '--autoplay-policy=no-user-gesture-required'])
    host = host_b.new_page(viewport={'width': 1200, 'height': 720})
    host.add_init_script(FAKE)
    pages = [host]
    host.on('pageerror', lambda e: errs.append(('host', str(e))))
    host.goto(local + '&app=1&name=' + 'המארח')
    for i in range(4):
        g = guest_b.new_context(viewport={'width': 1000, 'height': 650}).new_page()
        g.on('pageerror', lambda e, i=i: errs.append((i, str(e))))
        g.goto(remote)
        g.fill('#join-name', f'צופה {i+1}'); g.click('#join-btn')
        pages.append(g)
    time.sleep(1)
    print('guest can share?', pages[1].evaluate("!!(navigator.mediaDevices && navigator.mediaDevices.getDisplayMedia)"), pages[1].evaluate("document.getElementById('share-btn').disabled"))
    host.click('#share-btn'); t0 = time.time()
    for g in pages[1:]:
        g.wait_for_function("document.getElementById('share-video').videoWidth > 0", timeout=20000)
    print('all 4 viewers see the screen after %.1fs' % (time.time() - t0))
    time.sleep(6)
    for i, g in enumerate(pages[1:]):
        lats = [g.evaluate(LAT) for _ in range(5)]
        st = g.evaluate("window.lastVideoStats && {fps: window.lastVideoStats.framesPerSecond, h: window.lastVideoStats.frameHeight, codec: window.lastVideoStats.codecId, lost: window.lastVideoStats.packetsLost}")
        print(f'viewer {i+1}: stats={st} latency_ms={lats} audio={g.evaluate("document.getElementById(\'share-video\').srcObject.getAudioTracks().length")}')
    pages[2].fill('#text', 'רואים מעולה'); pages[2].press('#text', 'Enter'); time.sleep(0.5)
    print('chat on host:', host.inner_text('#messages').split('\n')[-2:])
    host.screenshot(path='/tmp/room/host-share.png'); pages[1].screenshot(path='/tmp/room/guest-share.png')
    host.click('#share-btn'); time.sleep(1)
    print('share stopped for viewers:', [g.evaluate("!document.getElementById('share-video').srcObject") for g in pages[1:]])
    # --- watch together ---
    host.click('#watch-btn')
    for g in pages:
        g.wait_for_function("document.getElementById('watch-video').readyState >= 3", timeout=20000)
    pages[3].evaluate("document.getElementById('watch-video').play()")
    time.sleep(5)
    pos = lambda: [round(g.evaluate("document.getElementById('watch-video').currentTime"), 2) for g in pages]
    print('playing, positions:', pos())
    pages[2].evaluate("const v=document.getElementById('watch-video'); v.currentTime = 25"); time.sleep(2.5)
    print('after viewer 2 seek to 25:', pos())
    pages[4].evaluate("document.getElementById('watch-video').pause()"); time.sleep(1.5)
    a = pos(); time.sleep(1); b = pos()
    print('after viewer 4 pause:', a, 'paused:', a == b)
    # late joiner while playing
    pages[1].evaluate("document.getElementById('watch-video').play()"); time.sleep(2)
    late = guest_b.new_page(); late.goto(remote); late.fill('#join-name', 'מאחר'); late.click('#join-btn')
    late.wait_for_function("document.getElementById('watch-video').readyState >= 3", timeout=20000); time.sleep(3)
    print('late joiner vs others:', pos(), round(late.evaluate("document.getElementById('watch-video').currentTime"), 2))
    host.screenshot(path='/tmp/room/host-watch.png'); late.screenshot(path='/tmp/room/late-watch.png')
    print('errors', errs)
share.stop()
