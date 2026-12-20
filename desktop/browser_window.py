"""
פתיחת חלון קבוצה בדפדפן (Chrome, ואם אינו מותקן Edge, שקיים בכל Windows 10/11).

דפדפן מרשה לשתף מסך רק מכתובת "מאובטחת". במחשב המארח החלון נפתח מ-127.0.0.1, שנחשבת
מאובטחת. מצטרף מתוכנה במחשב אחר פותח חלון עם פרופיל נפרד, שבו כתובת החדר מסומנת כמאובטחת,
כדי שגם הוא יוכל לשתף. בנוסף הכתובת האמיתית ברשת לא מוסתרת, כך שהחיבור הישיר נוצר מהר גם
בנקודה חמה.
"""
import hashlib
import os
import subprocess
import sys
import webbrowser
from urllib.parse import urlparse


def find_browser():
    candidates = []
    if os.name == 'nt':
        for root in filter(None, (os.environ.get('PROGRAMFILES'), os.environ.get('PROGRAMFILES(X86)'), os.environ.get('LOCALAPPDATA'))):
            candidates += [os.path.join(root, 'Google', 'Chrome', 'Application', 'chrome.exe'),
                           os.path.join(root, 'Microsoft', 'Edge', 'Application', 'msedge.exe')]
    else:
        candidates += ['/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser',
                       '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome']
    return next((c for c in candidates if os.path.isfile(c)), None)


def window_args(url, profile_root):
    origin = '{0.scheme}://{0.netloc}'.format(urlparse(url))
    # פרופיל לכל כתובת: דפדפן שכבר רץ עם אותו פרופיל מתעלם מההגדרות של חלון חדש
    profile = os.path.join(profile_root, hashlib.sha1(origin.encode()).hexdigest()[:10])
    args = [f'--app={url}', f'--user-data-dir={profile}', '--no-first-run', '--no-default-browser-check',
            '--autoplay-policy=no-user-gesture-required', '--disable-features=WebRtcHideLocalIpsWithMdns',
            '--window-size=1280,800']
    host = urlparse(url).hostname
    if host not in ('127.0.0.1', 'localhost'):
        args.append(f'--unsafely-treat-insecure-origin-as-secure={origin}')
    return args


def open_window(url, profile_root):
    """מחזיר True אם נפתח חלון אפליקציה, False אם נפתח בדפדפן הרגיל (בלי שיתוף מסך מאורח)."""
    path = find_browser()
    if path:
        try:
            flags = subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0
            subprocess.Popen([path] + window_args(url, profile_root), creationflags=flags,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=sys.platform != 'win32')
            return True
        except OSError as exc:
            print(f"[Room] cannot open window: {exc}")
    webbrowser.open(url)
    return False
