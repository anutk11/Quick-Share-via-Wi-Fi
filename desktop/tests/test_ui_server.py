"""שרת הממשק חסום לאתרים אחרים שנפתחו בדפדפן."""
import pytest

import main


@pytest.mark.parametrize('path,host,origin,status', [
    ('/ok', '127.0.0.1:8000', None, 200),
    ('/eel', '127.0.0.1:8000', 'http://127.0.0.1:8000', 200),
    ('/eel', '127.0.0.1:8000', 'https://evil.example', 403),
    ('/eel', '127.0.0.1:8000', None, 403),
    ('/ok', 'evil.example:8000', None, 403),
])
def test_origin_guard(path, host, origin, status):
    server = main._guarded_server(8000)
    server.route(path, callback=lambda: 'ok')
    env = {'PATH_INFO': path, 'REQUEST_METHOD': 'GET', 'HTTP_HOST': host, 'wsgi.errors': None}
    if origin:
        env['HTTP_ORIGIN'] = origin
    seen = []
    b''.join(server(env, lambda s, h, e=None: seen.append(int(s.split()[0]))))
    assert seen == [status]
