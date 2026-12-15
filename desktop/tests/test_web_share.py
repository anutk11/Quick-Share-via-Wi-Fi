import urllib.error
import urllib.parse
import urllib.request

import pytest

from web_share import WebShareManager


@pytest.fixture
def share(tmp_path):
    m = WebShareManager(host_ip_provider=lambda: '127.0.0.1', port=18080, upload_dir=str(tmp_path / 'up'))
    assert m.start()
    yield m
    m.stop()


def test_requires_access_key(share):
    base = f"http://127.0.0.1:{share._actual_port}/"
    with pytest.raises(urllib.error.HTTPError) as err:
        urllib.request.urlopen(base)
    assert err.value.code == 403
    with urllib.request.urlopen(share.get_url()) as r:
        assert r.status == 200 and 'הורדת קבצים' in r.read().decode('utf-8')


def test_download_and_upload_with_key(share, tmp_path):
    f = tmp_path / 'doc.txt'
    f.write_text('hello')
    item = share.add_file(str(f))
    key = share._access_key
    base = f"http://127.0.0.1:{share._actual_port}"
    with pytest.raises(urllib.error.HTTPError):
        urllib.request.urlopen(f"{base}/download?id={item['id']}")
    with urllib.request.urlopen(f"{base}/download?id={item['id']}&k={key}") as r:
        assert r.read() == b'hello'

    boundary = 'XyZ'
    body = (f'--{boundary}\r\nContent-Disposition: form-data; name="files"; filename="שלום.txt"\r\n'
            f'Content-Type: text/plain\r\n\r\nupload-data\r\n--{boundary}--\r\n').encode('utf-8')
    req = urllib.request.Request(f"{base}/upload?k={key}", data=body, method='POST',
                                 headers={'Content-Type': f'multipart/form-data; boundary={boundary}',
                                          'X-Upload-Ajax': '1'})
    with urllib.request.urlopen(req) as r:
        assert b'"uploaded": 1' in r.read()
    up = share.list_uploads()[0]
    assert up['name'] == 'שלום.txt' and open(up['path'], 'rb').read() == b'upload-data'

    req = urllib.request.Request(f"{base}/upload", data=body, method='POST',
                                 headers={'Content-Type': f'multipart/form-data; boundary={boundary}'})
    with pytest.raises(urllib.error.HTTPError):
        urllib.request.urlopen(req)
    assert len(share.list_uploads()) == 1
