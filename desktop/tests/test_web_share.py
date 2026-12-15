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


def test_folder_is_zipped_while_downloading(share, tmp_path):
    import io
    import zipfile
    folder = tmp_path / 'תמונות'
    folder.mkdir()
    (folder / 'a.txt').write_text('hello')
    item = share.add_folder(str(folder))
    url = f"http://127.0.0.1:{share._actual_port}/download?id={item['id']}&k={share._access_key}"
    with urllib.request.urlopen(url) as r:
        data = r.read()
        assert int(r.headers['Content-Length']) == len(data) == item['size']
    assert zipfile.ZipFile(io.BytesIO(data)).read('תמונות/a.txt') == b'hello'


def test_download_resumes(share, tmp_path):
    f = tmp_path / 'f.bin'
    f.write_bytes(b'0123456789')
    item = share.add_file(str(f))
    req = urllib.request.Request(f"http://127.0.0.1:{share._actual_port}/download?id={item['id']}&k={share._access_key}",
                                 headers={'Range': 'bytes=4-'})
    with urllib.request.urlopen(req) as r:
        assert r.status == 206 and r.headers['Content-Range'] == 'bytes 4-9/10' and r.read() == b'456789'


def test_cut_upload_is_not_saved(share, tmp_path):
    import os
    import socket
    import time
    body = b'--B\r\nContent-Disposition: form-data; name="files"; filename="a.bin"\r\n\r\n' + b'x' * 5000
    c = socket.create_connection(('127.0.0.1', share._actual_port))
    c.sendall(f'POST /upload?k={share._access_key} HTTP/1.0\r\nContent-Type: multipart/form-data; boundary=B\r\n'
              f'Content-Length: 100000\r\n\r\n'.encode() + body)
    c.close()
    time.sleep(0.5)
    assert share.list_uploads() == [] and os.listdir(share._upload_dir) == []
