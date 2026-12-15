"""הברקוד נוצר בפייתון. אם OpenCV מותקן — מוודאים שהוא באמת נסרק."""
import json
import re
import xml.etree.ElementTree as ET

import pytest

import qr_encoder

PAYLOAD = "YCONNECT:" + json.dumps({
    "id": "ba72ef51da81487ca4d2b708926c4a70", "name": "המחשב של שלום", "ip": "192.168.137.1",
    "port": 5050, "ssid": "YeshivaConnect-AB12", "key": "abcdEFGH2345", "proto": 2,
}, ensure_ascii=False, separators=(',', ':'))


def svg_to_matrix(svg):
    root = ET.fromstring(svg)
    dim = int(root.get('viewBox').split()[2])
    grid = [[False] * dim for _ in range(dim)]
    path = root.find('{http://www.w3.org/2000/svg}path').get('d')
    for x, y in re.findall(r'M(\d+),(\d+)h1v1h-1z', path):
        grid[int(y)][int(x)] = True
    return grid


def test_svg_is_valid_and_has_quiet_zone():
    svg = qr_encoder.to_svg(PAYLOAD, ecl='L')
    grid = svg_to_matrix(svg)
    assert not any(grid[0]) and not any(grid[-1])          # שוליים לבנים
    assert grid[4][4] and grid[4][10] and grid[10][4]      # finder pattern בפינה


def test_long_text_and_limits():
    assert len(qr_encoder.encode("x" * 2000, 'L')) > 100
    with pytest.raises(ValueError):
        qr_encoder.encode("x" * 5000, 'H')


def test_decodes_with_opencv():
    cv2 = pytest.importorskip("cv2")
    np = pytest.importorskip("numpy")
    for text in (PAYLOAD, "http://192.168.137.1:8080/?k=abcDEF12", "קצר"):
        grid = svg_to_matrix(qr_encoder.to_svg(text, ecl='L'))
        s = 8
        img = np.full((len(grid) * s,) * 2, 255, np.uint8)
        for y, row in enumerate(grid):
            for x, d in enumerate(row):
                if d:
                    img[y * s:(y + 1) * s, x * s:(x + 1) * s] = 0
        results = set()
        for det in (cv2.QRCodeDetector(), cv2.QRCodeDetectorAruco()):
            out, _, _ = det.detectAndDecode(img)
            results.add(out)
            try:
                results.add(out.encode('latin-1').decode('utf-8'))
            except Exception:
                pass
        assert text in results


def test_hotspot_info_contains_svg(tmp_path):
    import main
    app = main.ChatApp(base_dir=str(tmp_path), start_services=False)
    info = app.get_hotspot_info()
    assert info["qr_svg"].startswith("<svg")
    data = json.loads(info["qr"][len("YCONNECT:"):])
    assert data["id"] == app.my_id and data["proto"] == 2 and ", " not in info["qr"]
