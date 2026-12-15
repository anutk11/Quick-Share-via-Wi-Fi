"""
מקודד QR עצמאי (ללא ספריות חיצוניות) — מייצר SVG.

במקום ספריית ה-JavaScript שבממשק, שנכשלה ביצירת הברקוד: כאן הקידוד נעשה בפייתון,
תומך בכל אורך עד גרסה 40 ובעברית (UTF-8), ובוחר אוטומטית את הגודל המינימלי.
מבוסס על התקן ISO/IEC 18004 (מצב byte, תיקון שגיאות L/M/Q/H).
"""

# ------------------------- טבלאות התקן -------------------------
# [ecl][version] — מספר קודי תיקון לכל בלוק, ומספר בלוקים
_ECC_PER_BLOCK = {
    'L': [-1, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
    'M': [-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28],
    'Q': [-1, 13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30, 30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
    'H': [-1, 17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
}
_NUM_BLOCKS = {
    'L': [-1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25],
    'M': [-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49],
    'Q': [-1, 1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68],
    'H': [-1, 1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32, 35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81],
}
_ECL_FORMAT_BITS = {'L': 1, 'M': 0, 'Q': 3, 'H': 2}


def _num_raw_modules(ver):
    result = (16 * ver + 128) * ver + 64
    if ver >= 2:
        num_align = ver // 7 + 2
        result -= (25 * num_align - 10) * num_align - 55
        if ver >= 7:
            result -= 36
    return result


def _num_data_codewords(ver, ecl):
    return _num_raw_modules(ver) // 8 - _ECC_PER_BLOCK[ecl][ver] * _NUM_BLOCKS[ecl][ver]


def _alignment_positions(ver):
    if ver == 1:
        return []
    num_align = ver // 7 + 2
    step = 26 if ver == 32 else (ver * 4 + num_align * 2 + 1) // (num_align * 2 - 2) * 2
    result = [6]
    pos = ver * 4 + 10
    for _ in range(num_align - 1):
        result.insert(1, pos)
        pos -= step
    return result


# ------------------------- Reed-Solomon -------------------------
def _gf_mul(x, y):
    z = 0
    for i in reversed(range(8)):
        z = (z << 1) ^ ((z >> 7) * 0x11D)
        z ^= ((y >> i) & 1) * x
    return z


def _rs_divisor(degree):
    result = [0] * (degree - 1) + [1]
    root = 1
    for _ in range(degree):
        for j in range(degree):
            result[j] = _gf_mul(result[j], root)
            if j + 1 < degree:
                result[j] ^= result[j + 1]
        root = _gf_mul(root, 0x02)
    return result


def _rs_remainder(data, divisor):
    result = [0] * len(divisor)
    for b in data:
        factor = b ^ result.pop(0)
        result.append(0)
        for i, coef in enumerate(divisor):
            result[i] ^= _gf_mul(coef, factor)
    return result


# ------------------------- מטריצה -------------------------
class _QR:
    def __init__(self, ver, ecl, codewords, mask=None):
        self.ver = ver
        self.ecl = ecl
        self.size = ver * 4 + 17
        self.modules = [[False] * self.size for _ in range(self.size)]
        self.isfunc = [[False] * self.size for _ in range(self.size)]
        self._draw_function_patterns()
        all_codewords = self._add_ecc_and_interleave(codewords)
        self._draw_codewords(all_codewords)
        if mask is None:
            best, best_penalty = 0, None
            for m in range(8):
                self._apply_mask(m)
                self._draw_format_bits(m)
                p = self._penalty()
                if best_penalty is None or p < best_penalty:
                    best, best_penalty = m, p
                self._apply_mask(m)  # XOR שוב = ביטול
            mask = best
        self._apply_mask(mask)
        self._draw_format_bits(mask)

    def _set_func(self, x, y, dark):
        self.modules[y][x] = dark
        self.isfunc[y][x] = True

    def _draw_function_patterns(self):
        n = self.size
        for i in range(n):
            self._set_func(6, i, i % 2 == 0)
            self._set_func(i, 6, i % 2 == 0)
        for (cx, cy) in ((3, 3), (n - 4, 3), (3, n - 4)):
            for dy in range(-4, 5):
                for dx in range(-4, 5):
                    xx, yy = cx + dx, cy + dy
                    if 0 <= xx < n and 0 <= yy < n:
                        dist = max(abs(dx), abs(dy))
                        self._set_func(xx, yy, dist not in (2, 4))
        pos = _alignment_positions(self.ver)
        k = len(pos)
        for i in range(k):
            for j in range(k):
                if (i == 0 and j == 0) or (i == 0 and j == k - 1) or (i == k - 1 and j == 0):
                    continue
                for dy in range(-2, 3):
                    for dx in range(-2, 3):
                        self._set_func(pos[i] + dx, pos[j] + dy, max(abs(dx), abs(dy)) != 1)
        self._draw_format_bits(0)
        self._draw_version()

    def _draw_format_bits(self, mask):
        data = _ECL_FORMAT_BITS[self.ecl] << 3 | mask
        rem = data
        for _ in range(10):
            rem = (rem << 1) ^ ((rem >> 9) * 0x537)
        bits = (data << 10 | rem) ^ 0x5412
        n = self.size
        get = lambda i: ((bits >> i) & 1) != 0
        for i in range(0, 6):
            self._set_func(8, i, get(i))
        self._set_func(8, 7, get(6))
        self._set_func(8, 8, get(7))
        self._set_func(7, 8, get(8))
        for i in range(9, 15):
            self._set_func(14 - i, 8, get(i))
        for i in range(0, 8):
            self._set_func(n - 1 - i, 8, get(i))
        for i in range(8, 15):
            self._set_func(8, n - 15 + i, get(i))
        self._set_func(8, n - 8, True)

    def _draw_version(self):
        if self.ver < 7:
            return
        rem = self.ver
        for _ in range(12):
            rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
        bits = self.ver << 12 | rem
        n = self.size
        for i in range(18):
            bit = ((bits >> i) & 1) != 0
            a, b = n - 11 + i % 3, i // 3
            self._set_func(a, b, bit)
            self._set_func(b, a, bit)

    def _add_ecc_and_interleave(self, data):
        ver, ecl = self.ver, self.ecl
        num_blocks = _NUM_BLOCKS[ecl][ver]
        block_ecc_len = _ECC_PER_BLOCK[ecl][ver]
        raw_codewords = _num_raw_modules(ver) // 8
        num_short = num_blocks - raw_codewords % num_blocks
        short_len = raw_codewords // num_blocks
        divisor = _rs_divisor(block_ecc_len)
        blocks = []
        k = 0
        for i in range(num_blocks):
            dat = data[k: k + short_len - block_ecc_len + (0 if i < num_short else 1)]
            k += len(dat)
            ecc = _rs_remainder(dat, divisor)
            if i < num_short:
                dat = dat + [0]
            blocks.append(dat + ecc)
        result = []
        for i in range(len(blocks[0])):
            for j, blk in enumerate(blocks):
                if i != short_len - block_ecc_len or j >= num_short:
                    result.append(blk[i])
        return result

    def _draw_codewords(self, data):
        n = self.size
        i = 0
        right = n - 1
        while right >= 1:
            if right == 6:
                right = 5
            for vert in range(n):
                for j in range(2):
                    x = right - j
                    upward = ((right + 1) & 2) == 0
                    y = (n - 1 - vert) if upward else vert
                    if not self.isfunc[y][x] and i < len(data) * 8:
                        self.modules[y][x] = ((data[i >> 3] >> (7 - (i & 7))) & 1) != 0
                        i += 1
            right -= 2

    def _apply_mask(self, mask):
        fns = [
            lambda x, y: (x + y) % 2,
            lambda x, y: y % 2,
            lambda x, y: x % 3,
            lambda x, y: (x + y) % 3,
            lambda x, y: (x // 3 + y // 2) % 2,
            lambda x, y: x * y % 2 + x * y % 3,
            lambda x, y: (x * y % 2 + x * y % 3) % 2,
            lambda x, y: ((x + y) % 2 + x * y % 3) % 2,
        ]
        f = fns[mask]
        n = self.size
        for y in range(n):
            row, frow = self.modules[y], self.isfunc[y]
            for x in range(n):
                if not frow[x] and f(x, y) == 0:
                    row[x] = not row[x]

    def _penalty(self):
        n = self.size
        m = self.modules
        result = 0
        # שורות/עמודות של אותו צבע + דפוסי finder
        for grid in (m, [list(col) for col in zip(*m)]):
            for row in grid:
                run_color, run_len = row[0], 1
                for x in range(1, n):
                    if row[x] == run_color:
                        run_len += 1
                        if run_len == 5:
                            result += 3
                        elif run_len > 5:
                            result += 1
                    else:
                        run_color, run_len = row[x], 1
                s = ''.join('1' if v else '0' for v in row)
                result += 40 * (s.count('10111010000') + s.count('00001011101'))
        for y in range(n - 1):
            for x in range(n - 1):
                c = m[y][x]
                if c == m[y][x + 1] == m[y + 1][x] == m[y + 1][x + 1]:
                    result += 3
        dark = sum(sum(1 for v in row if v) for row in m)
        total = n * n
        k = (abs(dark * 20 - total * 10) + total - 1) // total - 1
        result += max(k, 0) * 10
        return result


def encode(text, ecl='M'):
    """מחזיר מטריצה (רשימת שורות של True/False) עבור הטקסט, במצב byte ב-UTF-8."""
    data = text.encode('utf-8')
    for ver in range(1, 41):
        cap_bits = _num_data_codewords(ver, ecl) * 8
        count_bits = 8 if ver <= 9 else 16
        used = 4 + count_bits + len(data) * 8
        if used <= cap_bits:
            break
    else:
        raise ValueError("הטקסט ארוך מדי לברקוד")
    bits = []

    def put(val, n):
        for i in reversed(range(n)):
            bits.append((val >> i) & 1)

    put(0b0100, 4)
    put(len(data), count_bits)
    for b in data:
        put(b, 8)
    put(0, min(4, cap_bits - len(bits)))
    put(0, (-len(bits)) % 8)
    codewords = [int(''.join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)]
    pad = 0xEC
    while len(codewords) * 8 < cap_bits:
        codewords.append(pad)
        pad ^= 0xEC ^ 0x11
    return _QR(ver, ecl, codewords).modules


def to_svg(text, ecl='M', border=4, size_px=240):
    """SVG שחור-לבן עם שוליים לבנים (חובה לסריקה תקינה)."""
    modules = encode(text, ecl)
    n = len(modules)
    dim = n + border * 2
    path = []
    for y, row in enumerate(modules):
        for x, dark in enumerate(row):
            if dark:
                path.append(f"M{x + border},{y + border}h1v1h-1z")
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {dim} {dim}" width="{size_px}" height="{size_px}" '
            f'shape-rendering="crispEdges"><rect width="100%" height="100%" fill="#fff"/>'
            f'<path d="{"".join(path)}" fill="#000"/></svg>')
