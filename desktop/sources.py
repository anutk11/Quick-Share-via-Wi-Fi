"""
מקורות נתונים לשליחה. לכל מקור גודל מדויק שידוע מראש (size) וזרם של חלקים (chunks).

תיקייה נשלחת כ-ZIP שנוצר תוך כדי השליחה: בלי קובץ זמני, בלי המתנה לדחיסה ובלי מקום
נוסף בדיסק. הנתונים נארזים ב-DEFLATE ללא כיווץ ("stored blocks"), ולכן אפשר לחשב את
הגודל הסופי מראש. (לא ZIP_STORED: ה-ZipInputStream של אנדרואיד לא קורא STORED בזרימה.)
"""
import hashlib
import os
import stat
import struct
import time
import zlib

CHUNK = 256 * 1024
_BLOCK = 65535
_BLOCKS_PER_CHUNK = 4
_MAX32 = 0xFFFFFFFF
_MAX16 = 0xFFFF
_FLAGS = 0x0808            # data descriptor + שמות UTF-8


class SourceChanged(Exception):
    """הקובץ השתנה או נעשה לא קריא בזמן השליחה."""


def long_path(path):
    """ב-Windows נתיב מעל 260 תווים נכשל בלי הקידומת הזו (נפוץ בתיקיות מקוננות)."""
    if os.name != 'nt' or not path:
        return path
    path = os.path.abspath(path)
    if path.startswith('\\\\?\\'):
        return path
    if path.startswith('\\\\'):
        return '\\\\?\\UNC\\' + path[2:]
    return '\\\\?\\' + path


def fingerprint(*parts):
    """מזהה תוכן להמשך העברה: אם שם, גודל או תאריך השתנו, מתחילים מחדש."""
    return hashlib.sha256('\0'.join(str(p) for p in parts).encode('utf-8', 'replace')).hexdigest()


class FileSource:
    skipped = ()
    replayable = True

    def __init__(self, path, offset=0, length=None):
        self.path = long_path(path)
        info = os.stat(self.path)
        full = info.st_size
        self.fid = fingerprint(os.path.basename(path), full, info.st_mtime_ns)
        self.offset = offset
        self.size = full - offset if length is None else length

    def chunks(self, skip=0):
        left = self.size - skip
        with open(self.path, 'rb') as f:
            f.seek(self.offset + skip)
            while left > 0:
                data = f.read(min(CHUNK, left))
                if not data:
                    raise SourceChanged("file shrank while sending")
                left -= len(data)
                yield data


class ReaderSource:
    """זרם בגודל ידוע (קובץ שנגרר לחלון ומגיע ישירות מהדפדפן)."""
    skipped = ()
    replayable = False      # הזרם נקרא פעם אחת; גרירה חוזרת של אותו קובץ כן תמשיך מאותה נקודה

    def __init__(self, reader, size, fid=None):
        self.reader = reader
        self.size = size
        self.fid = fid

    def chunks(self, skip=0):
        return drop_first(self._all(), skip)

    def _all(self):
        left = self.size
        while left > 0:
            data = self.reader.read(min(CHUNK, left))
            if not data:
                raise SourceChanged("source closed before the end")
            left -= len(data)
            yield data


class _Entry:
    __slots__ = ('path', 'name', 'size', 'dos_time', 'mtime', 'is_dir', 'crc', 'offset')

    def __init__(self, path, name, size, mtime, is_dir):
        self.path, self.size, self.is_dir = path, size, is_dir
        self.name = name.encode('utf-8', 'replace')
        self.dos_time = _dos_time(mtime)
        self.mtime = mtime
        self.crc = 0
        self.offset = 0

    @property
    def packed(self):
        if self.is_dir:
            return 2
        return self.size + 5 * max(1, -(-self.size // _BLOCK))

    @property
    def big(self):
        return self.packed > _MAX32


def _dos_time(mtime):
    """ZIP תומך רק בשנים 1980–2107. תאריך אחר לא צריך להפיל את כל השליחה."""
    try:
        t = time.localtime(mtime)
        if not 1980 <= t.tm_year <= 2107:
            raise ValueError
    except (ValueError, OSError, OverflowError):
        return (0x21 << 16)
    return ((t.tm_year - 1980) << 25 | t.tm_mon << 21 | t.tm_mday << 16
            | t.tm_hour << 11 | t.tm_min << 5 | min(t.tm_sec, 59) // 2)


class FolderSource:
    """
    תיקייה כ-ZIP זורם. קובץ שאי אפשר לקרוא (נעול בתוכנה אחרת, אין הרשאה) מדולג ונרשם
    ב-skipped, במקום להכשיל את כל התיקייה.
    """

    replayable = True

    def __init__(self, folder, root_name=None, on_scan=None):
        folder = os.path.abspath(folder)
        self.root_name = root_name or os.path.basename(os.path.normpath(folder)) or 'folder'
        self.skipped = []
        self._entries = []
        self._scan(long_path(folder), on_scan)
        self.size = self._layout()
        self.fid = fingerprint(self.size, *(f'{e.name}{e.size}{e.mtime}' for e in self._entries))

    @property
    def file_count(self):
        return sum(1 for e in self._entries if not e.is_dir)

    def _scan(self, base, on_scan):
        def walk_error(exc):
            self.skipped.append(os.path.basename(exc.filename or '') or str(exc))

        for root, dirs, files in os.walk(base, onerror=walk_error):
            dirs.sort()
            rel = os.path.relpath(root, base)
            prefix = self.root_name + '/' + ('' if rel == '.' else rel.replace(os.sep, '/') + '/')
            if not files and not dirs:
                self._entries.append(_Entry(None, prefix, 0, _mtime(root), True))
            for name in sorted(files):
                if on_scan:
                    on_scan()
                path = os.path.join(root, name)
                try:
                    with open(path, 'rb') as f:     # בדיקה אמיתית שאפשר לקרוא
                        info = os.fstat(f.fileno())
                    if not stat.S_ISREG(info.st_mode):
                        continue
                except OSError:
                    self.skipped.append(name)
                    continue
                self._entries.append(_Entry(path, prefix + name, info.st_size, info.st_mtime, False))

    def _layout(self):
        pos = 0
        for e in self._entries:
            e.offset = pos
            pos += len(self._local_header(e)) + e.packed + len(self._descriptor(e))
        self._directory_offset = pos
        return pos + len(self._directory())

    @staticmethod
    def _local_header(e):
        extra = struct.pack('<HHQQ', 1, 16, 0, 0) if e.big else b''
        sizes = _MAX32 if e.big else 0
        return struct.pack('<IHHHIIIIHH', 0x04034b50, 45 if e.big else 20, _FLAGS, 8, e.dos_time,
                           0, sizes, sizes, len(e.name), len(extra)) + e.name + extra

    @staticmethod
    def _descriptor(e):
        return struct.pack('<IIQQ' if e.big else '<IIII', 0x08074b50, e.crc, e.packed, e.size)

    def _directory(self):
        out = bytearray()
        for e in self._entries:
            wide = b''
            size, packed, offset = e.size, e.packed, e.offset
            if size >= _MAX32:
                wide += struct.pack('<Q', size)
                size = _MAX32
            if packed >= _MAX32:
                wide += struct.pack('<Q', packed)
                packed = _MAX32
            if offset >= _MAX32:
                wide += struct.pack('<Q', offset)
                offset = _MAX32
            extra = struct.pack('<HH', 1, len(wide)) + wide if wide else b''
            version = 45 if wide else 20
            out += struct.pack('<IHHHHIIIIHHHHHII', 0x02014b50, version, version, _FLAGS, 8, e.dos_time,
                               e.crc, packed, size, len(e.name), len(extra), 0, 0, 0,
                               0x10 if e.is_dir else 0, offset) + e.name + extra
        count, length, start = len(self._entries), len(out), self._directory_offset
        if count >= _MAX16 or length >= _MAX32 or start >= _MAX32:
            out += struct.pack('<IQHHIIQQQQ', 0x06064b50, 44, 45, 45, 0, 0, count, count, length, start)
            out += struct.pack('<IIQI', 0x07064b50, 0, start + length, 1)
        out += struct.pack('<IHHHHIIH', 0x06054b50, 0, 0, min(count, _MAX16), min(count, _MAX16),
                           min(length, _MAX32), min(start, _MAX32), 0)
        return bytes(out)

    def chunks(self, skip=0):
        # גם בהמשך העברה הכול נוצר מההתחלה (צריך את ה-CRC), אבל מה שכבר הגיע לא נשלח שוב
        return drop_first(self._all(), skip)

    def _all(self):
        for e in self._entries:
            yield self._local_header(e)
            if e.is_dir:
                yield b'\x03\x00'               # DEFLATE ריק
            else:
                yield from self._packed_file(e)
            yield self._descriptor(e)
        directory = self._directory()
        for i in range(0, len(directory), CHUNK):
            yield directory[i:i + CHUNK]

    @staticmethod
    def _packed_file(e):
        if e.size == 0:
            yield b'\x01\x00\x00\xff\xff'
            return
        left, crc = e.size, 0
        try:
            with open(e.path, 'rb') as f:
                while left > 0:
                    data = f.read(min(_BLOCK * _BLOCKS_PER_CHUNK, left))
                    if not data:
                        raise SourceChanged(e.name.decode('utf-8', 'replace'))
                    # הקריאה עשויה להחזיר פחות מהמבוקש; משלימים לבלוקים שלמים כדי לשמור על הגודל המחושב
                    while len(data) % _BLOCK and len(data) < left:
                        more = f.read(min(_BLOCK - len(data) % _BLOCK, left - len(data)))
                        if not more:
                            raise SourceChanged(e.name.decode('utf-8', 'replace'))
                        data += more
                    left -= len(data)
                    crc = zlib.crc32(data, crc)
                    parts = []
                    for i in range(0, len(data), _BLOCK):
                        block = data[i:i + _BLOCK]
                        last = left == 0 and i + _BLOCK >= len(data)
                        parts.append(struct.pack('<BHH', 1 if last else 0, len(block), len(block) ^ 0xFFFF))
                        parts.append(block)
                    yield b''.join(parts)
        except OSError as exc:
            raise SourceChanged(str(exc)) from exc
        e.crc = crc


def _mtime(path):
    try:
        return os.stat(path).st_mtime
    except OSError:
        return 0


def drop_first(chunks, count):
    for data in chunks:
        if count >= len(data):
            count -= len(data)
            continue
        yield data[count:] if count else data
        count = 0


def coalesce(chunks, minimum=64 * 1024):
    """מאחד חלקים זעירים (אלפי קבצים קטנים) לשליחות גדולות."""
    pending = bytearray()
    for data in chunks:
        if not pending and len(data) >= minimum:
            yield data
            continue
        pending += data
        if len(pending) >= minimum:
            yield bytes(pending)
            pending = bytearray()
    if pending:
        yield bytes(pending)
