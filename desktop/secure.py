"""
ערוץ מוצפן מעל חיבור TCP.

כל חיבור מקבל מפתח חדש (ECDH על P-256), והתוכן עובר ב-AES-256-GCM. מי שמאזין לרשת לא
יכול לפענח, גם אם ישיג בעתיד את הסוד המשותף. כשיש כבר סוד משותף בין המחשבים, שני הצדדים
חותמים איתו על לחיצת היד, ולכן אי אפשר להתחזות באמצע. בהיכרות הראשונה עוד אין סוד, והוא
עובר בתוך הערוץ המוצפן.

האלגוריתמים נבחרו כך שיהיו זמינים גם באנדרואיד בלי ספרייה נוספת.
"""
import hashlib
import hmac
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAX_RECORD = 1024 * 1024


class SecureChannelError(ConnectionError):
    """הערוץ המוצפן נפגם: מידע שונה בדרך או שהמפתח שגוי."""


class KeyExchange:
    def __init__(self):
        self._private = ec.generate_private_key(ec.SECP256R1())
        self.public = self._private.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint).hex()

    def keys(self, peer_public, transcript, secret=None):
        """(מפתח מהיוזם, מפתח מהעונה). peer_public לא תקין זורק ValueError."""
        peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes.fromhex(peer_public))
        shared = self._private.exchange(ec.ECDH(), peer)
        salt = hmac.new((secret or '').encode(), transcript, hashlib.sha256).digest()
        material = HKDF(hashes.SHA256(), 64, salt, b'YeshivaConnect enc1').derive(shared)
        return material[:32], material[32:]


class SecureConn:
    """עוטף socket באותו ממשק, כך ששאר הקוד לא צריך לדעת שהחיבור מוצפן."""

    def __init__(self, sock, send_key, recv_key):
        self._sock = sock
        self._out, self._in = AESGCM(send_key), AESGCM(recv_key)
        self._sent = self._received = 0
        self._buffer = b''

    @staticmethod
    def _nonce(counter):
        return counter.to_bytes(12, 'big')

    def sendall(self, data):
        view = memoryview(data)
        for start in range(0, len(view), MAX_RECORD):
            sealed = self._out.encrypt(self._nonce(self._sent), bytes(view[start:start + MAX_RECORD]), None)
            self._sent += 1
            self._sock.sendall(struct.pack('>I', len(sealed)) + sealed)

    def _read(self, size):
        data = bytearray()
        while len(data) < size:
            part = self._sock.recv(size - len(data))
            if not part:
                return None
            data += part
        return bytes(data)

    def recv(self, size):
        if not self._buffer:
            head = self._read(4)
            if head is None:
                return b''
            length = struct.unpack('>I', head)[0]
            if not 16 < length <= MAX_RECORD + 16:
                raise SecureChannelError("bad record length")
            sealed = self._read(length)
            if sealed is None:
                return b''
            try:
                self._buffer = self._in.decrypt(self._nonce(self._received), sealed, None)
            except InvalidTag:
                raise SecureChannelError("record was modified") from None
            self._received += 1
        data, self._buffer = self._buffer[:size], self._buffer[size:]
        return data

    @property
    def buffered(self):
        return bool(self._buffer)

    def fileno(self):
        return self._sock.fileno()

    def settimeout(self, value):
        self._sock.settimeout(value)

    def shutdown(self, how):
        self._sock.shutdown(how)

    def close(self):
        self._sock.close()
