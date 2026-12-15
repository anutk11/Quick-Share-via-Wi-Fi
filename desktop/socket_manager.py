import hashlib
import hmac
import json
import os
import re
import select
import shutil
import socket
import struct
import threading
import time
import uuid
import zipfile

from sources import CHUNK, FileSource, FolderSource, SourceChanged, coalesce, long_path
from transfers import TransferCancelled, TransferRegistry

# תקרות הגנה מפני קלט זדוני
MAX_HEADER_BYTES = 1 * 1024 * 1024               # 1MB ל-header JSON ולהודעות טקסט
MAX_TRANSFER_BYTES = 100 * 1024 * 1024 * 1024    # 100GB לקובץ/תיקייה (בנוסף לבדיקת המקום הפנוי)
MAX_EXTRACT_BYTES = 100 * 1024 * 1024 * 1024     # 100GB אחרי חילוץ תיקייה (הגנת zip bomb)
MAX_EXTRACT_MEMBERS = 200_000                    # מספר קבצים מרבי בתיקייה אחת
DISK_RESERVE_BYTES = 500 * 1024 * 1024           # תמיד להשאיר לפחות 500MB פנויים בדיסק

ACK_OK = b'\x01'
# גרסת הפרוטוקול. 2 = תומך ב-hello/אימות/אישור קבלה. מכשירים בלי השדה הזה (הגרסה
# הקודמת של התוכנה, והאפליקציה הנוכחית לאנדרואיד) מקבלים רק הודעות רגילות,
# כי כל סוג לא מוכר מוצג אצלם כטקסט בצ'אט.
PROTOCOL_VERSION = 2
ACK_REJECTED = b'\x00'
# אחרי בית הדחייה נשלח בית נוסף עם הסיבה. גרסאות קודמות קוראות רק את הראשון ומתעלמות ממנו.
REJECT_REASONS = {b'A': 'auth', b'S': 'space', b'L': 'too_large', b'W': 'save_failed', b'C': 'peer_cancelled'}
_REASON_CODES = {v: k for k, v in REJECT_REASONS.items()}

SEND_ERRORS = {
    'connect': 'לא ניתן להתחבר למחשב השני. ודא שהתוכנה פתוחה אצלו ושאתם באותה רשת',
    'io': 'החיבור נקטע באמצע',
    'missing': 'הקובץ לא נמצא',
    'too_large': 'הקובץ גדול מהמותר (במחשב השני אולי מותקנת גרסה ישנה שמוגבלת ל-5GB)',
    'space': 'אין מספיק מקום פנוי בדיסק של המחשב השני',
    'save_failed': 'המחשב השני לא הצליח לשמור את הקובץ',
    'peer_cancelled': 'ההעברה בוטלה בצד השני',
    'source_changed': 'הקובץ השתנה או נסגר בזמן השליחה. נסה שוב',
    'auth': "המחשב השני סירב לקבל. ייתכן שזה מחשב אחר שקיבל את הכתובת, או שאחד הצדדים הותקן מחדש ('אפס אבטחה')",
    'rejected': 'המחשב השני סירב לקבל. ייתכן שאין לו מספיק מקום, שהקובץ גדול מדי לגרסה שלו, '
                "או שאחד הצדדים הותקן מחדש ('אפס אבטחה')",
}

CONNECT_TIMEOUT = 8         # רשת חלשה או טלפון במצב שינה עונים לפעמים רק אחרי כמה שניות
STALL_TIMEOUT = 120         # אין תנועה בכלל פרק זמן כזה => ההעברה נקטעה
FINISH_TIMEOUT = 30 * 60    # המתנה לצד השני שיסיים לחלץ תיקייה גדולה

_INVALID_NAME_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
_RESERVED_WIN_NAMES = {"CON", "PRN", "AUX", "NUL",
                       *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}


def sanitize_filename(raw_name, fallback):
    """מנקה שם קובץ מתווים אסורים ומנתיבי traversal. מחזיר שם בסיס בטוח בלבד."""
    name = os.path.basename((raw_name or "").replace('\\', '/'))
    name = _INVALID_NAME_CHARS.sub('_', name).strip().strip('.')
    if not name or name in ('.', '..'):
        return fallback
    if os.path.splitext(name)[0].upper() in _RESERVED_WIN_NAMES:
        name = '_' + name
    return name[:200]


def unique_path(directory, name):
    """מחזיר נתיב פנוי בתיקייה: name, name (1), name (2)..."""
    candidate = os.path.join(directory, name)
    if not os.path.exists(candidate):
        return candidate
    base, ext = os.path.splitext(name)
    counter = 1
    while True:
        candidate = os.path.join(directory, f"{base} ({counter}){ext}")
        if not os.path.exists(candidate):
            return candidate
        counter += 1


def local_ipv4s():
    """כל כתובות ה-IPv4 המקומיות (ללא loopback)."""
    ips = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip and not ip.startswith('127.') and ip not in ips:
                ips.append(ip)
    except Exception:
        pass
    return ips


# ------------------------- אימות הודעות -------------------------
def _canonical(header):
    data = {k: v for k, v in header.items() if k != 'auth'}
    return json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(',', ':')).encode('utf-8')


def compute_mac(secret, header):
    """HMAC-SHA256 על כל שדות ה-header (חוץ מ-auth עצמו)."""
    return hmac.new(secret.encode('utf-8'), _canonical(header), hashlib.sha256).hexdigest()


def verify_mac(secret, header):
    mac = header.get('auth')
    if not secret or not isinstance(mac, str):
        return False
    return hmac.compare_digest(mac, compute_mac(secret, header))


def _free_disk_bytes(path):
    try:
        return shutil.disk_usage(path).free
    except OSError:
        return None


class SocketManager:
    def __init__(self, port=5050, save_dir="Received_Files"):
        self.port = port
        self.save_dir = os.path.abspath(save_dir)
        self.server_socket = None
        self.is_running = False
        self.on_receive_callback = None
        self.transfers = TransferRegistry()
        # authorize_callback(header, sender_ip) -> bool. נקרא לפני קבלת גוף הקובץ
        # (ולהודעות טקסט — אחרי קבלת הטקסט ואימות ה-hash שלו). None => הכל מתקבל.
        self.authorize_callback = None
        self._local = threading.local()    # השגיאה האחרונה נשמרת לכל תהליכון בנפרד

        os.makedirs(self.save_dir, exist_ok=True)
        self._cleanup_partial_files()

    @property
    def last_send_error(self):
        return getattr(self._local, 'error', None)

    def set_callback(self, callback_function):
        self.on_receive_callback = callback_function

    def set_authorize_callback(self, callback_function):
        self.authorize_callback = callback_function

    def _cleanup_partial_files(self):
        """מוחק שאריות של העברות שנקטעו (קבצי .part_) מהפעלה קודמת."""
        try:
            for name in os.listdir(self.save_dir):
                if name.startswith('.part_'):
                    try:
                        os.remove(os.path.join(self.save_dir, name))
                    except OSError:
                        pass
        except OSError:
            pass

    def start_server(self):
        self.stop_server()
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._allow_quick_rebind(self.server_socket)
        try:
            self.server_socket.bind(('0.0.0.0', self.port))
        except OSError:
            self.server_socket.close()
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._allow_quick_rebind(self.server_socket)
            self.server_socket.bind(('0.0.0.0', 0))
        self.port = self.server_socket.getsockname()[1]
        self.server_socket.listen(16)
        self.is_running = True
        threading.Thread(target=self._accept_connections, daemon=True).start()

    @staticmethod
    def _allow_quick_rebind(sock):
        # ב-Windows הדגל הזה מאפשר לשתי תוכנות לתפוס את אותו פורט, והחיבורים הולכים לאיבוד
        if os.name != 'nt':
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    def stop_server(self):
        self.is_running = False
        if self.server_socket:
            try:
                self.server_socket.close()
            except OSError:
                pass
            self.server_socket = None

    def _accept_connections(self):
        server = self.server_socket
        while self.is_running and server is not None:
            try:
                conn, addr = server.accept()
                threading.Thread(target=self._handle_client, args=(conn, addr), daemon=True).start()
            except OSError:
                break

    @staticmethod
    def _recv_exact(conn, size):
        chunks = bytearray()
        while len(chunks) < size:
            chunk = conn.recv(min(size - len(chunks), 1024 * 1024))
            if not chunk:
                break
            chunks.extend(chunk)
        return bytes(chunks)

    @staticmethod
    def _send_ack(conn, ok, reason=None):
        """
        אישור או דחייה עם סיבה. אחרי דחייה קוראים לרגע את מה שכבר בדרך: סגירה עם מידע
        שלא נקרא שולחת RST, והשולח היה מאבד את התשובה ורואה "תקלת תקשורת" סתמית.
        """
        try:
            if ok:
                conn.sendall(ACK_OK)
                return
            conn.sendall(ACK_REJECTED + _REASON_CODES.get(reason, b''))
            conn.shutdown(socket.SHUT_WR)
            conn.settimeout(1)
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline and conn.recv(CHUNK):
                pass
        except OSError:
            pass

    def _authorized(self, header, sender_ip):
        if not self.authorize_callback:
            return True
        try:
            return bool(self.authorize_callback(header, sender_ip))
        except Exception as exc:
            print(f"[Socket] authorize error: {exc}")
            return False

    def _handle_client(self, conn, addr):
        sender_ip = addr[0]
        try:
            conn.settimeout(STALL_TIMEOUT)
            raw_header_len = self._recv_exact(conn, 4)
            if len(raw_header_len) < 4:
                return
            header_len = struct.unpack('>I', raw_header_len)[0]
            if header_len <= 0 or header_len > MAX_HEADER_BYTES:
                print(f"[Socket] Rejected header_len={header_len} from {sender_ip}")
                return

            header_bytes = self._recv_exact(conn, header_len)
            try:
                header = json.loads(header_bytes.decode('utf-8'))
            except (UnicodeDecodeError, ValueError):
                return
            if not isinstance(header, dict):
                return

            msg_type = header.get('type')
            content_size = header.get('size')
            sender_id = header.get('sender_id')
            if not isinstance(sender_id, str) or not sender_id:
                sender_id = sender_ip
            sender_name = header.get('sender_name')
            if not isinstance(sender_name, str) or not sender_name.strip():
                sender_name = f"מחשב לא מזוהה ({sender_ip})"
            sender_port = header.get('port')
            if not isinstance(sender_port, int) or not (0 < sender_port < 65536):
                sender_port = None

            if msg_type in ('link', 'text', 'hello', 'discover'):
                if not isinstance(content_size, int) or content_size < 0 or content_size > MAX_HEADER_BYTES:
                    print(f"[Socket] Rejected text size={content_size} from {sender_ip}")
                    self._send_ack(conn, False)
                    return
                raw_payload = self._recv_exact(conn, content_size)
                if len(raw_payload) < content_size:
                    return
                expected_hash = header.get('payload_sha256')
                if expected_hash is not None and expected_hash != hashlib.sha256(raw_payload).hexdigest():
                    self._send_ack(conn, False)
                    return
                if not self._authorized(header, sender_ip):
                    self._send_ack(conn, False, 'auth')
                    return
                payload_data = raw_payload.decode('utf-8', errors='replace')
                if self.on_receive_callback:
                    self.on_receive_callback(sender_ip, sender_id, sender_name, msg_type, payload_data, sender_port)
                self._send_ack(conn, True)

            elif msg_type in ('file', 'folder'):
                if not isinstance(content_size, int) or content_size < 0 or content_size > MAX_TRANSFER_BYTES:
                    print(f"[Socket] Rejected {msg_type} size={content_size} from {sender_ip}")
                    self._send_ack(conn, False, 'too_large')
                    return
                free = _free_disk_bytes(self.save_dir)
                if free is not None and content_size + DISK_RESERVE_BYTES > free:
                    print(f"[Socket] Rejected {msg_type}: not enough disk space")
                    self._send_ack(conn, False, 'space')
                    return
                # אימות לפני שכותבים בית אחד לדיסק
                if not self._authorized(header, sender_ip):
                    self._send_ack(conn, False, 'auth')
                    return

                content_for_callback, reason = self._receive_body(conn, header, msg_type, content_size, sender_name)
                if content_for_callback is None:
                    self._send_ack(conn, False, reason)
                    return
                if self.on_receive_callback:
                    self.on_receive_callback(sender_ip, sender_id, sender_name, msg_type, content_for_callback, sender_port)
                self._send_ack(conn, True)
            # סוגים לא מוכרים (מגרסה חדשה יותר) — מתעלמים בשקט

        except Exception as e:
            print(f"[Socket] Error: {e}")
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _receive_body(self, conn, header, msg_type, content_size, sender_name=''):
        """
        מקבל את גוף הקובץ לקובץ זמני (.part_), ורק אם הגיע במלואו — מעביר לשם סופי
        ייחודי (קובץ) או מחלץ לתיקייה ייחודית (תיקייה). מחזיר (נתיב, None) או (None, סיבה).
        """
        part_path = os.path.join(self.save_dir, f".part_{uuid.uuid4().hex}")
        if msg_type == 'file':
            name = sanitize_filename(header.get('filename'), f"file_{int(time.time())}")
        else:
            raw = header.get('folder_name') or os.path.splitext(sanitize_filename(header.get('filename'), 'folder'))[0]
            name = sanitize_filename(raw, f"folder_{int(time.time())}")
        transfer = self.transfers.create('receive', name, sender_name, content_size, 'receiving')
        transfer.on_cancel(lambda: conn.shutdown(socket.SHUT_RD))
        try:
            left = content_size
            with open(part_path, 'wb') as f:
                while left > 0:
                    chunk = conn.recv(min(CHUNK, left))
                    if not chunk:
                        transfer.check()
                        raise ConnectionError(f"cut off with {left} bytes left")
                    f.write(chunk)
                    left -= len(chunk)
                    transfer.advance(len(chunk))

            transfer.set_state('finishing')
            if msg_type == 'file':
                path = unique_path(self.save_dir, name)
                os.replace(part_path, path)
            else:
                path = self._extract_zip_archive(part_path, name, transfer)
            transfer.finish(True)
            return path, None
        except TransferCancelled:
            transfer.finish(False)
            return None, 'peer_cancelled'
        except (ConnectionError, socket.timeout) as exc:
            print(f"[Socket] transfer interrupted: {exc}")
            transfer.finish(False, 'החיבור נקטע באמצע')
            return None, None
        except Exception as exc:
            if transfer.cancelled:
                transfer.finish(False)
                return None, 'peer_cancelled'
            print(f"[Socket] receive error: {exc}")
            transfer.finish(False, 'לא ניתן לשמור את הקובץ במחשב הזה')
            return None, 'save_failed'
        finally:
            if os.path.exists(part_path):
                try:
                    os.remove(part_path)
                except OSError:
                    pass

    def _extract_zip_archive(self, zip_path, folder_name, transfer=None):
        """
        מחלץ לתיקייה חדשה וייחודית (לעולם לא מוחק תיקייה קיימת), עם הגנות
        Zip Slip ו-zip bomb. זורק חריגה אם הארכיון חורג מהמגבלות.
        """
        with zipfile.ZipFile(zip_path, 'r') as zf:
            members = zf.infolist()
            if len(members) > MAX_EXTRACT_MEMBERS:
                raise ValueError(f"too many files in archive: {len(members)}")
            total = sum(m.file_size for m in members)
            if total > MAX_EXTRACT_BYTES:
                raise ValueError(f"archive too large when extracted: {total}")
            free = _free_disk_bytes(self.save_dir)
            if free is not None and total + DISK_RESERVE_BYTES > free:
                raise ValueError("not enough disk space to extract")

            target_dir = unique_path(self.save_dir, folder_name)
            os.makedirs(target_dir)
            safe_root = os.path.realpath(target_dir)
            try:
                for member in members:
                    if transfer:
                        transfer.check()
                    parts = member.filename.replace('\\', '/').split('/')
                    if len(parts) > 1 and parts[0] == folder_name:
                        parts = parts[1:]
                    clean_parts = [sanitize_filename(p, '_') for p in parts if p and p not in ('.', '..')]
                    if not clean_parts:
                        continue
                    target_path = os.path.join(target_dir, *clean_parts)
                    real_target = os.path.realpath(target_path)
                    if real_target != safe_root and not real_target.startswith(safe_root + os.sep):
                        print(f"[Socket] Zip Slip blocked: {member.filename}")
                        continue
                    if member.is_dir():
                        os.makedirs(long_path(target_path), exist_ok=True)
                        continue
                    os.makedirs(long_path(os.path.dirname(target_path)), exist_ok=True)
                    # ZipExtFile מגביל את הפלט ל-file_size המוצהר, ולכן הסכום שנבדק למעלה מחייב
                    with zf.open(member) as src, open(long_path(target_path), 'wb') as dst:
                        shutil.copyfileobj(src, dst, 1024 * 1024)
                    try:    # שומרים את תאריך השינוי המקורי של הקובץ
                        stamp = time.mktime(member.date_time + (0, 0, -1))
                        os.utime(long_path(target_path), (stamp, stamp))
                    except (ValueError, OverflowError, OSError):
                        pass
            except Exception:
                shutil.rmtree(long_path(target_dir), ignore_errors=True)
                raise
        return target_dir

    def send_data(self, target_ip, msg_type, payload_data, sender_id, sender_name, metadata=None, port=None,
                  auth=None, extra=None, connect_timeout=CONNECT_TIMEOUT, transfer=None, source=None,
                  expect_ack=False):
        """
        שולח הודעה/קובץ/תיקייה. auth: {'secret': S} לחתימת HMAC, או {'pair_secret': S}
        להיכרות ראשונה. extra: שדות נוספים ל-header (recipient_id, want_reply...).
        source: מקור נתונים מוכן (ראה sources.py); בלעדיו נוצר מקור מהנתיב שב-payload_data.
        expect_ack: הצד השני תומך באישורים, ולכן סגירה בלי אישור היא כישלון.
        מחזיר True רק אם הצד השני קיבל ואישר (או גרסה ישנה שלא שולחת אישור).
        """
        if msg_type in ('file', 'folder') and transfer is None:
            transfer = self.transfers.create('send', os.path.basename(str(payload_data or '')), target_ip)
        ok, error = self._send(target_ip, msg_type, payload_data, sender_id, sender_name, metadata or {}, port,
                               auth, extra, connect_timeout, transfer, source, expect_ack)
        self._local.error = error
        if transfer:
            transfer.finish(ok, SEND_ERRORS.get(error, 'השליחה נכשלה'))
        return ok

    def _send(self, target_ip, msg_type, payload_data, sender_id, sender_name, metadata, port,
              auth, extra, connect_timeout, transfer, source, expect_ack):
        payload = None
        sock = None
        connected = False
        is_body = msg_type in ('file', 'folder')
        try:
            header = {
                "type": msg_type,
                "filename": None,
                "folder_name": None,
                "sender_id": sender_id,
                "sender_name": sender_name,
                "port": self.port,
                "ts": int(time.time()),
                "nonce": uuid.uuid4().hex,
                "proto": PROTOCOL_VERSION,
            }
            if msg_type in ('link', 'text', 'hello', 'discover'):
                payload = (payload_data or '').encode('utf-8')
                if len(payload) > MAX_HEADER_BYTES:
                    return False, 'too_large'
                header["size"] = len(payload)
                header["payload_sha256"] = hashlib.sha256(payload).hexdigest()
            elif is_body:
                # ההכנה לפני החיבור: חיבור פתוח שמחכה לדחיסה נסגר אצל המקבל אחרי שתי דקות
                if source is None:
                    source = self._make_source(msg_type, payload_data, transfer)
                if source is None:
                    return False, 'missing'
                if source.size > MAX_TRANSFER_BYTES:
                    return False, 'too_large'
                header["size"] = source.size
                if msg_type == 'folder':
                    name = metadata.get('folder_name') or getattr(source, 'root_name', None) \
                        or os.path.splitext(os.path.basename(str(payload_data)))[0]
                    header["folder_name"], header["filename"] = name, name + '.zip'
                else:
                    header["filename"] = metadata.get('filename') or os.path.basename(payload_data)
            else:
                return False, 'type'

            if extra:
                header.update(extra)
            if auth and auth.get('pair_secret'):
                header["pair_secret"] = auth['pair_secret']
            elif auth and auth.get('secret'):
                header["auth"] = compute_mac(auth['secret'], header)
            header_bytes = json.dumps(header).encode('utf-8')

            if transfer:
                transfer.set_state('connecting', total=source.size, reset=True)
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(connect_timeout)
            sock.connect((target_ip, port or self.port))
            connected = True
            sock.settimeout(STALL_TIMEOUT)
            if transfer:
                transfer.on_cancel(lambda: self._abort(sock))

            sock.sendall(struct.pack('>I', len(header_bytes)) + header_bytes)
            if payload is not None:
                sock.sendall(payload)
            else:
                transfer.set_state('sending')
                for chunk in coalesce(source.chunks()):
                    transfer.check()
                    if select.select([sock], [], [], 0)[0]:
                        # תשובה לפני הסוף = הצד השני דחה; אין טעם לשלוח את השאר
                        return self._read_ack(sock, expect_ack=True)
                    sock.sendall(chunk)
                    transfer.advance(len(chunk))
                transfer.set_state('finishing')
                sock.settimeout(FINISH_TIMEOUT)

            try:
                sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            return self._read_ack(sock, expect_ack)

        except TransferCancelled:
            return False, 'cancelled'
        except SourceChanged as exc:
            print(f"[Socket] source changed: {exc}")
            return False, 'source_changed'
        except Exception as exc:
            if transfer and transfer.cancelled:
                return False, 'cancelled'
            error = None
            if connected:
                # ייתכן שהצד השני דחה באמצע ההעברה — ננסה לקרוא את התשובה שלו
                try:
                    sock.settimeout(1)
                    ok, reason = self._read_ack(sock, expect_ack=True)
                    error = None if ok or reason == 'io' else reason
                except OSError:
                    pass
            if msg_type != 'discover':
                print(f"[SocketManager] send_data error target={target_ip}:{port} type={msg_type} error={exc}")
            return False, error or ('io' if connected else 'connect')
        finally:
            if sock is not None:
                sock.close()

    @staticmethod
    def _abort(sock):
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        sock.close()

    @staticmethod
    def _read_ack(sock, expect_ack):
        answer = sock.recv(1)
        if answer == ACK_REJECTED:
            try:
                sock.settimeout(2)
                return False, REJECT_REASONS.get(sock.recv(1), 'rejected')
            except OSError:
                return False, 'rejected'
        if not answer and expect_ack:
            return False, 'io'
        return True, None       # אושר, או גרסה ישנה שפשוט סוגרת את החיבור

    @staticmethod
    def _make_source(msg_type, path, transfer=None):
        if os.path.isdir(path):
            if msg_type != 'folder':
                return None
            if transfer:
                transfer.set_state('preparing')
            return FolderSource(path, on_scan=transfer.check if transfer else None)
        if os.path.isfile(path) and (msg_type == 'file' or path.lower().endswith('.zip')):
            return FileSource(path)
        return None


class DiscoveryManager:
    def __init__(self, my_id, my_name, on_peer_found_callback, port=5051, chat_port=None):
        self.my_id = my_id
        self.my_name = my_name
        self.on_peer_found_callback = on_peer_found_callback
        self.port = port
        self.chat_port = chat_port
        self.is_running = False
        self._broadcast_sock = None
        self._listen_sock = None

    def start(self):
        self.is_running = True
        threading.Thread(target=self._broadcast_loop, daemon=True).start()
        threading.Thread(target=self._listen_loop, daemon=True).start()

    def stop(self):
        self.is_running = False
        for sock in (self._broadcast_sock, self._listen_sock):
            if sock:
                try:
                    sock.close()
                except OSError:
                    pass
        self._broadcast_sock = None
        self._listen_sock = None

    def set_name(self, new_name):
        self.my_name = new_name

    @staticmethod
    def broadcast_targets():
        """
        ב-Windows שידור ל-255.255.255.255 יוצא לרוב רק דרך המתאם הראשי, ולכן מחשבים
        בנקודה החמה לא תמיד שומעים אותו. משדרים גם לכתובת השידור של כל רשת מקומית.
        """
        targets = ['255.255.255.255', '192.168.137.255']
        for ip in local_ipv4s():
            directed = '.'.join(ip.split('.')[:3]) + '.255'
            if directed not in targets:
                targets.append(directed)
        return targets

    def _payload(self):
        return json.dumps({"id": self.my_id, "name": self.my_name, "port": self.chat_port,
                           "proto": PROTOCOL_VERSION, "platform": "windows"}).encode('utf-8')

    def announce_to(self, ip):
        """שולח את הודעת הגילוי ישירות לכתובת אחת (unicast) — עובד גם כשה-broadcast חסום,
        וכל גרסה (מחשב ישן, אנדרואיד) מטפלת בה בשקט כמו בשידור רגיל."""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.sendto(self._payload(), (ip, self.port))
            return True
        except OSError:
            return False

    def _broadcast_loop(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._broadcast_sock = sock
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        while self.is_running:
            payload = self._payload()
            for target in self.broadcast_targets():
                try:
                    sock.sendto(payload, (target, self.port))
                except Exception:
                    pass
            time.sleep(3)
        try:
            sock.close()
        except OSError:
            pass
        if self._broadcast_sock is sock:
            self._broadcast_sock = None

    def _listen_loop(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._listen_sock = sock
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        except (AttributeError, OSError):
            pass
        try:
            sock.bind(('', self.port))
        except OSError as e:
            print(f"[Discovery] Port {self.port} might be in use: {e}")
            return

        sock.settimeout(1.0)
        while self.is_running:
            try:
                data, addr = sock.recvfrom(2048)
                peer_info = json.loads(data.decode('utf-8'))
                if not isinstance(peer_info, dict):
                    continue
                peer_id = peer_info.get('id')
                peer_name = peer_info.get('name')
                peer_port = peer_info.get('port')
                if not isinstance(peer_port, int):
                    peer_port = None
                proto = peer_info.get('proto')
                proto = proto if isinstance(proto, int) else 1
                platform = peer_info.get('platform') if isinstance(peer_info.get('platform'), str) else None
                if isinstance(peer_id, str) and isinstance(peer_name, str) and peer_id and self.on_peer_found_callback:
                    self.on_peer_found_callback(peer_id, peer_name, addr[0], peer_port, proto, platform)
            except socket.timeout:
                continue
            except OSError:
                if not self.is_running:
                    break
            except Exception:
                pass
        try:
            sock.close()
        except OSError:
            pass
        if self._listen_sock is sock:
            self._listen_sock = None
