import hashlib
import hmac
import json
import os
import re
import shutil
import socket
import struct
import tempfile
import threading
import time
import uuid
import zipfile

# תקרות הגנה מפני קלט זדוני
MAX_HEADER_BYTES = 1 * 1024 * 1024               # 1MB ל-header JSON ולהודעות טקסט
MAX_TRANSFER_BYTES = 5 * 1024 * 1024 * 1024      # 5GB לקובץ/תיקייה בודדים (דחוסים)
MAX_EXTRACT_BYTES = 20 * 1024 * 1024 * 1024      # 20GB אחרי חילוץ תיקייה (הגנת zip bomb)
MAX_EXTRACT_MEMBERS = 200_000                    # מספר קבצים מרבי בתיקייה אחת
DISK_RESERVE_BYTES = 500 * 1024 * 1024           # תמיד להשאיר לפחות 500MB פנויים בדיסק

ACK_OK = b'\x01'
# גרסת הפרוטוקול. 2 = תומך ב-hello/אימות/אישור קבלה. מכשירים בלי השדה הזה (הגרסה
# הקודמת של התוכנה, והאפליקציה הנוכחית לאנדרואיד) מקבלים רק הודעות רגילות,
# כי כל סוג לא מוכר מוצג אצלם כטקסט בצ'אט.
PROTOCOL_VERSION = 2
ACK_REJECTED = b'\x00'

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
        self.on_progress_callback = None
        # authorize_callback(header, sender_ip) -> bool. נקרא לפני קבלת גוף הקובץ
        # (ולהודעות טקסט — אחרי קבלת הטקסט ואימות ה-hash שלו). None => הכל מתקבל.
        self.authorize_callback = None
        self.last_send_error = None

        os.makedirs(self.save_dir, exist_ok=True)
        self._cleanup_partial_files()

    def set_callback(self, callback_function):
        self.on_receive_callback = callback_function

    def set_progress_callback(self, callback_function):
        self.on_progress_callback = callback_function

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
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            self.server_socket.bind(('0.0.0.0', self.port))
        except OSError:
            self.server_socket.close()
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_socket.bind(('0.0.0.0', 0))
        self.port = self.server_socket.getsockname()[1]
        self.server_socket.listen(16)
        self.is_running = True
        threading.Thread(target=self._accept_connections, daemon=True).start()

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
    def _send_ack(conn, ok):
        try:
            conn.sendall(ACK_OK if ok else ACK_REJECTED)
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
            conn.settimeout(120)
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
                    self._send_ack(conn, False)
                    return
                payload_data = raw_payload.decode('utf-8', errors='replace')
                if self.on_receive_callback:
                    self.on_receive_callback(sender_ip, sender_id, sender_name, msg_type, payload_data, sender_port)
                self._send_ack(conn, True)

            elif msg_type in ('file', 'folder'):
                if not isinstance(content_size, int) or content_size < 0 or content_size > MAX_TRANSFER_BYTES:
                    print(f"[Socket] Rejected {msg_type} size={content_size} from {sender_ip}")
                    self._send_ack(conn, False)
                    return
                free = _free_disk_bytes(self.save_dir)
                if free is not None and content_size + DISK_RESERVE_BYTES > free:
                    print(f"[Socket] Rejected {msg_type}: not enough disk space")
                    self._send_ack(conn, False)
                    return
                # אימות לפני שכותבים בית אחד לדיסק
                if not self._authorized(header, sender_ip):
                    self._send_ack(conn, False)
                    return

                content_for_callback = self._receive_body(conn, header, msg_type, content_size)
                if content_for_callback is None:
                    self._send_ack(conn, False)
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

    def _receive_body(self, conn, header, msg_type, content_size):
        """
        מקבל את גוף הקובץ לקובץ זמני (.part_), ורק אם הגיע במלואו — מעביר לשם
        סופי ייחודי (קובץ) או מחלץ לתיקייה ייחודית (תיקייה). מחזיר נתיב או None.
        """
        part_path = os.path.join(self.save_dir, f".part_{uuid.uuid4().hex}")
        received_bytes = 0
        last_update_percent = 0
        if self.on_progress_callback:
            self.on_progress_callback('receive', 0)
        try:
            with open(part_path, 'wb') as f:
                while received_bytes < content_size:
                    chunk = conn.recv(min(65536, content_size - received_bytes))
                    if not chunk:
                        break
                    f.write(chunk)
                    received_bytes += len(chunk)
                    if content_size > 0:
                        percent = int((received_bytes / content_size) * 100)
                        if percent >= last_update_percent + 1 and percent < 100:
                            if self.on_progress_callback:
                                self.on_progress_callback('receive', percent)
                            last_update_percent = percent

            if received_bytes < content_size:
                print(f"[Socket] Transfer cut off: {received_bytes}/{content_size}")
                return None

            if msg_type == 'file':
                safe_filename = sanitize_filename(header.get('filename'), f"file_{int(time.time())}")
                final_path = unique_path(self.save_dir, safe_filename)
                os.replace(part_path, final_path)
                return final_path

            raw_folder = header.get('folder_name') or os.path.splitext(sanitize_filename(header.get('filename'), 'folder'))[0]
            folder_name = sanitize_filename(raw_folder, f"folder_{int(time.time())}")
            return self._extract_zip_archive(part_path, folder_name)
        except Exception as exc:
            print(f"[Socket] receive error: {exc}")
            return None
        finally:
            if self.on_progress_callback:
                self.on_progress_callback('receive', 100)
            if os.path.exists(part_path):
                try:
                    os.remove(part_path)
                except OSError:
                    pass

    def _create_zip_archive(self, folder_path):
        temp_fd, archive_path = tempfile.mkstemp(suffix='.zip', prefix='folder_')
        os.close(temp_fd)
        folder_name = os.path.basename(os.path.normpath(folder_path))
        with zipfile.ZipFile(archive_path, 'w', compression=zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
            for root, dirs, files in os.walk(folder_path):
                rel_root = os.path.relpath(root, folder_path)
                rel_root = '' if rel_root == '.' else rel_root
                if not files and not dirs:
                    # שמירת תיקיות ריקות
                    zf.writestr(os.path.join(folder_name, rel_root, '').replace('\\', '/'), '')
                for filename in files:
                    full_path = os.path.join(root, filename)
                    arcname = os.path.join(folder_name, rel_root, filename)
                    zf.write(full_path, arcname)
        return archive_path

    def _extract_zip_archive(self, zip_path, folder_name):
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
                        os.makedirs(target_path, exist_ok=True)
                        continue
                    os.makedirs(os.path.dirname(target_path), exist_ok=True)
                    # ZipExtFile מגביל את הפלט ל-file_size המוצהר, ולכן הסכום שנבדק למעלה מחייב
                    with zf.open(member) as src, open(target_path, 'wb') as dst:
                        shutil.copyfileobj(src, dst, 1024 * 1024)
            except Exception:
                shutil.rmtree(target_dir, ignore_errors=True)
                raise
        return target_dir

    def send_data(self, target_ip, msg_type, payload_data, sender_id, sender_name, metadata=None, port=None,
                  auth=None, extra=None, connect_timeout=2):
        """
        שולח הודעה/קובץ/תיקייה. auth: {'secret': S} לחתימת HMAC, או {'pair_secret': S}
        להיכרות ראשונה. extra: שדות נוספים ל-header (recipient_id, want_reply...).
        מחזיר True רק אם הצד השני קיבל ואישר (או גרסה ישנה שלא שולחת אישור).
        """
        self.last_send_error = None
        client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client_socket.settimeout(connect_timeout)
        archive_path = None
        cleanup_archive = False
        connected = False
        try:
            target_port = port or self.port
            client_socket.connect((target_ip, target_port))
            connected = True
            # ה-timeout הקצר נועד רק לחיבור; העברת קבצים גדולים יכולה להימשך זמן רב
            client_socket.settimeout(300)

            payload_bytes = None
            filename = None
            folder_name = None
            if msg_type in ('link', 'text', 'hello', 'discover'):
                payload_bytes = (payload_data or '').encode('utf-8')
                size = len(payload_bytes)
            elif msg_type == 'file':
                if not os.path.isfile(payload_data):
                    self.last_send_error = 'missing'
                    return False
                size = os.path.getsize(payload_data)
                filename = (metadata or {}).get('filename') or os.path.basename(payload_data)
            elif msg_type == 'folder':
                if os.path.isdir(payload_data):
                    archive_path = self._create_zip_archive(payload_data)
                    cleanup_archive = True
                    default_name = os.path.basename(os.path.normpath(payload_data))
                elif os.path.isfile(payload_data) and payload_data.lower().endswith('.zip'):
                    archive_path = payload_data
                    default_name = os.path.splitext(os.path.basename(payload_data))[0]
                else:
                    self.last_send_error = 'missing'
                    return False
                size = os.path.getsize(archive_path)
                filename = os.path.basename(archive_path)
                folder_name = (metadata or {}).get('folder_name') or default_name
            else:
                self.last_send_error = 'type'
                return False

            header = {
                "type": msg_type,
                "size": size,
                "filename": filename,
                "folder_name": folder_name,
                "sender_id": sender_id,
                "sender_name": sender_name,
                "port": self.port,
                "ts": int(time.time()),
                "nonce": uuid.uuid4().hex,
                "proto": PROTOCOL_VERSION,
            }
            if payload_bytes is not None:
                header["payload_sha256"] = hashlib.sha256(payload_bytes).hexdigest()
            if extra:
                header.update(extra)
            if auth and auth.get('pair_secret'):
                header["pair_secret"] = auth['pair_secret']
            elif auth and auth.get('secret'):
                header["auth"] = compute_mac(auth['secret'], header)
            header_bytes = json.dumps(header).encode('utf-8')

            client_socket.sendall(struct.pack('>I', len(header_bytes)))
            client_socket.sendall(header_bytes)

            if payload_bytes is not None:
                client_socket.sendall(payload_bytes)
            else:
                source_path = payload_data if msg_type == 'file' else archive_path
                sent_bytes = 0
                last_update_percent = 0
                if self.on_progress_callback:
                    self.on_progress_callback('send', 0)
                with open(source_path, 'rb') as f:
                    while chunk := f.read(65536):
                        client_socket.sendall(chunk)
                        sent_bytes += len(chunk)
                        if size > 0:
                            percent = int((sent_bytes / size) * 100)
                            if percent >= last_update_percent + 1 and percent < 100:
                                if self.on_progress_callback:
                                    self.on_progress_callback('send', percent)
                                last_update_percent = percent

            # המתנה לאישור. גרסה ישנה פשוט סוגרת את החיבור (b'') — נחשב כהצלחה.
            try:
                client_socket.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            ack = client_socket.recv(1)
            if ack == ACK_REJECTED:
                self.last_send_error = 'rejected'
                return False
            return True

        except Exception as exc:
            if connected and self.last_send_error is None:
                # ייתכן שהצד השני דחה באמצע ההעברה — ננסה לקרוא את התשובה שלו
                try:
                    client_socket.settimeout(1)
                    if client_socket.recv(1) == ACK_REJECTED:
                        self.last_send_error = 'rejected'
                except OSError:
                    pass
            if self.last_send_error is None:
                self.last_send_error = 'io' if connected else 'connect'
            if msg_type not in ('discover',):
                print(f"[SocketManager] send_data error target={target_ip}:{port} type={msg_type} error={exc}")
            return False
        finally:
            if msg_type in ('file', 'folder') and self.on_progress_callback:
                self.on_progress_callback('send', 100)
            if cleanup_archive and archive_path and os.path.exists(archive_path):
                try:
                    os.remove(archive_path)
                except OSError:
                    pass
            client_socket.close()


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
