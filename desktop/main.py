import asyncio
import atexit
import base64
import json
import os
import queue
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import uuid
import webbrowser
from concurrent.futures import ThreadPoolExecutor

try:  # tkinter קיים תמיד ב-Windows; הייבוא המותנה מאפשר להריץ בדיקות גם בלעדיו
    import tkinter as tk
    from tkinter import filedialog, messagebox, simpledialog
except ImportError:  # pragma: no cover
    tk = filedialog = messagebox = simpledialog = None

import eel

from database_manager import DatabaseManager
from network_manager import NetworkManager, generate_key, generate_ssid, is_valid_key, is_valid_ssid
from socket_manager import (MAX_TRANSFER_BYTES, PROTOCOL_VERSION, DiscoveryManager, SocketManager,
                            local_ipv4s, sanitize_filename, unique_path, verify_mac)
from web_share import WebShareManager
import qr_encoder

QR_PREFIX = "YCONNECT:"

# סיומות שהפעלתן מריצה קוד — לפני פתיחה מבקשים אישור מפורש
DANGEROUS_EXTENSIONS = {
    '.exe', '.com', '.bat', '.cmd', '.msi', '.msp', '.scr', '.pif', '.cpl', '.ps1', '.psm1',
    '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.hta', '.lnk', '.url', '.reg', '.jar',
    '.msc', '.appx', '.msix', '.appref-ms', '.application', '.gadget', '.inf', '.sys', '.dll',
}

HELLO_INTERVAL_SECONDS = 20       # לכל היותר hello אחד לכל מחשב+כתובת בפרק זמן זה
REJECT_NOTIFY_SECONDS = 60        # לא להציף בהתראות על הודעות שנחסמו
DROP_MAX_CHUNK_BYTES = 8 * 1024 * 1024


class ChatApp:
    def __init__(self, base_dir=None, start_services=True):
        # ב-EXE של קובץ יחיד (frozen) __file__ מצביע לתיקייה זמנית שנמחקת ביציאה;
        # לכן נתוני המשתמש (DB/זהות/הגדרות/קבצים) נשמרים ליד קובץ ההרצה עצמו.
        if base_dir:
            self.base_dir = base_dir
        elif getattr(sys, 'frozen', False):
            self.base_dir = os.path.dirname(sys.executable)
        else:
            self.base_dir = os.path.dirname(os.path.abspath(__file__))
        self.identity_file = os.path.join(self.base_dir, "my_identity.json")
        self.settings_file = os.path.join(self.base_dir, "settings.json")

        self.load_or_create_identity()
        self.settings = self._load_settings()

        self.db = DatabaseManager(os.path.join(self.base_dir, "local_chat.db"))
        self.port = self._load_port()
        # תיקיית staging לקבצים נכנסים — נשארים כאן עד שהמשתמש בוחר לשמור
        self.staging_dir = os.path.join(self.base_dir, "Received_Files")
        self.drop_dir = os.path.join(self.base_dir, "Dropped_Files")
        shutil.rmtree(self.drop_dir, ignore_errors=True)  # שאריות מהפעלה קודמת

        self.sock = SocketManager(port=self.port, save_dir=self.staging_dir)
        self.net = NetworkManager(default_ssid=self.settings["hotspot_ssid"], default_key=self.settings["hotspot_key"])
        self.net.set_credentials(self.settings.get("hotspot_ssid"), self.settings.get("hotspot_key"))

        # שרת שיתוף בדפדפן — עבור חברים ללא התוכנה (מגיש דף הורדה על הנקודה החמה)
        self.web_share_upload_dir = os.path.join(self.base_dir, "Browser_Uploads")
        self.web_share = WebShareManager(
            host_ip_provider=self.net.get_hotspot_ip,
            upload_dir=self.web_share_upload_dir,
        )
        self.web_share.on_upload_callback = self._on_browser_upload
        self.web_share.on_progress_callback = self.update_progress_bar

        self.current_chat_id = None
        self.current_chat_ip = None
        self.current_chat_port = None
        self.contacts = []

        self._hello_lock = threading.Lock()
        # קריאה+כתיבה של הסוד המשותף חייבות להיות אטומיות (שליחה וקבלה רצות בתהליכונים שונים)
        self._auth_lock = threading.RLock()
        self._hello_last = {}
        self._reject_last = {}
        # מה כל מכשיר הודיע על עצמו בשידור: גרסת פרוטוקול ופלטפורמה
        self._peer_proto = {}
        self._peer_platform = {}
        self._drops = {}
        self._drops_lock = threading.Lock()
        self._closed = False

        # העברות קבצים רצות אחת אחרי השנייה (פס התקדמות אחד, בלי להעמיס על הרשת)
        self._transfer_queue = queue.Queue()

        self.sock.set_callback(self.handle_incoming_message)
        self.sock.set_progress_callback(self.update_progress_bar)
        self.sock.set_authorize_callback(self.authorize_incoming)
        self.discovery = None

        if start_services:
            threading.Thread(target=self._transfer_worker, daemon=True).start()
            self.sock.start_server()
            self.port = self.sock.port
            self.save_identity()
            self.discovery = DiscoveryManager(self.my_id, self.my_name, self.on_peer_discovered, chat_port=self.port)
            self.discovery.start()

    # ------------------------- הגדרות -------------------------
    def _default_download_dir(self):
        candidate = os.path.join(os.path.expanduser("~"), "Downloads")
        if os.path.isdir(candidate):
            return candidate
        return os.path.join(self.base_dir, "Saved_Files")

    def _default_settings(self):
        return {
            "download_dir": self._default_download_dir(),
            "theme": "dark",
            "hotspot_ssid": "",
            "hotspot_key": "",
            "delete_unsaved_on_close": True,
        }

    def _load_settings(self):
        defaults = self._default_settings()
        try:
            with open(self.settings_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                defaults.update({k: v for k, v in data.items() if k in defaults})
        except Exception:
            pass
        if not defaults.get("download_dir"):
            defaults["download_dir"] = self._default_download_dir()
        # במקום סיסמה קבועה לכל ההתקנות — שם וסיסמה אקראיים שנוצרים פעם אחת ונשמרים
        changed = False
        if not is_valid_ssid(str(defaults.get("hotspot_ssid") or "")):
            defaults["hotspot_ssid"] = generate_ssid()
            changed = True
        if not is_valid_key(str(defaults.get("hotspot_key") or "")):
            defaults["hotspot_key"] = generate_key()
            changed = True
        if changed:
            self.settings = defaults
            self._save_settings()
        return defaults

    def _save_settings(self):
        try:
            with open(self.settings_file, "w", encoding="utf-8") as f:
                json.dump(self.settings, f, ensure_ascii=False, indent=2)
        except Exception as exc:
            print(f"[Settings] save error: {exc}")

    def get_settings(self):
        return self.settings

    def set_settings(self, new_settings):
        if not isinstance(new_settings, dict):
            return self.settings
        allowed = set(self._default_settings().keys())
        errors = []
        for key, value in new_settings.items():
            if key not in allowed:
                continue
            if key == "hotspot_ssid":
                value = str(value or "").strip()
                if not value:
                    continue  # ריק => משאירים את הקיים
                if not is_valid_ssid(value):
                    errors.append("שם הרשת יכול להכיל עד 32 אותיות, ספרות, רווח, מקף או נקודה")
                    continue
            if key == "hotspot_key":
                value = str(value or "").strip()
                if not value:
                    continue
                if not is_valid_key(value):
                    errors.append("הסיסמה צריכה להיות 8–63 אותיות באנגלית/ספרות (ללא רווחים)")
                    continue
            self.settings[key] = value
        download_dir = self.settings.get("download_dir")
        if download_dir:
            try:
                os.makedirs(download_dir, exist_ok=True)
            except Exception:
                self.settings["download_dir"] = self._default_download_dir()
        self.net.set_credentials(self.settings.get("hotspot_ssid"), self.settings.get("hotspot_key"))
        self._save_settings()
        if errors:
            eel.show_notification("חלק מההגדרות לא נשמרו", "; ".join(errors))
        return self.settings

    def choose_download_dir(self):
        chosen = self._ask_directory("בחר תיקיית שמירה לקבצים")
        if chosen:
            self.settings["download_dir"] = chosen
            self._save_settings()
            eel.show_notification("עודכן", f"קבצים שמורים יישמרו אל: {chosen}")
        return self.settings.get("download_dir")

    # ------------------------- זהות -------------------------
    def load_or_create_identity(self):
        config_file = self.identity_file
        if os.path.exists(config_file):
            try:
                with open(config_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    self.my_id = data.get("id") or uuid.uuid4().hex
                    self.my_name = data.get("name") or data.get("computer_name") or self._default_name()
            except Exception:
                self._create_new_identity(config_file)
        else:
            self._create_new_identity(config_file)

    def _create_new_identity(self, config_file):
        self.my_id = uuid.uuid4().hex
        self.my_name = self._default_name()
        os.makedirs(os.path.dirname(config_file), exist_ok=True)
        with open(config_file, "w", encoding="utf-8") as f:
            json.dump({"id": self.my_id, "name": self.my_name}, f)

    def _default_name(self):
        try:
            return socket.gethostname()
        except Exception:
            return "המחשב שלי"

    def save_identity(self):
        os.makedirs(os.path.dirname(self.identity_file), exist_ok=True)
        with open(self.identity_file, "w", encoding="utf-8") as f:
            json.dump({"id": self.my_id, "name": self.my_name, "port": self.port}, f, ensure_ascii=False)

    @staticmethod
    def _find_free_port(start_port=5050, max_attempts=20, host='0.0.0.0'):
        """מחפש פורט פנוי על אותה כתובת שהשרת יאזין עליה בפועל."""
        candidate = start_port
        for _ in range(max_attempts):
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                    try:
                        sock.setsockopt(socket.SOL_SOCKET, getattr(socket, 'SO_EXCLUSIVEADDRUSE', socket.SO_REUSEADDR), 1)
                    except OSError:
                        pass
                    sock.bind((host, candidate))
                    sock.listen(1)
                    return candidate
            except OSError:
                candidate += 1
        return 0

    def _load_port(self):
        try:
            with open(self.identity_file, "r", encoding="utf-8") as f:
                data = json.load(f)
                port = data.get("port")
                if isinstance(port, int) and port > 0:
                    return self._find_free_port(start_port=port, max_attempts=10) or port
        except Exception:
            pass
        return self._find_free_port(start_port=5050, max_attempts=30) or 5050

    # ------------------------- דחיפה לממשק -------------------------
    def _push_contacts(self):
        self.contacts = self.db.get_contacts()
        eel.update_contacts_from_backend(self.contacts)

    def _push_status(self, status, kind):
        eel.update_network_status(status, kind)

    def _push_my_name(self):
        eel.update_my_name(self.my_name)

    def _push_chat(self):
        if not self.current_chat_id:
            eel.refresh_chat_from_backend([])
            return
        eel.refresh_chat_from_backend(self.db.get_chat_history(self.current_chat_id))

    def update_progress_bar(self, direction, percent):
        eel.update_transfer_status("⬆️ שולח..." if direction == "send" else "⬇️ מקבל...", percent)

    # ------------------------- אימות וזיהוי מחשבים -------------------------
    # כל זוג מחשבים מסכים פעם אחת (בהיכרות הראשונה) על סוד משותף אקראי, ומאז כל
    # הודעה נחתמת ב-HMAC עם הסוד. מחשב שרק "טוען" שהוא איש קשר קיים (ה-id משודר
    # לכולם ב-broadcast) לא יכול לחתום, ולכן לא יכול להתחזות או "לגנוב" את הכתובת שלו.
    def _auth_for(self, contact_id):
        with self._auth_lock:
            return self._auth_for_locked(contact_id)

    def _auth_for_locked(self, contact_id):
        contact = self.db.get_contact(contact_id)
        if not contact:
            return None
        if contact.get("secret"):
            if contact.get("secret_owner") == "me" and not contact.get("confirmed"):
                # הצד השני עוד לא הוכיח שקיבל את הסוד — ממשיכים להציע אותו
                return {"pair_secret": contact["secret"]}
            return {"secret": contact["secret"]}
        secret = secrets.token_hex(32)
        self.db.set_contact_secret(contact_id, secret, "me", False)
        return {"pair_secret": secret}

    @staticmethod
    def _extra_for(contact_id):
        # recipient_id מונע מסירה למחשב אחר שקיבל בינתיים את אותה כתובת IP
        if contact_id and not str(contact_id).startswith("manual_"):
            return {"recipient_id": contact_id}
        return None

    def authorize_incoming(self, header, sender_ip):
        """נקרא מה-socket לפני קבלת תוכן. מחזיר False כדי לדחות את ההודעה."""
        with self._auth_lock:
            return self._authorize_locked(header, sender_ip)

    def _authorize_locked(self, header, sender_ip):
        msg_type = header.get("type")
        sender_id = header.get("sender_id")
        if not isinstance(sender_id, str) or not sender_id or sender_id == self.my_id:
            return False
        recipient = header.get("recipient_id")
        if recipient is not None and recipient != self.my_id:
            return False  # ההודעה נועדה למחשב אחר שהיה בכתובת הזו
        if msg_type == "discover":
            return True  # בקשת "מי שם?" מסריקה — מטופלת בזהירות ב-on_peer_discovered

        contact = self.db.get_contact(sender_id)
        if not contact:
            manual = self.db.find_manual_contact_by_ip(sender_ip)
            if manual:
                self.db.merge_contact(manual["id"], sender_id)
                contact = self.db.get_contact(sender_id)

        pair = header.get("pair_secret")
        if not (isinstance(pair, str) and 16 <= len(pair) <= 256):
            pair = None
        has_auth = "auth" in header
        if pair or has_auth or isinstance(header.get("proto"), int) and header["proto"] >= 2:
            self._mark_modern(sender_id)

        if contact and contact.get("secret"):
            if has_auth:
                if verify_mac(contact["secret"], header):
                    if not contact.get("confirmed"):
                        self.db.mark_contact_confirmed(sender_id)
                    return True
                return self._reject(contact, sender_ip)
            if pair:
                if pair == contact["secret"]:
                    self.db.mark_contact_confirmed(sender_id)
                    return True
                if contact.get("confirmed"):
                    return self._reject(contact, sender_ip)
                # שני הצדדים הציעו סוד בו-זמנית — הכלל: נשאר הסוד של בעל ה-id הקטן
                if contact.get("secret_owner") == "me" and self.my_id < sender_id:
                    self._send_hello(sender_id, want_reply=True, ip=sender_ip, port=header.get("port"), force=True)
                else:
                    self.db.set_contact_secret(sender_id, pair, "them", True)
                return True
            if contact.get("confirmed"):
                return self._reject(contact, sender_ip)
            return True  # איש קשר שעדיין לא הוכיח את עצמו — כנראה גרסה ישנה של התוכנה

        if pair:
            if not contact:
                name = header.get("sender_name") if isinstance(header.get("sender_name"), str) else sender_ip
                self.db.add_or_update_contact(sender_id, name or sender_ip, sender_ip, header.get("port"))
            self.db.set_contact_secret(sender_id, pair, "them", True)
        return True

    def _reject(self, contact, sender_ip):
        now = time.time()
        if now - self._reject_last.get(contact["id"], 0) > REJECT_NOTIFY_SECONDS:
            self._reject_last[contact["id"]] = now
            try:
                eel.show_notification(
                    "⚠️ נחסמה הודעה לא מאומתת",
                    f"מחשב בכתובת {sender_ip} התחזה ל-'{contact['name']}'. "
                    f"אם '{contact['name']}' הותקן מחדש — לחץ 'אפס אבטחה' ליד שמו.")
            except Exception:
                pass
        print(f"[Auth] rejected message claiming to be {contact['id']} from {sender_ip}")
        return False

    def _mark_modern(self, peer_id):
        if peer_id:
            self._peer_proto[peer_id] = max(self._peer_proto.get(peer_id, 1), PROTOCOL_VERSION)

    def _supports_hello(self, peer_id):
        return self._peer_proto.get(peer_id, 1) >= 2

    def _is_legacy_android(self, contact_id):
        """האפליקציה הנוכחית לאנדרואיד לא מבינה תיקיות/פינג (מציגה/קורסת) — שולחים לה חלופה."""
        if self._supports_hello(contact_id):
            return False
        if str(contact_id).startswith('android_') or self._peer_platform.get(contact_id) == 'android':
            return True
        contact = self.db.get_contact(contact_id, include_secret=False)
        name = (contact or {}).get('name') or ''
        return name == 'Android Phone' or name.startswith('Android (')

    def reset_contact_security(self, contact_id):
        """מוחק את הסוד המשותף — לשימוש כשהמחשב השני הותקן מחדש. ההיכרות תתבצע שוב."""
        if contact_id:
            self.db.set_contact_secret(contact_id, None, None, False)
            self._hello_last = {k: v for k, v in self._hello_last.items() if k[0] != contact_id}
            self._push_contacts()
            eel.show_notification("אבטחה אופסה", "ההיכרות עם המחשב תתבצע מחדש בפעם הבאה שהוא יתחבר")
            self._send_hello(contact_id, want_reply=True, force=True)
        return self.db.get_contacts()

    def _send_hello(self, contact_id, want_reply, ip=None, port=None, force=False):
        """הודעת היכרות/אימות שקטה (ללא חלון קופץ). רצה ברקע, עם הגבלת קצב."""
        if not self._supports_hello(contact_id):
            return  # מכשיר ישן/אנדרואיד — hello היה מופיע אצלו כהודעת טקסט
        contact = self.db.get_contact(contact_id)
        if not contact:
            return
        target_ip = ip or contact.get("ip")
        target_port = port if isinstance(port, int) and port > 0 else contact.get("port")
        if not target_ip:
            return
        key = (contact_id, target_ip)
        with self._hello_lock:
            now = time.time()
            if not force and now - self._hello_last.get(key, 0) < HELLO_INTERVAL_SECONDS:
                return
            self._hello_last[key] = now

        def worker():
            payload = json.dumps({"want_reply": bool(want_reply)})
            self.sock.send_data(target_ip, 'hello', payload, self.my_id, self.my_name, port=target_port,
                                auth=self._auth_for(contact_id), extra=self._extra_for(contact_id))
        threading.Thread(target=worker, daemon=True).start()

    # ------------------------- הודעות נכנסות -------------------------
    def handle_incoming_message(self, sender_ip, sender_id, sender_name, msg_type, content, sender_port=None):
        if msg_type == 'discover':
            self.on_peer_discovered(sender_id, sender_name, sender_ip, sender_port)
            return

        # ההודעה עברה אימות — מותר לעדכן את כתובת המחשב לפי החיבור בפועל
        contact = self.db.get_contact(sender_id)
        if contact:
            resolved_name = contact['name']
            self.db.update_contact_address(sender_id, sender_ip, sender_port)
        else:
            resolved_name = sender_name
            self.db.add_or_update_contact(sender_id, sender_name, sender_ip, port=sender_port)
        if self.current_chat_id == sender_id:
            self.current_chat_ip = sender_ip
            if sender_port:
                self.current_chat_port = sender_port

        if msg_type == 'hello':
            self._mark_modern(sender_id)
            self._push_contacts()
            try:
                want_reply = bool(json.loads(content or '{}').get('want_reply'))
            except (ValueError, AttributeError):
                want_reply = False
            if want_reply:
                self._send_hello(sender_id, want_reply=False, force=True)
            return

        if msg_type == 'link' and content == '__CHAT_PING_REQ__':
            self._push_contacts()
            eel.show_notification("🔔 פינג נכנס!", f"המחשב '{resolved_name}' מנסה להשיג אותך בצ'אט")
            threading.Thread(target=self._show_ping_popup, args=(resolved_name,), daemon=True).start()
            return

        message_id = self.db.save_message(sender_id, False, msg_type, content)
        # קבצים/תיקיות נכנסים נכנסים ל-staging ומסומנים כלא-שמורים עד שהמשתמש יבחר לשמור
        if msg_type in ('file', 'folder') and message_id:
            self.db.track_received_file(message_id, content)
        self._push_contacts()
        eel.update_transfer_status("", 100)

        if self.current_chat_id == sender_id:
            self._push_chat()
        else:
            eel.show_notification("הודעה חדשה", f"התקבלה הודעה חדשה מ-{resolved_name}")

    def _show_ping_popup(self, resolved_name):
        root = None
        try:
            if os.name == 'nt':
                import ctypes
                ctypes.windll.user32.MessageBoxW(None, f"התקבלה בקשת פינג מ-{resolved_name}", "פינג", 0x40 | 0x40000)
                return
            if tk:
                root = tk.Tk()
                root.withdraw()
                messagebox.showinfo("פינג", f"התקבלה בקשת פינג מ-{resolved_name}")
        except Exception:
            pass
        finally:
            if root is not None:
                try:
                    root.destroy()
                except Exception:
                    pass

    def on_peer_discovered(self, peer_id, peer_name, peer_ip, peer_port=None, proto=None, platform=None):
        """
        נקרא מה-broadcast (או מבקשת discover). מידע זה לא מאומת — כל אחד יכול לשדר
        כל id. לכן כתובת של איש קשר מאומת לא משתנה מכאן; במקום זה שולחים לכתובת
        החדשה hello חתום, ורק תשובה חתומה ממנה תעדכן את הכתובת.
        """
        if not peer_id or peer_id == self.my_id:
            return
        if not isinstance(peer_port, int) or not (0 < peer_port < 65536):
            peer_port = None
        if isinstance(proto, int):
            if proto >= 2:
                self._mark_modern(peer_id)
            else:
                self._peer_proto.setdefault(peer_id, 1)
        if platform:
            self._peer_platform[peer_id] = platform

        contact = self.db.get_contact(peer_id)
        if not contact:
            manual = self.db.find_manual_contact_by_ip(peer_ip)
            if manual:
                self.db.merge_contact(manual["id"], peer_id)
                contact = self.db.get_contact(peer_id)
        if not contact:
            self.db.add_or_update_contact(peer_id, peer_name, peer_ip, port=peer_port)
            self._push_contacts()
            self._send_hello(peer_id, want_reply=True)
            return

        changed = contact['ip'] != peer_ip or (peer_port is not None and contact.get('port') != peer_port)
        if contact.get('confirmed'):
            if changed:
                self._send_hello(peer_id, want_reply=True, ip=peer_ip, port=peer_port)
            return

        if changed:
            self.db.update_contact_address(peer_id, peer_ip, peer_port)
            if self.current_chat_id == peer_id:
                self.current_chat_ip = peer_ip
                self.current_chat_port = peer_port or self.current_chat_port
            self._push_contacts()
        self._send_hello(peer_id, want_reply=True)

    # ------------------------- ממשק: אנשי קשר -------------------------
    def on_page_ready(self):
        self._push_contacts()
        self._push_status("מצב רשת: לא מחובר", "idle")
        self._push_my_name()
        self._push_chat()
        return True

    def get_contacts(self):
        return self.db.get_contacts()

    def get_my_name(self):
        return self.my_name

    def _find_contact(self, contact_id=None, contact_ip=None):
        if contact_id:
            contact = self.db.get_contact(contact_id, include_secret=False)
            if contact:
                return contact
        if contact_ip:
            for contact in self.db.get_contacts():
                if contact['ip'] == contact_ip:
                    return contact
        return None

    def _resolve_contact_port(self, contact_id=None, contact_ip=None, fallback_port=None):
        contact = self._find_contact(contact_id, contact_ip)
        if contact and isinstance(contact.get('port'), int) and contact['port'] > 0:
            return contact['port']
        if isinstance(fallback_port, int) and fallback_port > 0 and fallback_port != self.port:
            return fallback_port
        return 5050

    def _resolve_contact_ip(self, contact_id=None, contact_ip=None):
        contact = self._find_contact(contact_id=contact_id)
        if contact and contact.get('ip'):
            return contact['ip']
        return contact_ip

    def select_contact(self, contact_id, contact_ip, contact_port=None):
        self.current_chat_id = contact_id
        self.current_chat_ip = self._resolve_contact_ip(contact_id, contact_ip)
        self.current_chat_port = self._resolve_contact_port(contact_id, contact_ip, contact_port or self.current_chat_port or self.port)
        self._push_chat()
        return self.db.get_chat_history(contact_id)

    def add_contact(self, name, ip):
        if not name or not ip:
            return self.db.get_contacts()
        self.db.add_or_update_contact(f"manual_{ip}", name, ip, port=None)
        self._push_contacts()
        return self.db.get_contacts()

    def rename_contact(self, contact_id, new_name):
        if not contact_id or not new_name:
            return self.db.get_contacts()
        self.db.update_contact_name(contact_id, new_name.strip())
        self._push_contacts()
        return self.db.get_contacts()

    def _current_target(self):
        """מחזיר (ip, port) של השיחה הנוכחית, או None עם הודעת שגיאה."""
        if not self.current_chat_id:
            eel.show_notification("שגיאה", "בחר מחשב קודם")
            return None
        target_ip = self._resolve_contact_ip(self.current_chat_id, self.current_chat_ip)
        if not target_ip:
            eel.show_notification("שגיאה", "לא נמצאה כתובת IP תקינה לאיש הקשר")
            return None
        target_port = self._resolve_contact_port(self.current_chat_id, target_ip, self.current_chat_port)
        self.current_chat_ip = target_ip
        self.current_chat_port = target_port
        return target_ip, target_port

    # ------------------------- ממשק: שליחה -------------------------
    def send_text(self, text):
        if not text:
            return False
        target = self._current_target()
        if not target:
            return False
        msg_type = 'link' if text.startswith(('http://', 'https://', 'www.')) else 'text'
        threading.Thread(target=self._send_and_save, args=(self.current_chat_id, target[0], msg_type, text), daemon=True).start()
        return True

    def trigger_file_dialog(self, file_path=None):
        """בוחר קבצים בדיאלוג של Windows ושולח לפי נתיב — הקובץ נקרא מהדיסק בזרימה, לא נטען לזיכרון."""
        target = self._current_target()
        if not target:
            return None
        paths = [file_path] if file_path else list(self._ask_open_files("בחר קבצים לשליחה"))
        for path in paths:
            if path:
                self._enqueue_transfer(self.current_chat_id, target[0], 'file', path)
        return paths[0] if paths else None

    def trigger_folder_dialog(self, folder_path=None):
        target = self._current_target()
        if not target:
            return None
        if not folder_path:
            folder_path = self._ask_directory("בחר תיקייה לשליחה")
        if folder_path:
            self._enqueue_transfer(self.current_chat_id, target[0], 'folder', folder_path)
        return folder_path

    # --- גרירת קבצים מהממשק: מגיעה בחלקים קטנים, כך שגם קבצים גדולים לא נטענים לזיכרון ---
    def drop_begin(self, contact_id, kind, name):
        """פותח העברה של קובץ/תיקייה שנגררו. מחזיר מזהה העברה או None."""
        if kind not in ('file', 'folder') or not contact_id:
            return None
        if not self._find_contact(contact_id=contact_id):
            eel.show_notification("שגיאה", "אין כתובת IP עבור איש הקשר שנבחר")
            return None
        safe_name = sanitize_filename(name, 'folder' if kind == 'folder' else 'file')
        session_id = uuid.uuid4().hex
        session_dir = os.path.join(self.drop_dir, session_id)
        os.makedirs(session_dir, exist_ok=True)
        root_path = os.path.join(session_dir, safe_name)
        if kind == 'folder':
            os.makedirs(root_path, exist_ok=True)
        with self._drops_lock:
            self._drops[session_id] = {"contact_id": contact_id, "kind": kind, "dir": session_dir,
                                       "root": root_path, "bytes": 0}
        return session_id

    def drop_chunk(self, session_id, rel_path, base64_data, offset=0):
        """מוסיף חלק לקובץ בתוך העברה פתוחה. rel_path — נתיב יחסי בתוך התיקייה."""
        with self._drops_lock:
            session = self._drops.get(session_id)
        if not session:
            return False
        try:
            data = base64.b64decode(base64_data or '', validate=True)
        except Exception:
            return False
        if len(data) > DROP_MAX_CHUNK_BYTES:
            return False
        session["bytes"] += len(data)
        if session["bytes"] > MAX_TRANSFER_BYTES:
            eel.show_notification("שגיאה", "הקובץ גדול מדי (מעל 5GB)")
            return False

        if session["kind"] == 'file':
            target = session["root"]
        else:
            parts = [p for p in str(rel_path or '').replace('\\', '/').split('/') if p and p not in ('.', '..')]
            if len(parts) > 1:
                parts = parts[1:]  # הרכיב הראשון הוא שם התיקייה עצמה
            parts = [sanitize_filename(p, '_') for p in parts]
            if not parts:
                return False
            target = os.path.join(session["root"], *parts)
            real_root = os.path.realpath(session["root"])
            if not os.path.realpath(target).startswith(real_root + os.sep):
                return False
            os.makedirs(os.path.dirname(target), exist_ok=True)
        try:
            with open(target, 'wb' if int(offset or 0) == 0 else 'ab') as f:
                f.write(data)
        except OSError as exc:
            eel.show_notification("שגיאה", f"שגיאת כתיבה לקובץ: {exc}")
            return False
        return True

    def drop_finish(self, session_id):
        """סוגר העברה שנגררה ושולח אותה. הקבצים הזמניים נמחקים אחרי השליחה."""
        with self._drops_lock:
            session = self._drops.pop(session_id, None)
        if not session:
            return False
        if session["kind"] == 'file' and not os.path.exists(session["root"]):
            open(session["root"], 'wb').close()  # קובץ ריק
        contact = self._find_contact(contact_id=session["contact_id"])
        if not contact:
            shutil.rmtree(session["dir"], ignore_errors=True)
            return False
        self._enqueue_transfer(session["contact_id"], contact['ip'], session["kind"], session["root"],
                               cleanup_path=session["dir"])
        return True

    def drop_abort(self, session_id):
        with self._drops_lock:
            session = self._drops.pop(session_id, None)
        if session:
            shutil.rmtree(session["dir"], ignore_errors=True)
        return True

    def send_ping(self):
        target = self._current_target()
        if not target:
            return False
        contact_id = self.current_chat_id

        def worker():
            # האפליקציה הנוכחית לאנדרואיד הייתה מציגה את קוד הפינג כטקסט — שולחים לה הודעה קריאה
            if self._is_legacy_android(contact_id):
                msg_type, body = 'text', f"🔔 {self.my_name} מנסה להשיג אותך"
            else:
                msg_type, body = 'link', '__CHAT_PING_REQ__'
            ok = self.sock.send_data(target[0], msg_type, body, self.my_id, self.my_name, port=target[1],
                                     auth=self._auth_for(contact_id), extra=self._extra_for(contact_id))
            if not ok:
                self._notify_send_failure(target[0])
        threading.Thread(target=worker, daemon=True).start()
        return True

    def start_network(self):
        threading.Thread(target=self._run_network_async, daemon=True).start()
        return True

    def change_my_name(self):
        new_name = None
        if simpledialog:
            root = tk.Tk()
            root.withdraw()
            try:
                new_name = simpledialog.askstring("שם המחשב", "הכנס שם חדש למחשב זה:", initialvalue=self.my_name)
            finally:
                root.destroy()
        if new_name:
            self.set_my_name(new_name)
        return self.my_name

    def set_my_name(self, new_name):
        """הגדרת שם המחשב מתוך פאנל ההגדרות (כך ייראה ממחשבים אחרים)."""
        if new_name and new_name.strip():
            self.my_name = new_name.strip()[:60]
            self.save_identity()
            if self.discovery:
                self.discovery.set_name(self.my_name)
            self._push_my_name()
            eel.show_notification("עודכן", "שם המחשב נשמר ושודר לרשת")
        return self.my_name

    # ------------------------- נקודה חמה + QR -------------------------
    def get_hotspot_info(self):
        """מחזיר את פרטי הנקודה החמה + זהות המחשב, ומחרוזת QR מוכנה לסריקה."""
        info = self.net.get_hotspot_info()
        payload = {
            "id": self.my_id,
            "name": self.my_name,
            "ip": info.get("ip"),
            "port": self.port,
            "ssid": info.get("ssid"),
            "key": info.get("key"),
            "proto": PROTOCOL_VERSION,
        }
        # JSON דחוס (בלי רווחים) => ברקוד קטן יותר וקל יותר לסריקה
        qr_text = QR_PREFIX + json.dumps(payload, ensure_ascii=False, separators=(',', ':'))
        return {
            "ssid": payload["ssid"],
            "key": payload["key"],
            "ip": payload["ip"],
            "port": self.port,
            "active": info.get("active", False),
            "qr": qr_text,
            "qr_svg": self._qr_svg(qr_text),
        }

    @staticmethod
    def _qr_svg(text, size_px=280):
        """הברקוד נוצר בפייתון (ולא בספריית JS) — עובד בכל אורך ועם עברית."""
        try:
            return qr_encoder.to_svg(text, ecl='L', size_px=size_px)
        except Exception as exc:
            print(f"[QR] {exc}")
            return None

    def connect_from_qr(self, payload):
        """מפענח QR שנסרק ממחשב אחר: מתחבר לנקודה החמה ומוסיף אותו כאיש קשר."""
        if not payload:
            return False
        text = payload.strip()
        if text.startswith(QR_PREFIX):
            text = text[len(QR_PREFIX):]
        try:
            data = json.loads(text)
            if not isinstance(data, dict):
                raise ValueError
        except Exception:
            eel.show_notification("שגיאה", "ברקוד לא תקין")
            return False

        peer_id = data.get("id")
        peer_name = str(data.get("name") or "מחשב")[:60]
        peer_ip = data.get("ip")
        peer_port = data.get("port") if isinstance(data.get("port"), int) else None
        ssid = data.get("ssid")
        key = data.get("key")

        if ssid:
            threading.Thread(target=self._connect_wifi_thread, args=(ssid, key), daemon=True).start()

        if isinstance(data.get("proto"), int) and data["proto"] >= 2:
            self._mark_modern(peer_id)
        if isinstance(data.get("platform"), str):
            self._peer_platform[peer_id] = data["platform"]
        if peer_id and peer_ip and peer_id != self.my_id:
            # QR נסרק פיזית מהמסך של המחשב השני — זה מקור אמין לכתובת שלו
            self.db.add_or_update_contact(peer_id, peer_name, peer_ip, port=peer_port)
            self._push_contacts()
            eel.show_notification("נוסף איש קשר", f"'{peer_name}' נוסף מהברקוד")
            # היכרות אחרי שהחיבור לרשת הספיק לעלות
            threading.Timer(6.0, lambda: self._send_hello(peer_id, want_reply=True, force=True)).start()
            return True
        eel.show_notification("שגיאה", "בברקוד חסרים פרטי חיבור")
        return False

    def _connect_wifi_thread(self, ssid, key):
        success, message = self.net.connect_to_wifi(ssid, key)
        eel.show_notification("נקודה חמה" if success else "שגיאת התחברות", message)

    # ------------------------- שיתוף בדפדפן (לחברים ללא התוכנה) -------------------------
    def web_share_status(self):
        status = self.web_share.get_status()
        if status.get("url"):
            status["qr_svg"] = self._qr_svg(status["url"], size_px=220)
        return status

    def web_share_start(self):
        port = self.web_share.start()
        if not port:
            eel.show_notification("שגיאה", "לא ניתן להפעיל את שרת השיתוף")
        else:
            eel.show_notification("שיתוף פעיל", "חברים יכולים להיכנס לכתובת שמוצגת (או לסרוק את הברקוד)")
        return self.web_share_status()

    def web_share_stop(self):
        self.web_share.stop()
        eel.show_notification("שיתוף הופסק", "שרת ההורדות נסגר")
        return self.web_share_status()

    def web_share_add_file(self):
        added = 0
        for path in self._ask_open_files("בחר קבצים לשיתוף בדפדפן"):
            if self.web_share.add_file(path):
                added += 1
        if added:
            eel.show_notification("נוסף לשיתוף", f"נוספו {added} קבצים לשיתוף בדפדפן")
        return self.web_share_status()

    def web_share_add_folder(self):
        folder_path = self._ask_directory("בחר תיקייה לשיתוף בדפדפן")
        if folder_path:
            if self.web_share.add_folder(folder_path):
                eel.show_notification("נוסף לשיתוף", "התיקייה נדחסה ונוספה לשיתוף")
            else:
                eel.show_notification("שגיאה", "לא ניתן להוסיף את התיקייה")
        return self.web_share_status()

    def web_share_remove(self, item_id):
        self.web_share.remove_item(item_id)
        return self.web_share_status()

    def _on_browser_upload(self, record):
        try:
            name = record.get("name", "קובץ")
            eel.show_notification("התקבל קובץ מהדפדפן", f"'{name}' נשמר ומופיע בשיתוף")
            eel.web_share_refresh()
        except Exception:
            pass

    def web_share_open_upload(self, upload_id):
        record = self.web_share.get_upload(upload_id)
        if record:
            self.open_file(record["path"])
        else:
            eel.show_notification("שגיאה", "הקובץ לא נמצא")
        return self.web_share_status()

    def web_share_locate_upload(self, upload_id):
        record = self.web_share.get_upload(upload_id)
        if record:
            self.open_folder(record["path"])
        else:
            eel.show_notification("שגיאה", "הקובץ לא נמצא")
        return self.web_share_status()

    def web_share_remove_upload(self, upload_id, delete_file=False):
        self.web_share.remove_upload(upload_id, delete_file=delete_file)
        return self.web_share_status()

    # ------------------------- קבצים שהתקבלו -------------------------
    def save_received_file(self, message_id):
        """מעביר קובץ/תיקייה שהתקבלו מ-staging אל תיקיית השמירה שהוגדרה."""
        record = self.db.get_received_file(message_id)
        if not record:
            eel.show_notification("שגיאה", "לא נמצא קובץ לשמירה")
            return False
        if record["saved"]:
            eel.show_notification("כבר נשמר", "הקובץ כבר נשמר")
            return True

        temp_path = record["temp_path"]
        if not temp_path or not os.path.exists(temp_path):
            eel.show_notification("שגיאה", "הקובץ המקורי לא נמצא")
            return False

        download_dir = self.settings.get("download_dir") or self._default_download_dir()
        try:
            os.makedirs(download_dir, exist_ok=True)
        except Exception as exc:
            eel.show_notification("שגיאה", f"לא ניתן ליצור את תיקיית השמירה: {exc}")
            return False

        dest = unique_path(download_dir, os.path.basename(os.path.normpath(temp_path)))
        try:
            shutil.move(temp_path, dest)
        except Exception as exc:
            eel.show_notification("שגיאה", f"שמירה נכשלה: {exc}")
            return False

        self.db.mark_received_file_saved(message_id, dest)
        self._push_chat()
        eel.show_notification("נשמר", f"הקובץ נשמר אל: {dest}")
        return True

    @staticmethod
    def _unique_dest(directory, name):
        return unique_path(directory, name)

    # ------------------------- סריקת רשת -------------------------
    def list_connected_devices(self):
        threading.Thread(target=self._list_connected_devices_thread, daemon=True).start()
        return True

    def scan_hotspot_devices(self):
        threading.Thread(target=self._scan_hotspot_devices_thread, daemon=True).start()
        return True

    def _ping_ip(self, target_ip):
        """
        בדיקה שקטה לגמרי, לכל הגרסאות: (1) הודעת גילוי UDP ישירה לכתובת — כל מכשיר
        שמריץ את התוכנה/האפליקציה מוסיף אותנו בשקט (וגרסה חדשה גם עונה ב-hello);
        (2) חיבור TCP בלי לשלוח כלום, רק כדי לספור מי פעיל. אין הודעה שמופיעה בצ'אט.
        """
        if self.discovery:
            self.discovery.announce_to(target_ip)
        try:
            with socket.create_connection((target_ip, 5050), timeout=1.5):
                return True
        except OSError:
            return False

    def _parallel_ping(self, targets, max_workers=60):
        reached = []
        targets = list(dict.fromkeys(targets))
        if not targets:
            return reached
        with ThreadPoolExecutor(max_workers=min(max_workers, len(targets))) as executor:
            for ip, ok in executor.map(lambda ip: (ip, self._ping_ip(ip)), targets):
                if ok:
                    reached.append(ip)
        return reached

    def _local_ipv4s(self):
        return local_ipv4s()

    def _scan_hotspot_devices_thread(self):
        targets = []
        my_ips = set(self._local_ipv4s())
        for host_ip in my_ips:
            base = '.'.join(host_ip.split('.')[:3])
            for last in range(1, 255):
                target_ip = f"{base}.{last}"
                if target_ip not in my_ips:
                    targets.append(target_ip)
        reached = self._parallel_ping(targets)
        if reached:
            eel.show_notification("סריקה הושלמה", f"נמצאו {len(reached)} מכשירים פעילים ברשת")
        else:
            eel.show_notification("סריקה הושלמה", "לא נמצאו מכשירים פעילים בשכבת הרשת")

    def _arp_hotspot_ips(self):
        """קורא את טבלת ה-ARP ומחזיר כתובות בתת-רשת של הנקודה החמה (192.168.137.*) + כל תת-רשת מקומית."""
        ips = set()
        local_prefixes = {'.'.join(ip.split('.')[:3]) for ip in self._local_ipv4s()}
        local_prefixes.add('192.168.137')
        try:
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if os.name == 'nt' else 0
            result = subprocess.run(["arp", "-a"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, text=True, creationflags=creationflags,
                                    check=False, timeout=10)
            for match in re.finditer(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', result.stdout or ""):
                ip = match.group(1)
                prefix = '.'.join(ip.split('.')[:3])
                if prefix in local_prefixes and ip.split('.')[-1] not in ('0', '255'):
                    ips.add(ip)
        except Exception as exc:
            print(f"[Scan] arp error: {exc}")
        return ips

    def _list_connected_devices_thread(self):
        targets = set(self._arp_hotspot_ips())
        targets.update(f"192.168.137.{last}" for last in range(1, 255))
        my_ips = set(self._local_ipv4s())
        reached = self._parallel_ping([ip for ip in targets if ip not in my_ips])
        if reached:
            eel.show_notification("רענון הושלם", f"{len(reached)} מכשירים מחוברים לנקודה החמה")
        else:
            eel.show_notification("רענון הושלם", "לא נמצאו מכשירים מחוברים כרגע")

    # ------------------------- פתיחת קבצים וקישורים -------------------------
    def open_link(self, content):
        content = str(content or '').strip()
        if not content.lower().startswith(('http://', 'https://')):
            content = 'http://' + content
        webbrowser.open(content)

    def _confirm_dangerous(self, path):
        name = os.path.basename(path)
        message = (f"הקובץ '{name}' הוא קובץ הרצה. פתיחה שלו תריץ תוכנה על המחשב שלך.\n\n"
                   f"לפתוח אותו רק אם אתה יודע מי שלח אותו ובוטח בו.\n\nלהריץ בכל זאת?")
        try:
            if os.name == 'nt':
                import ctypes
                MB_YESNO, MB_ICONWARNING, MB_DEFBUTTON2, MB_TOPMOST, MB_RTLREADING = 0x4, 0x30, 0x100, 0x40000, 0x2000
                flags = MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 | MB_TOPMOST | MB_RTLREADING
                return ctypes.windll.user32.MessageBoxW(None, message, "אזהרת אבטחה", flags) == 6
            if messagebox:
                root = tk.Tk()
                root.withdraw()
                try:
                    return messagebox.askyesno("אזהרת אבטחה", message, default='no')
                finally:
                    root.destroy()
        except Exception:
            pass
        return False

    def open_file(self, content):
        if not content or not os.path.exists(content):
            eel.show_notification("שגיאה", f"הקובץ לא נמצא בנתיב: {content}")
            return
        if os.path.isfile(content) and os.path.splitext(content)[1].lower() in DANGEROUS_EXTENSIONS:
            if not self._confirm_dangerous(content):
                return
        try:
            if hasattr(os, 'startfile'):
                os.startfile(content)
            else:
                subprocess.run(['xdg-open', content], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, check=False)
        except Exception as exc:
            eel.show_notification("שגיאה", f"לא ניתן לפתוח את הקובץ: {exc}")

    def open_folder(self, content):
        if content and os.path.exists(content):
            try:
                subprocess.run(['explorer', '/select,', os.path.normpath(content)],
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, check=False)
            except Exception as exc:
                eel.show_notification("שגיאה", f"לא ניתן לפתוח את התיקייה: {exc}")
        else:
            eel.show_notification("שגיאה", f"התיקייה לא נמצאת בנתיב: {content}")

    # ------------------------- דיאלוגים -------------------------
    @staticmethod
    def _ask_open_files(title):
        if not filedialog:
            return []
        root = tk.Tk()
        root.withdraw()
        root.attributes('-topmost', True)
        try:
            return filedialog.askopenfilenames(title=title) or []
        finally:
            root.destroy()

    @staticmethod
    def _ask_directory(title):
        if not filedialog:
            return None
        root = tk.Tk()
        root.withdraw()
        root.attributes('-topmost', True)
        try:
            return filedialog.askdirectory(title=title) or None
        finally:
            root.destroy()

    # ------------------------- רשת -------------------------
    def _run_network_async(self):
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            mode, msg = loop.run_until_complete(self.net.initialize_network())
        finally:
            loop.close()
        self._push_status(f"[{mode}] {msg}", "success" if mode != "NONE" else "error")

    # ------------------------- שליחה בפועל -------------------------
    def _enqueue_transfer(self, target_id, target_ip, msg_type, content, cleanup_path=None):
        self._transfer_queue.put((target_id, target_ip, msg_type, content, cleanup_path))

    def _transfer_worker(self):
        while True:
            item = self._transfer_queue.get()
            if item is None:
                return
            target_id, target_ip, msg_type, content, cleanup_path = item
            try:
                self._send_and_save(target_id, target_ip, msg_type, content, cleanup_path=cleanup_path)
            except Exception as exc:
                print(f"[Transfer] error: {exc}")

    def _notify_send_failure(self, target_ip):
        if self.sock.last_send_error == 'rejected':
            eel.show_notification("ההודעה נדחתה",
                                  f"המחשב בכתובת {target_ip} סירב לקבל. ייתכן שזה מחשב אחר שקיבל את הכתובת, "
                                  f"או שאחד הצדדים הותקן מחדש ('אפס אבטחה').")
        else:
            eel.show_notification("שגיאת תקשורת", f"לא ניתן להתחבר למחשב בכתובת {target_ip}")

    def _send_and_save(self, target_id, target_ip, msg_type, content, cleanup_path=None, cleanup_source=False):
        if msg_type == 'folder' and self._is_legacy_android(target_id):
            return self._send_folder_as_zip_file(target_id, target_ip, content, cleanup_path, cleanup_source)
        metadata = None
        if msg_type == 'folder':
            metadata = {'folder_name': os.path.basename(os.path.normpath(content))}
        if msg_type in ('file', 'folder'):
            eel.update_transfer_status("⬆️ שולח...", 0)

        target_port = self._resolve_contact_port(target_id, target_ip, self.current_chat_port)
        success = self.sock.send_data(target_ip, msg_type, content, self.my_id, self.my_name, metadata=metadata,
                                      port=target_port, auth=self._auth_for(target_id), extra=self._extra_for(target_id))
        temporary = bool(cleanup_path) or cleanup_source
        if success:
            # לקבצים שנגררו — לא נשמר עותק בצד השולח, לכן נשמר רק השם בהיסטוריה
            stored_content = os.path.basename(os.path.normpath(content)) if temporary else content
            self.db.save_message(target_id, True, msg_type, stored_content)
            self._push_chat()
        else:
            eel.update_transfer_status("", 100)
            self._notify_send_failure(target_ip)

        if cleanup_path:
            self._remove_temp(cleanup_path)
        elif cleanup_source:
            self._remove_temp(content)

    def _send_folder_as_zip_file(self, target_id, target_ip, folder, cleanup_path, cleanup_source):
        """
        האפליקציה הנוכחית לאנדרואיד מטפלת בכל סוג שאינו 'file' כטקסט — תיקייה הייתה
        נטענת כולה לזיכרון וקורסת. לכן שולחים לה את התיקייה כקובץ zip רגיל.
        """
        folder_name = os.path.basename(os.path.normpath(folder))
        archive = None
        try:
            eel.update_transfer_status("⬆️ דוחס...", 0)
            archive = self.sock._create_zip_archive(folder)
            ok = self.sock.send_data(target_ip, 'file', archive, self.my_id, self.my_name,
                                     metadata={'filename': f"{folder_name}.zip"},
                                     port=self._resolve_contact_port(target_id, target_ip, self.current_chat_port),
                                     auth=self._auth_for(target_id), extra=self._extra_for(target_id))
            if ok:
                self.db.save_message(target_id, True, 'folder', folder if not (cleanup_path or cleanup_source) else folder_name)
                self._push_chat()
            else:
                eel.update_transfer_status("", 100)
                self._notify_send_failure(target_ip)
        finally:
            if archive:
                self._remove_temp(archive)
            if cleanup_path:
                self._remove_temp(cleanup_path)
            elif cleanup_source:
                self._remove_temp(folder)

    @staticmethod
    def _remove_temp(path):
        try:
            if not path or not os.path.exists(path):
                return
            if os.path.isdir(path):
                shutil.rmtree(path, ignore_errors=True)
            else:
                os.remove(path)
        except OSError:
            pass

    def _cleanup_unsaved_files(self):
        """מוחק קבצים/תיקיות שהתקבלו ולא נשמרו — נקרא בסגירת התוכנה."""
        if not self.settings.get("delete_unsaved_on_close", True):
            return
        try:
            for record in self.db.get_unsaved_files():
                self._remove_temp(record.get("temp_path"))
                self.db.delete_received_file_record(record["message_id"])
        except Exception as exc:
            print(f"[Cleanup] error: {exc}")

    def on_close(self):
        if self._closed:
            return
        self._closed = True
        steps = [
            self._cleanup_unsaved_files,
            self.web_share.stop,
            lambda: self.discovery and self.discovery.stop(),
            self.sock.stop_server,
            lambda: shutil.rmtree(self.drop_dir, ignore_errors=True),
        ]
        for step in steps:
            try:
                step()
            except Exception as exc:
                print(f"[Close] {exc}")
        try:
            loop = asyncio.new_event_loop()
            loop.run_until_complete(self.net.stop_hotspot())
            loop.close()
        except Exception:
            pass


def _make_close_callback(app):
    """
    ברירת המחדל של Eel קוראת ל-sys.exit() מתוך greenlet כשהחלון נסגר, ולכן הקוד שאחרי
    eel.start לא רץ. כאן ממתינים רגע (כדי לא לסגור ברענון דף), מנקים ויוצאים.
    """
    def check_and_exit():
        eel.sleep(1.5)
        if not getattr(eel, '_websockets', None):
            app.on_close()
            os._exit(0)

    def on_window_closed(page, sockets_still_open):
        if not sockets_still_open:
            eel.spawn(check_and_exit)
    return on_window_closed


if __name__ == "__main__":
    # אין יותר בקשת הרשאות מנהל בהפעלה: רק הפעלת נקודה חמה דרך netsh מבקשת UAC, ורק אם צריך.
    app = ChatApp()
    atexit.register(app.on_close)
    eel_port = ChatApp._find_free_port(start_port=8000, max_attempts=20, host='127.0.0.1') or 8000

    base_dir = os.path.dirname(os.path.abspath(__file__))
    candidates = []
    if getattr(sys, 'frozen', False):
        candidates.append(os.path.join(sys._MEIPASS, 'web'))
        candidates.append(os.path.join(os.path.dirname(sys.executable), 'web'))
    candidates.append(os.path.join(base_dir, 'web'))
    candidates.append(os.path.join(base_dir, 'dist', 'web'))

    web_dir = next((c for c in candidates if os.path.isfile(os.path.join(c, 'index.html'))), None)
    if not web_dir:
        print("[Main] web/index.html not found")
        sys.exit(1)
    eel.init(web_dir)

    for func in (
        app.on_page_ready, app.get_contacts, app.get_my_name, app.select_contact, app.add_contact,
        app.rename_contact, app.reset_contact_security, app.send_text, app.trigger_file_dialog,
        app.trigger_folder_dialog, app.drop_begin, app.drop_chunk, app.drop_finish, app.drop_abort,
        app.send_ping, app.start_network, app.change_my_name, app.scan_hotspot_devices, app.open_link,
        app.open_file, app.open_folder, app.get_settings, app.set_settings, app.choose_download_dir,
        app.set_my_name, app.get_hotspot_info, app.connect_from_qr, app.save_received_file,
        app.list_connected_devices, app.web_share_status, app.web_share_start, app.web_share_stop,
        app.web_share_add_file, app.web_share_add_folder, app.web_share_remove, app.web_share_open_upload,
        app.web_share_locate_upload, app.web_share_remove_upload,
    ):
        eel.expose(func)

    try:
        eel.start('index.html', size=(1280, 820), port=eel_port, host="127.0.0.1",
                  close_callback=_make_close_callback(app))
    finally:
        app.on_close()
