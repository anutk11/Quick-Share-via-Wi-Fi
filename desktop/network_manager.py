import asyncio
import os
import re
import secrets
import socket
import string
import subprocess
import sys
import tempfile

# SSID: עד 32 תווים, אותיות/ספרות/רווח/-_. (כולל עברית). ללא תווים שמשמעותם מיוחדת ב-cmd.
_SSID_RE = re.compile(r"^[\w .\-]{1,32}$", re.UNICODE)
# סיסמת WPA2: 8–63 תווי ASCII, ללא רווחים ותווים מיוחדים של cmd (" & | < > ^ % ( ) ! `).
_KEY_RE = re.compile(r"^[A-Za-z0-9#$*+,\-./:;=?@_~\[\]{}]{8,63}$")


def is_valid_ssid(ssid):
    return bool(ssid) and bool(_SSID_RE.match(ssid))


def is_valid_key(key):
    return bool(key) and bool(_KEY_RE.match(key))


def generate_key(length=12):
    """סיסמה אקראית לנקודה החמה — ייחודית לכל התקנה (במקום סיסמה קבועה לכולם)."""
    alphabet = string.ascii_letters + string.digits
    alphabet = ''.join(c for c in alphabet if c not in 'O0Il1')  # בלי תווים שמתבלבלים בהקלדה
    return ''.join(secrets.choice(alphabet) for _ in range(length))


def generate_ssid():
    return f"YeshivaConnect-{secrets.token_hex(2).upper()}"


def is_admin():
    if sys.platform != 'win32':
        return True
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def run_elevated_cmd(command_line, timeout_ms=60000):
    """
    מריץ שורת פקודה של cmd עם הרשאות מנהל (בקשת UAC אחת) וממתין לסיום.
    מחזיר (exit_code, output). הקלט חייב להיות מאומת מראש — אין כאן escaping.
    """
    import ctypes
    from ctypes import wintypes

    out_fd, out_path = tempfile.mkstemp(suffix='.txt', prefix='netsh_')
    os.close(out_fd)

    class SHELLEXECUTEINFOW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD), ("fMask", ctypes.c_ulong), ("hwnd", wintypes.HWND),
            ("lpVerb", wintypes.LPCWSTR), ("lpFile", wintypes.LPCWSTR), ("lpParameters", wintypes.LPCWSTR),
            ("lpDirectory", wintypes.LPCWSTR), ("nShow", ctypes.c_int), ("hInstApp", wintypes.HINSTANCE),
            ("lpIDList", ctypes.c_void_p), ("lpClass", wintypes.LPCWSTR), ("hkeyClass", wintypes.HKEY),
            ("dwHotKey", wintypes.DWORD), ("hIconOrMonitor", wintypes.HANDLE), ("hProcess", wintypes.HANDLE),
        ]

    SEE_MASK_NOCLOSEPROCESS = 0x00000040
    SW_HIDE = 0
    info = SHELLEXECUTEINFOW()
    info.cbSize = ctypes.sizeof(info)
    info.fMask = SEE_MASK_NOCLOSEPROCESS
    info.lpVerb = "runas"
    info.lpFile = "cmd.exe"
    # chcp 65001 => פלט UTF-8, כדי שהודעות שגיאה בעברית ייקראו נכון
    info.lpParameters = f'/d /c "chcp 65001 >nul & ({command_line}) > "{out_path}" 2>&1"'
    info.nShow = SW_HIDE
    try:
        if not ctypes.windll.shell32.ShellExecuteExW(ctypes.byref(info)) or not info.hProcess:
            return None, "המשתמש לא אישר הרשאות מנהל (UAC)."
        ctypes.windll.kernel32.WaitForSingleObject(info.hProcess, timeout_ms)
        code = wintypes.DWORD()
        ctypes.windll.kernel32.GetExitCodeProcess(info.hProcess, ctypes.byref(code))
        ctypes.windll.kernel32.CloseHandle(info.hProcess)
        try:
            with open(out_path, 'r', encoding='utf-8', errors='replace') as f:
                output = f.read()
        except OSError:
            output = ''
        return code.value, output
    finally:
        try:
            os.remove(out_path)
        except OSError:
            pass


class NetworkMode:
    WIFI_HOTSPOT = "WIFI_HOTSPOT"
    BLUETOOTH = "BLUETOOTH"
    NONE = "NONE"


class NetworkManager:
    def __init__(self, default_ssid="YeshivaConnect", default_key=None):
        default_key = default_key or generate_key()
        self.current_mode = NetworkMode.NONE
        self.hotspot_manager = None
        self.default_ssid = default_ssid
        self.default_key = default_key
        self.active_ssid = default_ssid
        self.active_key = default_key
        self.last_error = None
        self._started_with_netsh_elevated = False
        self._started_here = False      # לא מכבים בסגירה נקודה חמה שהמשתמש הפעיל בעצמו קודם

    def set_credentials(self, ssid=None, key=None):
        """מעדכן SSID/סיסמה לנקודה החמה (מגיע מההגדרות). ערך לא תקין => נשארת ברירת המחדל."""
        ssid = (ssid or '').strip()
        key = (key or '').strip()
        if is_valid_ssid(ssid):
            self.default_ssid = ssid
        if is_valid_key(key):
            self.default_key = key

    def _build_hosted_network_commands(self, ssid=None, key=None):
        ssid_value = (ssid or self.default_ssid).strip()
        key_value = (key or self.default_key).strip()
        return [
            ["netsh", "wlan", "set", "hostednetwork", "mode=allow", f"ssid={ssid_value}", f"key={key_value}"],
            ["netsh", "wlan", "start", "hostednetwork"],
        ]

    @staticmethod
    def _cmd_line(args):
        """בונה שורת cmd מרשימת ארגומנטים. ערכי ssid/key כבר אומתו מול whitelist."""
        out = []
        for a in args:
            if '=' in a and ' ' in a:
                k, _, v = a.partition('=')
                out.append(f'{k}="{v}"')
            else:
                out.append(a)
        return ' '.join(out)

    def _run_netsh(self, args):
        # ב-EXE עם --noconsole אין stdin/stdout/stderr תקינים; חובה לנתב את שלושתם
        # במפורש אחרת netsh נכשל. CREATE_NO_WINDOW מונע הבזק חלון cmd.
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        return subprocess.run(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors='replace',   # פלט בעברית לא תמיד בקידוד שפייתון מצפה לו
            creationflags=creationflags,
            check=False,
            timeout=60,
        )

    def _try_netsh_hotspot(self):
        try:
            status_result = self._run_netsh(["netsh", "wlan", "show", "hostednetwork"])
            if status_result.returncode == 0 and re.search(r"^\s*(Status|מצב)\s*:\s*(Started|הופעל)", status_result.stdout or "", re.M):
                self.current_mode = NetworkMode.WIFI_HOTSPOT
                return self.current_mode, "Success: Wi-Fi Hotspot already active."
        except (OSError, subprocess.TimeoutExpired) as exc:
            self.last_error = str(exc)

        if not (is_valid_ssid(self.default_ssid) and is_valid_key(self.default_key)):
            return NetworkMode.NONE, "שם הרשת או הסיסמה בהגדרות אינם תקינים (סיסמה: 8–63 אותיות/ספרות)."

        commands = self._build_hosted_network_commands()
        if is_admin():
            for command in commands:
                try:
                    result = self._run_netsh(command)
                except (OSError, subprocess.TimeoutExpired) as exc:
                    self.last_error = str(exc)
                    return NetworkMode.NONE, self._friendly_netsh_error(str(exc))
                output = ((result.stdout or "") + (result.stderr or "")).strip()
                if result.returncode != 0:
                    self.last_error = output or "Unknown netsh error"
                    return NetworkMode.NONE, self._friendly_netsh_error(output)
        else:
            # רק פעולה זו דורשת הרשאות מנהל — מבקשים UAC אחד, לשתי הפקודות יחד
            line = ' && '.join(self._cmd_line(c) for c in commands)
            code, output = run_elevated_cmd(line)
            if code is None:
                return NetworkMode.NONE, output
            if code != 0:
                self.last_error = (output or "").strip() or "Unknown netsh error"
                return NetworkMode.NONE, self._friendly_netsh_error(output)
            self._started_with_netsh_elevated = True

        self._started_here = True
        self.current_mode = NetworkMode.WIFI_HOTSPOT
        self.active_ssid = self.default_ssid
        self.active_key = self.default_key
        return self.current_mode, f"Success: Wi-Fi Hotspot active. SSID: {self.default_ssid}"

    def _friendly_netsh_error(self, output):
        """מתרגם שגיאות netsh נפוצות להודעה ברורה בעברית."""
        low = (output or "").lower()
        if any(k in low for k in ("access is denied", "requires elevation", "גישה נדחתה", "הרשאות")):
            return "נדרשות הרשאות מנהל. הפעל את התוכנה מחדש ואשר את בקשת ההרשאה (UAC)."
        if any(k in low for k in ("not supported", "group or resource", "correct state", "wireless autoconfig")):
            return ("הרשת המתארחת אינה נתמכת/מושבתת. ודא ששירות 'WLAN AutoConfig' פועל, "
                    "או הפעל נקודה חמה ידנית: הגדרות Windows > רשת > נקודה חמה ניידת.")
        return f"לא ניתן להפעיל נקודה חמה: {output or 'שגיאה לא ידועה'}"

    async def initialize_network(self) -> tuple[str, str]:
        """מנסה להפעיל נקודת חום דרך Windows API, ובמקרה של כשל עוברת ל-netsh."""
        print("[Network] Attempting to initialize Wi-Fi Hotspot...")

        if sys.platform != "win32":
            self.current_mode = NetworkMode.NONE
            return self.current_mode, "Error: Windows OS is required."

        try:
            import winsdk.windows.networking.connectivity as connectivity
            import winsdk.windows.networking.networkoperators as operators

            connection_profile = connectivity.NetworkInformation.get_internet_connection_profile()

            if not connection_profile:
                profiles = connectivity.NetworkInformation.get_connection_profiles()
                if profiles and len(profiles) > 0:
                    connection_profile = profiles[0]
                else:
                    raise Exception("No network adapters found.")

            self.hotspot_manager = operators.NetworkOperatorTetheringManager.create_from_connection_profile(connection_profile)

            if self.hotspot_manager.tethering_operational_state == operators.TetheringOperationalState.OFF:
                print("[Network] Starting Wi-Fi Hotspot...")
                result = await self.hotspot_manager.start_tethering_async()

                if result.status != operators.TetheringOperationStatus.SUCCESS:
                    raise Exception(f"Tethering operation failed with status: {result.status}")
                self._started_here = True

            self.current_mode = NetworkMode.WIFI_HOTSPOT

            try:
                credential = self.hotspot_manager.get_current_access_point_configuration()
                ssid_name = credential.ssid
                self.active_ssid = ssid_name or self.default_ssid
                try:
                    self.active_key = credential.passphrase or self.default_key
                except Exception:
                    self.active_key = self.default_key
            except Exception as exc:
                print(f"[Network] Could not retrieve SSID name: {exc}")
                ssid_name = self.default_ssid
                self.active_ssid = self.default_ssid
                self.active_key = self.default_key

            return self.current_mode, f"Success: Wi-Fi Hotspot active. SSID: {ssid_name}"

        except Exception as exc:
            print(f"[Network] Windows SDK path unavailable or failed: {exc}")

        return self._try_netsh_hotspot()

    def get_hotspot_ip(self):
        """
        הכתובת שמחשבים אחרים יכולים להגיע אליה: קודם הנקודה החמה (192.168.137.* של ICS),
        אחר כך המתאם שמחובר לרשת בפועל, ורק בסוף כתובת כלשהי. הרשימה כוללת גם מתאמים
        וירטואליים (VirtualBox, Hyper-V), וכתובת שלהם בברקוד לא הייתה עובדת.
        """
        candidates = []
        try:
            for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
                ip = info[4][0]
                if ip and not ip.startswith('127.'):
                    candidates.append(ip)
        except Exception:
            pass
        for ip in candidates:
            if ip.startswith('192.168.137.'):
                return ip
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(('8.8.8.8', 80))      # UDP: לא נשלח כלום, רק בוחר מתאם יוצא
                return s.getsockname()[0]
        except OSError:
            return candidates[0] if candidates else '192.168.137.1'

    def get_hotspot_info(self):
        """פרטי הנקודה החמה הפעילה עבור יצירת QR/הצגה."""
        return {
            "ssid": self.active_ssid or self.default_ssid,
            "key": self.active_key or self.default_key,
            "ip": self.get_hotspot_ip(),
            "active": self.current_mode == NetworkMode.WIFI_HOTSPOT,
        }

    def connect_to_wifi(self, ssid, key):
        """מתחבר לרשת Wi-Fi (WPA2PSK) דרך netsh — משמש בסריקת QR של מחשב אחר."""
        if sys.platform != "win32":
            return False, "Windows required"
        if not ssid:
            return False, "SSID חסר"

        ssid_xml = self._xml_escape(ssid)
        key_xml = self._xml_escape(key or "")
        auth = "WPA2PSK" if key else "open"
        encryption = "AES" if key else "none"
        shared_key_block = (
            f"<sharedKey><keyType>passPhrase</keyType><protected>false</protected>"
            f"<keyMaterial>{key_xml}</keyMaterial></sharedKey>"
        ) if key else ""
        profile_xml = (
            '<?xml version="1.0"?>'
            '<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">'
            f'<name>{ssid_xml}</name>'
            f'<SSIDConfig><SSID><name>{ssid_xml}</name></SSID></SSIDConfig>'
            '<connectionType>ESS</connectionType><connectionMode>auto</connectionMode>'
            '<MSM><security><authEncryption>'
            f'<authentication>{auth}</authentication><encryption>{encryption}</encryption>'
            '<useOneX>false</useOneX></authEncryption>'
            f'{shared_key_block}'
            '</security></MSM></WLANProfile>'
        )

        tmp_path = None
        try:
            fd, tmp_path = tempfile.mkstemp(suffix='.xml', prefix='wifi_')
            with os.fdopen(fd, 'w', encoding='utf-8') as f:
                f.write(profile_xml)

            # user=current לא דורש הרשאות מנהל (user=all כן)
            add_res = self._run_netsh(["netsh", "wlan", "add", "profile", f"filename={tmp_path}", "user=current"])
            if add_res.returncode != 0:
                detail = (add_res.stdout or "") + (add_res.stderr or "")
                self.last_error = detail.strip()
                return False, f"הוספת פרופיל נכשלה: {self.last_error or 'שגיאה'}"

            conn_res = self._run_netsh(["netsh", "wlan", "connect", f"name={ssid}", f"ssid={ssid}"])
            if conn_res.returncode != 0:
                detail = (conn_res.stdout or "") + (conn_res.stderr or "")
                self.last_error = detail.strip()
                return False, f"התחברות נכשלה: {self.last_error or 'שגיאה'}"
            return True, f"מתחבר לרשת {ssid}..."
        except (OSError, subprocess.TimeoutExpired) as exc:
            self.last_error = str(exc)
            return False, f"שגיאת מערכת: {exc}"
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass

    @staticmethod
    def _xml_escape(value):
        return (str(value).replace('&', '&amp;').replace('<', '&lt;')
                .replace('>', '&gt;').replace('"', '&quot;').replace("'", '&apos;'))

    async def stop_hotspot(self):
        """סגירה מסודרת של הנקודה החמה בעת סגירת התוכנה."""
        if not self._started_here:
            return False
        if self.hotspot_manager and self.current_mode == NetworkMode.WIFI_HOTSPOT:
            try:
                import winsdk.windows.networking.networkoperators as operators
                state = self.hotspot_manager.tethering_operational_state
                if state == operators.TetheringOperationalState.ON:
                    print("[Network] Stopping Wi-Fi Hotspot...")
                    await self.hotspot_manager.stop_tethering_async()
            except Exception:
                pass

        try:
            if is_admin():
                result = self._run_netsh(["netsh", "wlan", "stop", "hostednetwork"])
                if result.returncode == 0:
                    self.current_mode = NetworkMode.NONE
                    return True
            elif self._started_with_netsh_elevated:
                # הופעל ב-UAC — גם העצירה דורשת UAC
                code, _ = run_elevated_cmd("netsh wlan stop hostednetwork", timeout_ms=15000)
                self._started_with_netsh_elevated = False
                if code == 0:
                    self.current_mode = NetworkMode.NONE
                    return True
        except (OSError, subprocess.TimeoutExpired):
            pass

        self.current_mode = NetworkMode.NONE
        return False


if __name__ == "__main__":
    async def main():
        manager = NetworkManager()
        mode, message = await manager.initialize_network()
        print(f"\nFinal Status -> Mode: {mode} | Message: {message}")

        if mode == NetworkMode.WIFI_HOTSPOT:
            input("\nPress Enter to stop hotspot and exit...")
            await manager.stop_hotspot()

    asyncio.run(main())