import sqlite3


class DatabaseManager:
    """
    שכבת נתונים. זהות איש קשר נקבעת אך ורק לפי ה-id שלו (ולא לפי כתובת IP),
    כי הנקודה החמה מחלקת כתובות מחדש ומחשב חדש עלול לקבל כתובת של מחשב שעזב.
    """

    def __init__(self, db_path="local_chat.db"):
        self.db_path = db_path
        self.init_db()

    def _connect(self):
        return sqlite3.connect(self.db_path, timeout=10)

    def init_db(self):
        """יוצר את בסיס הנתונים והטבלאות במידה ואינם קיימים (כולל שדרוג סכמה ישנה)."""
        conn = self._connect()
        try:
            with conn:
                cursor = conn.cursor()
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS contacts (
                        id TEXT PRIMARY KEY,
                        name TEXT NOT NULL,
                        last_ip TEXT NOT NULL,
                        port INTEGER DEFAULT 5050
                    )
                ''')
                cursor.execute("PRAGMA table_info(contacts)")
                columns = {row[1] for row in cursor.fetchall()}
                if 'port' not in columns:
                    cursor.execute("ALTER TABLE contacts ADD COLUMN port INTEGER DEFAULT 5050")
                # סוד משותף לאימות (נקבע בהיכרות הראשונה) + מי הציע אותו + האם אומת
                if 'secret' not in columns:
                    cursor.execute("ALTER TABLE contacts ADD COLUMN secret TEXT")
                if 'secret_owner' not in columns:
                    cursor.execute("ALTER TABLE contacts ADD COLUMN secret_owner TEXT")
                if 'confirmed' not in columns:
                    cursor.execute("ALTER TABLE contacts ADD COLUMN confirmed INTEGER DEFAULT 0")

                if 'caps' not in columns:
                    cursor.execute("ALTER TABLE contacts ADD COLUMN caps TEXT DEFAULT ''")
                # trusted: מותר לקבל ממנו קבצים בלי לשאול. מי שכבר היה ברשימה לפני השדרוג נחשב מוכר
                if 'trusted' not in columns:
                    cursor.execute("ALTER TABLE contacts ADD COLUMN trusted INTEGER DEFAULT 0")
                    cursor.execute("UPDATE contacts SET trusted = 1")

                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS messages (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        contact_id TEXT NOT NULL,
                        is_outgoing BOOLEAN NOT NULL,
                        msg_type TEXT NOT NULL,
                        content TEXT NOT NULL,
                        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                        FOREIGN KEY(contact_id) REFERENCES contacts(id)
                    )
                ''')
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS received_files (
                        message_id INTEGER PRIMARY KEY,
                        temp_path TEXT NOT NULL,
                        saved INTEGER DEFAULT 0,
                        final_path TEXT,
                        FOREIGN KEY(message_id) REFERENCES messages(id)
                    )
                ''')
        finally:
            conn.close()

    # ------------------------- אנשי קשר -------------------------
    @staticmethod
    def _row_to_contact(row, include_secret=False):
        contact = {"id": row[0], "name": row[1], "ip": row[2], "port": row[3],
                   "paired": bool(row[4]), "confirmed": bool(row[6]),
                   "caps": row[7] or '', "trusted": bool(row[8])}
        if include_secret:
            contact["secret"] = row[4]
            contact["secret_owner"] = row[5]
        return contact

    _CONTACT_COLS = "id, name, last_ip, port, secret, secret_owner, confirmed, caps, trusted"

    def add_or_update_contact(self, contact_id: str, name: str, ip_address: str, port: int | None = None):
        """
        מוסיף מחשב חדש או מעדכן שם/IP/פורט של מחשב קיים — לפי id בלבד.
        לעולם לא ממזג אנשי קשר שונים רק כי חלקו את אותה כתובת IP.
        """
        port_value = port if isinstance(port, int) and port > 0 else 5050
        conn = self._connect()
        try:
            with conn:
                conn.execute('''
                    INSERT INTO contacts (id, name, last_ip, port)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        name=excluded.name,
                        last_ip=excluded.last_ip,
                        port=excluded.port
                ''', (contact_id, name, ip_address, port_value))
        finally:
            conn.close()

    def update_contact_address(self, contact_id: str, ip_address: str, port: int | None = None):
        conn = self._connect()
        try:
            with conn:
                if isinstance(port, int) and port > 0:
                    conn.execute('UPDATE contacts SET last_ip = ?, port = ? WHERE id = ?', (ip_address, port, contact_id))
                else:
                    conn.execute('UPDATE contacts SET last_ip = ? WHERE id = ?', (ip_address, contact_id))
        finally:
            conn.close()

    def merge_contact(self, old_id: str, new_id: str):
        """
        מאחד איש קשר זמני (למשל manual_<ip> שהוזן ידנית) לתוך ה-id האמיתי שלו:
        ההיסטוריה עוברת, והסוד המשותף עובר אם ליעד אין סוד.
        """
        if old_id == new_id:
            return
        conn = self._connect()
        try:
            with conn:
                cur = conn.cursor()
                cur.execute(f'SELECT {self._CONTACT_COLS} FROM contacts WHERE id = ?', (old_id,))
                old = cur.fetchone()
                if not old:
                    return
                cur.execute(f'SELECT {self._CONTACT_COLS} FROM contacts WHERE id = ?', (new_id,))
                new = cur.fetchone()
                cur.execute('UPDATE messages SET contact_id = ? WHERE contact_id = ?', (new_id, old_id))
                if new is None:
                    cur.execute('UPDATE contacts SET id = ? WHERE id = ?', (new_id, old_id))
                else:
                    if not new[4] and old[4]:
                        cur.execute('UPDATE contacts SET secret = ?, secret_owner = ?, confirmed = ? WHERE id = ?',
                                    (old[4], old[5], old[6], new_id))
                    if old[8]:
                        cur.execute('UPDATE contacts SET trusted = 1 WHERE id = ?', (new_id,))
                    cur.execute('DELETE FROM contacts WHERE id = ?', (old_id,))
        finally:
            conn.close()

    def update_contact_name(self, contact_id: str, new_name: str):
        conn = self._connect()
        try:
            with conn:
                conn.execute('UPDATE contacts SET name = ? WHERE id = ?', (new_name, contact_id))
        finally:
            conn.close()

    def set_contact_secret(self, contact_id: str, secret, owner, confirmed: bool):
        conn = self._connect()
        try:
            with conn:
                conn.execute('UPDATE contacts SET secret = ?, secret_owner = ?, confirmed = ? WHERE id = ?',
                             (secret, owner, 1 if confirmed else 0, contact_id))
        finally:
            conn.close()

    def set_contact_caps(self, contact_id: str, caps: str):
        self._set_field(contact_id, 'caps', caps)

    def set_contact_trusted(self, contact_id: str, trusted: bool = True):
        self._set_field(contact_id, 'trusted', 1 if trusted else 0)

    def _set_field(self, contact_id, column, value):
        conn = self._connect()
        try:
            with conn:
                conn.execute(f'UPDATE contacts SET {column} = ? WHERE id = ?', (value, contact_id))
        finally:
            conn.close()

    def mark_contact_confirmed(self, contact_id: str):
        conn = self._connect()
        try:
            with conn:
                conn.execute('UPDATE contacts SET confirmed = 1 WHERE id = ?', (contact_id,))
        finally:
            conn.close()

    def get_contact(self, contact_id: str, include_secret=True):
        conn = self._connect()
        try:
            cur = conn.execute(f'SELECT {self._CONTACT_COLS} FROM contacts WHERE id = ?', (contact_id,))
            row = cur.fetchone()
        finally:
            conn.close()
        return self._row_to_contact(row, include_secret) if row else None

    def find_manual_contact_by_ip(self, ip_address: str):
        """מחזיר איש קשר ידני (manual_*) עם הכתובת הזו, אם קיים."""
        conn = self._connect()
        try:
            cur = conn.execute(f"SELECT {self._CONTACT_COLS} FROM contacts WHERE last_ip = ? AND id LIKE 'manual\\_%' ESCAPE '\\' LIMIT 1",
                               (ip_address,))
            row = cur.fetchone()
        finally:
            conn.close()
        return self._row_to_contact(row, True) if row else None

    def get_contacts(self) -> list:
        """מחזיר את כל אנשי הקשר (ללא הסודות — זה מה שנשלח לממשק)."""
        conn = self._connect()
        try:
            cur = conn.execute(f'SELECT {self._CONTACT_COLS} FROM contacts ORDER BY name COLLATE NOCASE')
            results = [self._row_to_contact(row) for row in cur.fetchall()]
        finally:
            conn.close()
        return results

    # ------------------------- הודעות -------------------------
    def save_message(self, contact_id: str, is_outgoing: bool, msg_type: str, content: str):
        """שומר הודעה, קישור או קובץ שהועברו בהיסטוריה. מחזיר את מזהה ההודעה."""
        conn = self._connect()
        try:
            with conn:
                cur = conn.execute('''
                    INSERT INTO messages (contact_id, is_outgoing, msg_type, content, timestamp)
                    VALUES (?, ?, ?, ?, datetime('now','localtime'))
                ''', (contact_id, is_outgoing, msg_type, content))
                return cur.lastrowid
        finally:
            conn.close()

    def track_received_file(self, message_id: int, temp_path: str):
        """רושם קובץ/תיקייה שהתקבלו כ'לא נשמרו' (staging) עד שהמשתמש יבחר לשמור."""
        conn = self._connect()
        try:
            with conn:
                conn.execute('''
                    INSERT INTO received_files (message_id, temp_path, saved, final_path)
                    VALUES (?, ?, 0, NULL)
                    ON CONFLICT(message_id) DO UPDATE SET temp_path=excluded.temp_path
                ''', (message_id, temp_path))
        finally:
            conn.close()

    def get_received_file(self, message_id: int):
        conn = self._connect()
        try:
            row = conn.execute('SELECT message_id, temp_path, saved, final_path FROM received_files WHERE message_id = ?',
                               (message_id,)).fetchone()
        finally:
            conn.close()
        if not row:
            return None
        return {"message_id": row[0], "temp_path": row[1], "saved": bool(row[2]), "final_path": row[3]}

    def mark_received_file_saved(self, message_id: int, final_path: str):
        conn = self._connect()
        try:
            with conn:
                conn.execute('UPDATE received_files SET saved = 1, final_path = ? WHERE message_id = ?', (final_path, message_id))
                conn.execute('UPDATE messages SET content = ? WHERE id = ?', (final_path, message_id))
        finally:
            conn.close()

    def get_unsaved_files(self):
        """מחזיר את כל הקבצים שהתקבלו ולא נשמרו — למחיקה בסגירת התוכנה."""
        conn = self._connect()
        try:
            rows = [{"message_id": r[0], "temp_path": r[1]}
                    for r in conn.execute('SELECT message_id, temp_path FROM received_files WHERE saved = 0').fetchall()]
        finally:
            conn.close()
        return rows

    def delete_received_file_record(self, message_id: int):
        conn = self._connect()
        try:
            with conn:
                conn.execute('DELETE FROM received_files WHERE message_id = ?', (message_id,))
        finally:
            conn.close()

    def get_chat_history(self, contact_id: str) -> list:
        """שולף את היסטוריית השיחה עם מחשב, לפי זמן ואז לפי סדר הכנסה (שניות זהות)."""
        conn = self._connect()
        try:
            rows = conn.execute('''
                SELECT m.id, m.is_outgoing, m.msg_type, m.content, m.timestamp, rf.saved
                FROM messages m
                LEFT JOIN received_files rf ON rf.message_id = m.id
                WHERE m.contact_id = ?
                ORDER BY m.timestamp ASC, m.id ASC
            ''', (contact_id,)).fetchall()
        finally:
            conn.close()

        history = []
        for row in rows:
            is_outgoing = row[1]
            msg_type = row[2]
            is_saveable = (not is_outgoing) and msg_type in ('file', 'folder')
            history.append({
                "id": row[0],
                "is_outgoing": is_outgoing,
                "type": msg_type,
                "content": row[3],
                "time": row[4],
                "saveable": is_saveable,
                "saved": bool(row[5]) if row[5] is not None else False,
            })
        return history
