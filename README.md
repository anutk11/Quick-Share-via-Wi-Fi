# שיתוף מהיר Wi-Fi (אנדרואיד)

אפליקציה להעברת קבצים, תיקיות והודעות בין הטלפון למחשב (התוכנה YeshivaConnect) ובין טלפונים —
דרך Wi-Fi או נקודה חמה, **בלי אינטרנט**.

- גילוי אוטומטי של מחשבים ברשת, או סריקת QR מהמחשב (כולל התחברות אוטומטית לנקודה החמה שלו)
- שליחת טקסט, קישורים, כמה קבצים בבת אחת ותיקיות שלמות; "שתף" מכל אפליקציה
- נקודה חמה מהטלפון למחשב, ושיתוף בדפדפן לחברים בלי האפליקציה (עם קוד גישה)
- זיהוי מאומת בין מכשירים (חתימה על כל הודעה) — אי אפשר להתחזות למכשיר מוכר
- קבצים שמתקבלים נשמרים ב: הורדות › Wi-Fi Share

## הורדה
- **טלפון:** [QuickShareWiFi.apk](https://github.com/anutk11/Quick-Share-via-Wi-Fi/releases/download/latest/QuickShareWiFi.apk)
- **מחשב (Windows 10/11):** [YeshivaConnect.exe](https://github.com/anutk11/Quick-Share-via-Wi-Fi/releases/download/desktop/YeshivaConnect.exe)

קוד תוכנת המחשב נמצא בתיקייה `desktop`, וקוד האפליקציה בתיקייה `app`.

## בנייה
כל push ל-`main` בונה APK אוטומטית (GitHub Actions). לחתימה קבועה (כדי שעדכונים יותקנו מעל
הגרסה הקודמת) יש להגדיר ב-Settings › Secrets › Actions את:
`KEYSTORE_BASE64`, `KEYSTORE_PASSWORD`, `KEY_ALIAS`, `KEY_PASSWORD`.

## פרוטוקול
תואם לתוכנה למחשב (גרסה 2): TCP 5050 (header באורך 4 בתים + JSON + גוף, ואישור קבלה),
גילוי UDP 5051. פירוט ב-`app/src/main/java/com/example/network/Protocol.kt`.
