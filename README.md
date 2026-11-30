# NetMonitor - תיעוד הפרויקט

פרויקט גמר - תוכנית פיקוח מחשבים ברשתות מקומיות (LAN).

## מבנה התיקיות

```
פרויקט יב/
├── website/                   האתר (HTTP, Flask)
│   ├── pages/
│   │   ├── log in.html          דף התחברות
│   │   ├── sign up.html         דף הרשמה
│   │   └── dashboard.html       עמוד שמוצג אחרי התחברות/הרשמה מוצלחת
│   │
│   └── server/
│       ├── app.py                   שרת Flask - מגיש את דפי ה-HTML, מטפל בהרשמה/התחברות/OAuth
│       ├── oauth_config.py          Client ID/Secret של Google ו-GitHub (קובץ פרטי, לא לשתף)
│       ├── requirements.txt         תלויות Python (Flask, Authlib, requests)
│       └── start_web_server.bat     מריץ את app.py (האתר)
│
├── monitoring/                 ניטור הרשת (Socket עצמאי מעל Windows API)
│   ├── client/
│   │   ├── client.py            לקוח סוקט אינטראקטיבי (TCP או UDP) - מתחבר לשרת הניטור
│   │   ├── requirements.txt     תלויות client.py (psutil, scapy)
│   │   └── start_client.bat     מריץ את client.py
│   │
│   ├── server/
│   │   ├── server.py                  שרת סוקט (TCP + UDP) - מקבל פקודות מ-client.py ועובד מול מסד הנתונים
│   │   └── start_monitor_server.bat   מריץ את server.py (שרת הניטור)
│   │
│   └── socket/
│       ├── win_sock.py       קריאות ישירות ל-ws2_32.dll (Winsock) דרך ctypes
│       ├── my_socket.py      מחלקת `MySocket` עצמאית (TCP + UDP) הבנויה מעל win_sock.py
│       └── protocol.py       פרוטוקול היישום מעל הסוקט: JSON עם מסגור לפי אורך (TCP) / דאטהגרם (UDP)
│
├── database/
│   ├── netmonitor.db        קובץ מסד הנתונים בפועל (SQLite)
│   └── schema.sql           הגדרת מבנה הטבלאות
│
└── README.md                 הקובץ הזה
```

## מסד הנתונים (SQLite)

טבלה `users` - משתמשים רשומים:
- id, full_name, email (ייחודי), password_hash (מוצפן, NULL אם נרשם דרך Google/GitHub), role (`admin`/`viewer`), oauth_provider (`google`/`github`/NULL), created_at

טבלה `device_reports` - דיווחי ניטור שמתקבלים מ-`client.py` דרך `server.py`:
- id, hostname, ip_address, cpu_percent, memory_percent, disk_percent, devices_found, reported_at

דרך הפיתוח: **SQLite** (קובץ יחיד, בלי התקנה). אם בעתיד נדרש production עם הרבה משתמשים, אפשר לעבור ל-**PostgreSQL** בלי לשנות קוד — רק את מחרוזת החיבור.

## שני רכיבי "לקוח-שרת" בפרויקט

1. **אתר (HTTP, דרך Flask)** - `website/server/app.py` מגיש את הדפים ב-`website/pages/` ומטפל ב-API:
   - `POST /api/signup` - הרשמה
   - `POST /api/login` - התחברות
   - `POST /api/logout` - התנתקות
   - `GET /api/me` - פרטי המשתמש המחובר
   - `GET /auth/google`, `/auth/google/callback` - התחברות עם Google (OAuth2, דרך Authlib)
   - `GET /auth/github`, `/auth/github/callback` - התחברות עם GitHub (OAuth2, דרך Authlib)
   - משתמש OAuth חדש נוצר אוטומטית בטבלת `users` (role ברירת מחדל: `viewer`, בלי סיסמה); אם האימייל כבר קיים - מתחברים לאותו חשבון
   - דורש מילוי `website/server/oauth_config.py` עם Client ID + Secret אמיתיים מ-Google/GitHub (ללא זה, הכפתורים מחזירים שגיאה ברורה ולא קורסים)

2. **ניטור רשת (Socket עצמאי מעל Windows API)** - נפרד לגמרי מהאתר, מדגים client-server ברמת socket:
   - `monitoring/socket/win_sock.py` - קריאות `ctypes.WinDLL("ws2_32")` ישירות: `socket`, `bind`, `listen`, `accept`, `connect`, `send`, `recv`, `sendto`, `recvfrom`, `setsockopt`, `closesocket` וכו'. **לא** מודול ה-`socket` המובנה של Python.
   - `monitoring/socket/my_socket.py` - מחלקת `MySocket` אחת שתומכת גם ב-TCP וגם ב-UDP (`MySocket("TCP")` / `MySocket("UDP")`), עם `bind`/`listen`/`accept`/`connect` לצד שרת/לקוח, `send_all`/`receive_exact` ל-TCP (עם לולאות שמטפלות בשליחה/קבלה חלקית, כי TCP הוא stream בלי גבולות הודעה), ו-`send_to`/`receive_from` ל-UDP.
   - `monitoring/socket/protocol.py` - פרוטוקול היישום מעל הסוקט: הודעות JSON. ב-TCP עם מסגור לפי אורך (4 בתים אורך + payload), כי TCP לא שומר גבולות הודעה; ב-UDP כל datagram הוא הודעה שלמה בפני עצמה.
   - שכבות: `Client/Server → Protocol (JSON) → MySocket → win_sock (Windows API) → TCP/UDP → Network`
   - `client.py` ו-`server.py` מוסיפים את תיקיית `monitoring/socket/` ל-`sys.path` בזמן ריצה כדי לייבא משם (קוד משותף, לא כפול)
   - **שני פורטים במקביל** (כמו שהוסבר בהשוואת TCP מול UDP): `monitoring/server/server.py` מאזין בו-זמנית על **TCP 9000** (שירות מלא, דורש LOGIN, thread לכל לקוח) ועל **UDP 9001** (שאילתות מהירות בלי login: PING/STATUS/INFO)
   - `monitoring/client/client.py` הוא לקוח **אינטראקטיבי**: שואל כתובת שרת, TCP/UDP ופורט, ואז נכנס למסך פקודות:
     - TCP (אחרי LOGIN מוצלח): `PING`, `INFO`, `WHOAMI`, `STATUS`, `REPORT` (אוסף CPU/זיכרון/דיסק עם `psutil` + סריקת מכשירים עם `scapy`, ושולח), `REPORTS [n]`, `USERS` (admin בלבד), `LOGOUT`, `QUIT`
     - UDP (בלי login): `PING`, `STATUS`, `INFO`, `QUIT`
   - ההתחברות ב-LOGIN בודקת מול טבלת `users` עם אותו hash שהאתר משתמש בו (`werkzeug.security.check_password_hash`)
   - תוצאות `REPORT` נשמרות בטבלת `device_reports`

## התחברות עם Google / GitHub (OAuth 2.0)

**למה:** דרך נוספת להתחברות/הרשמה, בלי שהמשתמש יצטרך ליצור סיסמה נפרדת לאתר שלנו - הוא מוכיח את זהותו מול Google/GitHub, ואנחנו סומכים על האימות שלהם.

**הזרימה (OAuth 2.0 Authorization Code Flow):**
1. המשתמש לוחץ "Sign in with Google" באתר → `GET /auth/google`
2. השרת מפנה (redirect) את הדפדפן לדף ההרשאה של Google, עם ה-Client ID שלנו וה-`redirect_uri` שאליו Google יחזיר את המשתמש
3. Google מציג למשתמש מסך הרשאה ("NetMonitor מבקש גישה לשם ולאימייל שלך")
4. אם המשתמש מאשר, Google מפנה אותו בחזרה אלינו עם **קוד זמני חד-פעמי** בכתובת: `GET /auth/google/callback?code=...`
5. השרת שלנו מחליף את הקוד הזה מול Google ב-**שיחת שרת-מול-שרת** (לא דרך הדפדפן) ומקבל access token + פרטי המשתמש (אימייל מאומת, שם)
6. `find_or_create_oauth_user()`: אם כבר קיים משתמש עם האימייל הזה בטבלת `users` - מתחברים אליו. אם לא - נוצר משתמש חדש אוטומטית (role ברירת מחדל `viewer`, ללא סיסמה)
7. נשמר `session["user_id"]` בדיוק כמו בהתחברות הרגילה, והמשתמש מועבר ל-`/dashboard`

ל-GitHub הזרימה זהה, רק שלשלב 5 יש תוספת: אם GitHub לא מחזיר אימייל ישירות בפרופיל הציבורי, שולפים אותו בנפרד מ-`/user/emails` (ה-scope המבוקש הוא `user:email`).

**למה זה בטוח:** השלב הקריטי הוא ש-Google/GitHub הם אלה שמאמתים את זהות המשתמש - לא אנחנו. אנחנו רק מקבלים מהם אימייל שהם כבר אימתו (ולא יכולים לזייף אותו, כי התקשורת בשלב 5 מוצפנת ומאומתת עם ה-Client Secret שלנו).

**הקבצים הרלוונטיים:**
- `website/server/oauth_config.py` - Client ID + Client Secret שקיבלתי מ-[Google Cloud Console](https://console.cloud.google.com/) ו-[GitHub Developer Settings](https://github.com/settings/developers) (קובץ פרטי, לא משותף/מועלה לשום מקום)
- ספריית **Authlib** - מטפלת בכל הפרוטוקול המורכב (בניית כתובת ההרשאה, אימות ה-state token נגד CSRF, חילוף הקוד ב-token וכו') כדי שלא נצטרך לממש את כל OAuth2 ידנית
- 4 נתיבים חדשים ב-`app.py`: `/auth/google`, `/auth/google/callback`, `/auth/github`, `/auth/github/callback`
- שינוי במסד הנתונים: `password_hash` הפך ל-nullable (NULL אצל משתמשי OAuth), ונוספה עמודת `oauth_provider` (`google`/`github`/NULL) למעקב מאיפה המשתמש הגיע

## איך מריצים

**הכי פשוט:** לחיצה כפולה על **`Start NetMonitor.bat`** בשולחן העבודה - מדליק את השרת (אם צריך) ופותח ישר את הדפדפן בכתובת הנכונה. (קובץ העזר `netmonitor_launcher.py`, גם על שולחן העבודה, נדרש לצד ה-`.bat` הזה - אל תמחק אותו.)

**גם רץ אוטומטית בכניסה למחשב** - קיצור דרך בתיקיית ה-Startup של Windows מפעיל את השרת ברקע בכל login, כך שבדרך כלל אין צורך להפעיל שום דבר ידנית בכלל.

גישה ישירה לאתר: `http://127.0.0.1:5000/signup`

**שרת/לקוח הניטור** - מופעלים ידנית כשרוצים להדגים:
1. `monitoring/server/start_monitor_server.bat` (קודם) - יפתח חלון עם לוגים של שני המאזינים (TCP 9000, UDP 9001)
2. `monitoring/client/start_client.bat` (אחר כך) - לקוח אינטראקטיבי: שואל IP/פרוטוקול/פורט, מתחבר, ואז (ב-TCP) מבקש Email+Password להתחברות, ומציג תפריט פקודות

## משתמש דמו

נוצר אוטומטית בהרצה ראשונה:
- Email: `admin@netmonitor.local`
- Password: `MonitorSecure2025!`
- Role: `admin`

## צפייה במסד הנתונים

דרך DataGrip, DB Browser for SQLite, או כל כלי SQLite אחר - פותחים את `database/netmonitor.db`.
