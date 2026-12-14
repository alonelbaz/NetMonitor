import os
import re
import socket
import sqlite3
import subprocess

from authlib.integrations.flask_client import OAuth
from flask import Flask, g, jsonify, redirect, request, send_from_directory, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

import oauth_config

try:
    from scapy.all import ARP, Ether, srp
    SCAPY_AVAILABLE = True
except Exception:
    SCAPY_AVAILABLE = False

IP_PATTERN = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
MAC_PATTERN = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")


def is_valid_ip(ip):
    if not IP_PATTERN.match(ip):
        return False
    return all(0 <= int(part) <= 255 for part in ip.split("."))

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WEBSITE_DIR = os.path.normpath(os.path.join(BASE_DIR, ".."))
PROJECT_ROOT = os.path.normpath(os.path.join(WEBSITE_DIR, ".."))
CLIENT_DIR = os.path.join(WEBSITE_DIR, "pages")
DB_PATH = os.path.join(PROJECT_ROOT, "database", "netmonitor.db")

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-secret-change-me")

oauth = OAuth(app)

oauth.register(
    name="google",
    client_id=oauth_config.GOOGLE_CLIENT_ID,
    client_secret=oauth_config.GOOGLE_CLIENT_SECRET,
    server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
    client_kwargs={"scope": "openid email profile"},
)

oauth.register(
    name="github",
    client_id=oauth_config.GITHUB_CLIENT_ID,
    client_secret=oauth_config.GITHUB_CLIENT_SECRET,
    access_token_url="https://github.com/login/oauth/access_token",
    authorize_url="https://github.com/login/oauth/authorize",
    api_base_url="https://api.github.com/",
    client_kwargs={"scope": "user:email"},
)


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def seed_demo_admin():
    db = sqlite3.connect(DB_PATH)
    existing = db.execute(
        "SELECT id FROM users WHERE email = ?", ("admin@netmonitor.local",)
    ).fetchone()
    if not existing:
        db.execute(
            "INSERT INTO users (full_name, email, password_hash, role) VALUES (?, ?, ?, ?)",
            (
                "Demo Admin",
                "admin@netmonitor.local",
                generate_password_hash("MonitorSecure2025!"),
                "admin",
            ),
        )
        db.commit()
    db.close()


def ensure_manual_devices_table():
    db = sqlite3.connect(DB_PATH)
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS manual_devices (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            name        TEXT NOT NULL,
            ip_address  TEXT NOT NULL,
            mac_address TEXT,
            added_by    INTEGER REFERENCES users(id),
            created_at  TEXT NOT NULL DEFAULT (datetime('now'))
        )
        """
    )
    db.commit()
    db.close()


seed_demo_admin()
ensure_manual_devices_table()


# ---------- Pages ----------

@app.route("/")
def login_page():
    return send_from_directory(CLIENT_DIR, "log in.html")


@app.route("/signup")
def signup_page():
    return send_from_directory(CLIENT_DIR, "sign up.html")


@app.route("/dashboard")
def dashboard_page():
    return send_from_directory(CLIENT_DIR, "dashboard.html")


# ---------- OAuth (Google / GitHub) ----------

def find_or_create_oauth_user(email, full_name, provider):
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if user:
        return dict(user)

    cur = db.execute(
        "INSERT INTO users (full_name, email, password_hash, role, oauth_provider) VALUES (?, ?, ?, ?, ?)",
        (full_name, email, None, "viewer", provider),
    )
    db.commit()
    new_user = db.execute("SELECT * FROM users WHERE id = ?", (cur.lastrowid,)).fetchone()
    return dict(new_user)


@app.route("/auth/google")
def auth_google():
    if not oauth_config.GOOGLE_CLIENT_ID:
        return jsonify(error="Google sign-in is not configured yet (oauth_config.py)"), 503
    redirect_uri = url_for("auth_google_callback", _external=True)
    return oauth.google.authorize_redirect(redirect_uri)


@app.route("/auth/google/callback")
def auth_google_callback():
    token = oauth.google.authorize_access_token()
    userinfo = token.get("userinfo") or {}
    email = (userinfo.get("email") or "").strip().lower()
    full_name = userinfo.get("name") or email
    if not email:
        return jsonify(error="Google did not return an email address"), 400

    user = find_or_create_oauth_user(email, full_name, "google")
    session["user_id"] = user["id"]
    return redirect("/dashboard")


@app.route("/auth/github")
def auth_github():
    if not oauth_config.GITHUB_CLIENT_ID:
        return jsonify(error="GitHub sign-in is not configured yet (oauth_config.py)"), 503
    redirect_uri = url_for("auth_github_callback", _external=True)
    return oauth.github.authorize_redirect(redirect_uri)


@app.route("/auth/github/callback")
def auth_github_callback():
    token = oauth.github.authorize_access_token()
    profile = oauth.github.get("user", token=token).json()

    email = profile.get("email")
    if not email:
        emails = oauth.github.get("user/emails", token=token).json()
        primary = next((e["email"] for e in emails if e.get("primary")), None)
        email = primary or (emails[0]["email"] if emails else None)

    if not email:
        return jsonify(error="GitHub account has no accessible email address"), 400

    email = email.strip().lower()
    full_name = profile.get("name") or profile.get("login") or email
    user = find_or_create_oauth_user(email, full_name, "github")
    session["user_id"] = user["id"]
    return redirect("/dashboard")


# ---------- Network scan (real ARP scan of the local subnet) ----------

def get_local_subnet():
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.connect(("8.8.8.8", 80))
        local_ip = probe.getsockname()[0]
        probe.close()
    except OSError:
        local_ip = "127.0.0.1"
    octets = local_ip.split(".")
    subnet = f"{'.'.join(octets[:3])}.0/24"
    return subnet, local_ip


def scan_lan(subnet):
    if not SCAPY_AVAILABLE:
        return None, "חבילת scapy אינה מותקנת על השרת"
    try:
        arp_request = ARP(pdst=subnet)
        broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
        answered, _ = srp(broadcast / arp_request, timeout=2, verbose=False)
        devices = [{"ip": received.psrc, "mac": received.hwsrc} for _, received in answered]
        devices.sort(key=lambda d: tuple(int(p) for p in d["ip"].split(".")))
        return devices, None
    except Exception as exc:
        return None, f"הסריקה נכשלה (נדרשות הרשאות מנהל ו-Npcap בוינדוס): {exc}"


@app.route("/api/scan", methods=["POST"])
def api_scan():
    if not session.get("user_id"):
        return jsonify(error="לא מחובר"), 401

    subnet, local_ip = get_local_subnet()
    devices, scan_error = scan_lan(subnet)
    if scan_error:
        return jsonify(ok=False, error=scan_error, subnet=subnet), 503

    return jsonify(ok=True, subnet=subnet, local_ip=local_ip, count=len(devices), devices=devices)


# ---------- Ping (real ICMP round-trip time) ----------

PING_TIME_PATTERN = re.compile(r"time[=<]\s*(\d+(?:\.\d+)?)\s*ms", re.IGNORECASE)


def ping_host(ip):
    try:
        result = subprocess.run(
            ["ping", "-n", "1", "-w", "1500", ip],
            capture_output=True,
            text=True,
            timeout=3,
        )
    except subprocess.TimeoutExpired:
        return None, "לא התקבלה תגובה בזמן (Timeout)"
    except Exception as exc:
        return None, f"שגיאה בהרצת ping: {exc}"

    match = PING_TIME_PATTERN.search(result.stdout)
    if match:
        return float(match.group(1)), None
    return None, "המכשיר לא הגיב (Request timed out / Host unreachable)"


@app.route("/api/ping", methods=["POST"])
def api_ping():
    if not session.get("user_id"):
        return jsonify(error="לא מחובר"), 401

    data = request.get_json(silent=True) or {}
    ip = (data.get("ip") or "").strip()
    if not is_valid_ip(ip):
        return jsonify(error="כתובת IP לא תקינה"), 400

    latency_ms, ping_error = ping_host(ip)
    if ping_error:
        return jsonify(ok=False, error=ping_error)

    return jsonify(ok=True, latency_ms=latency_ms)


# ---------- Manually added devices ----------

@app.route("/api/devices", methods=["GET"])
def api_list_devices():
    if not session.get("user_id"):
        return jsonify(error="לא מחובר"), 401

    db = get_db()
    rows = db.execute(
        "SELECT id, name, ip_address AS ip, mac_address AS mac FROM manual_devices ORDER BY created_at"
    ).fetchall()
    return jsonify(devices=[dict(r) for r in rows])


@app.route("/api/devices", methods=["POST"])
def api_add_device():
    if not session.get("user_id"):
        return jsonify(error="לא מחובר"), 401

    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()
    ip = (data.get("ip") or "").strip()
    mac = (data.get("mac") or "").strip().upper()

    if not name:
        return jsonify(error="נא להזין שם למכשיר"), 400
    if not is_valid_ip(ip):
        return jsonify(error="כתובת IP לא תקינה"), 400
    if mac and not MAC_PATTERN.match(mac):
        return jsonify(error="כתובת MAC לא תקינה (פורמט: 00:1A:2B:3C:4D:5E)"), 400

    db = get_db()
    cur = db.execute(
        "INSERT INTO manual_devices (name, ip_address, mac_address, added_by) VALUES (?, ?, ?, ?)",
        (name, ip, mac or None, session["user_id"]),
    )
    db.commit()
    return jsonify(id=cur.lastrowid, name=name, ip=ip, mac=mac or None), 201


@app.route("/api/devices/<int:device_id>", methods=["DELETE"])
def api_delete_device(device_id):
    if not session.get("user_id"):
        return jsonify(error="לא מחובר"), 401

    db = get_db()
    existing = db.execute("SELECT id FROM manual_devices WHERE id = ?", (device_id,)).fetchone()
    if not existing:
        return jsonify(error="המכשיר לא נמצא"), 404

    db.execute("DELETE FROM manual_devices WHERE id = ?", (device_id,))
    db.commit()
    return jsonify(message="המכשיר נמחק בהצלחה")


# ---------- Monitoring reports (from the socket server / client.py) ----------

@app.route("/api/reports", methods=["GET"])
def api_list_reports():
    if not session.get("user_id"):
        return jsonify(error="לא מחובר"), 401

    db = get_db()
    rows = db.execute(
        """
        SELECT id, hostname, ip_address, cpu_percent, memory_percent, disk_percent,
               devices_found, reported_at
        FROM device_reports
        ORDER BY reported_at DESC, id DESC
        LIMIT 20
        """
    ).fetchall()
    return jsonify(reports=[dict(r) for r in rows])


# ---------- API ----------

@app.route("/api/signup", methods=["POST"])
def api_signup():
    data = request.get_json(silent=True) or {}
    full_name = (data.get("fullname") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    role = "admin" if data.get("role") == "admin" else "viewer"

    if not full_name or not email or not password:
        return jsonify(error="נא למלא את כל השדות"), 400
    if len(password) < 6:
        return jsonify(error="הסיסמה חייבת להכיל לפחות 6 תווים"), 400

    db = get_db()
    if db.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone():
        return jsonify(error="כתובת האימייל כבר רשומה במערכת"), 409

    cur = db.execute(
        "INSERT INTO users (full_name, email, password_hash, role) VALUES (?, ?, ?, ?)",
        (full_name, email, generate_password_hash(password), role),
    )
    db.commit()

    session["user_id"] = cur.lastrowid
    user = db.execute("SELECT * FROM users WHERE id = ?", (cur.lastrowid,)).fetchone()
    user_dict = dict(user)
    user_dict.pop("password_hash", None)
    return jsonify(message="נרשמת בהצלחה", user=user_dict), 201


@app.route("/api/login", methods=["POST"])
def api_login():
    data = request.get_json(silent=True) or {}
    identifier = (data.get("username") or "").strip().lower()
    password = data.get("password") or ""

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE email = ?", (identifier,)).fetchone()
    if not user or not user["password_hash"] or not check_password_hash(user["password_hash"], password):
        return jsonify(error="שם משתמש או סיסמה שגויים"), 401

    session["user_id"] = user["id"]
    user_dict = dict(user)
    user_dict.pop("password_hash", None)
    return jsonify(message="התחברת בהצלחה", user=user_dict)


@app.route("/api/logout", methods=["POST"])
def api_logout():
    session.pop("user_id", None)
    return jsonify(message="התנתקת בהצלחה")


@app.route("/api/me")
def api_me():
    user_id = session.get("user_id")
    if not user_id:
        return jsonify(error="לא מחובר"), 401

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user:
        session.pop("user_id", None)
        return jsonify(error="לא מחובר"), 401

    user_dict = dict(user)
    user_dict.pop("password_hash", None)
    return jsonify(user=user_dict)


if __name__ == "__main__":
    app.run(debug=True, port=5000)
