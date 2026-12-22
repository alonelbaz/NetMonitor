import concurrent.futures
import os
import re
import socket
import sqlite3
import subprocess
import time
from datetime import timedelta

import psutil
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


# ---------- Device identification (hostname + MAC vendor) ----------

# A small, hand-picked set of OUI prefixes (the first 3 bytes of a MAC
# address), not the full IEEE registry - enough to recognize the kinds of
# devices and VMs likely to show up on a home/lab network. Unknown prefixes
# simply get no vendor label, rather than a guess.
OUI_VENDORS = {
    "08:00:27": "Oracle VirtualBox (מכונה וירטואלית)",
    "0A:00:27": "Oracle VirtualBox (מכונה וירטואלית)",
    "00:50:56": "VMware (מכונה וירטואלית)",
    "00:0C:29": "VMware (מכונה וירטואלית)",
    "00:05:69": "VMware (מכונה וירטואלית)",
    "B8:27:EB": "Raspberry Pi Foundation",
    "DC:A6:32": "Raspberry Pi Foundation",
    "E4:5F:01": "Raspberry Pi Foundation",
    "D8:3A:DD": "Raspberry Pi Foundation",
    "24:62:AB": "Espressif (ESP8266/ESP32)",
    "30:AE:A4": "Espressif (ESP8266/ESP32)",
    "AC:67:B2": "Espressif (ESP8266/ESP32)",
    "3C:71:BF": "Apple",
    "AC:BC:32": "Apple",
    "F0:18:98": "Apple",
    "00:1C:B3": "Apple",
    "A4:C3:F0": "Intel",
    "00:1B:21": "Intel",
    "00:12:FB": "Samsung",
    "5C:0A:5B": "Samsung",
    "B8:CA:3A": "Dell",
    "00:14:22": "Dell",
    "3C:D9:2B": "HP",
    "00:1F:29": "HP",
    "50:C7:BF": "TP-Link",
    "EC:08:6B": "TP-Link",
    "A0:40:A0": "Netgear",
    "00:09:5B": "Netgear",
    "00:05:5D": "D-Link",
    "1C:7E:E5": "D-Link",
    "24:A4:3C": "Ubiquiti",
    "7C:1E:52": "Microsoft",
    "FC:65:DE": "Amazon",
    "F4:9F:F3": "Huawei",
    "34:CE:00": "Xiaomi",
}


def vendor_from_mac(mac):
    if not mac:
        return None
    return OUI_VENDORS.get(mac.upper()[:8])


def hostname_from_ip(ip, timeout=1.0):
    """Reverse DNS / NetBIOS lookup, bounded to `timeout` seconds so one
    unresponsive device can't stall a whole scan."""
    def _lookup():
        try:
            return socket.gethostbyaddr(ip)[0]
        except (socket.herror, socket.gaierror, OSError):
            return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(_lookup)
        try:
            return future.result(timeout=timeout)
        except concurrent.futures.TimeoutError:
            return None


def enrich_with_hostnames(devices):
    """devices: list of dicts with an 'ip' key. Adds 'hostname' to each,
    looking them all up in parallel so N devices don't cost N seconds."""
    if not devices:
        return devices
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(devices))) as executor:
        hostnames = list(executor.map(lambda d: hostname_from_ip(d["ip"]), devices))
    for device, hostname in zip(devices, hostnames):
        device["hostname"] = hostname
    return devices


# ---------- Port scanning (security) ----------

# A short list of commonly-exposed ports worth checking on a LAN device,
# not a full 0-65535 sweep - keeps a scan fast and focused on services an
# attacker would actually look for.
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    5900: "VNC",
    8080: "HTTP-Alt",
}

# Ports that are especially risky to find open on a LAN device: legacy
# unencrypted protocols, remote-access services, and raw database ports.
RISKY_PORTS = {21, 23, 139, 445, 1433, 3306, 3389, 5900}


def _check_port(ip, port, timeout=0.4):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        is_open = sock.connect_ex((ip, port)) == 0
    except OSError:
        is_open = False
    finally:
        sock.close()
    return is_open


def scan_ports(ip, ports=None):
    """Real TCP connect scan against a fixed port list, parallelized so
    checking ~16 ports doesn't cost 16x the per-port timeout."""
    ports = ports or list(COMMON_PORTS.keys())
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, len(ports))) as executor:
        results = list(executor.map(lambda p: _check_port(ip, p), ports))

    open_ports = [
        {"port": port, "service": COMMON_PORTS.get(port, "לא ידוע"), "risky": port in RISKY_PORTS}
        for port, is_open in zip(ports, results)
        if is_open
    ]
    open_ports.sort(key=lambda p: p["port"])
    return open_ports


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WEBSITE_DIR = os.path.normpath(os.path.join(BASE_DIR, ".."))
PROJECT_ROOT = os.path.normpath(os.path.join(WEBSITE_DIR, ".."))
CLIENT_DIR = os.path.join(WEBSITE_DIR, "pages")
DB_PATH = os.path.join(PROJECT_ROOT, "database", "netmonitor.db")

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-secret-change-me")
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(days=30)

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


def ensure_seen_devices_table():
    db = sqlite3.connect(DB_PATH)
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS seen_devices (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id     INTEGER NOT NULL REFERENCES users(id),
            mac_address TEXT NOT NULL,
            ip_address  TEXT NOT NULL,
            first_seen  TEXT NOT NULL DEFAULT (datetime('now')),
            last_seen   TEXT NOT NULL DEFAULT (datetime('now')),
            UNIQUE(user_id, mac_address)
        )
        """
    )
    db.commit()
    db.close()


def ensure_login_attempts_table():
    db = sqlite3.connect(DB_PATH)
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS login_attempts (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            identifier   TEXT NOT NULL,
            ip_address   TEXT,
            success      INTEGER NOT NULL,
            attempted_at TEXT NOT NULL DEFAULT (datetime('now'))
        )
        """
    )
    db.commit()
    db.close()


def ensure_metric_history_table():
    db = sqlite3.connect(DB_PATH)
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS metric_history (
            id             INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id        INTEGER NOT NULL REFERENCES users(id),
            avg_latency_ms REAL,
            bandwidth_mbps REAL,
            device_count   INTEGER NOT NULL,
            recorded_at    TEXT NOT NULL DEFAULT (datetime('now'))
        )
        """
    )
    db.commit()
    db.close()


seed_demo_admin()
ensure_manual_devices_table()
ensure_seen_devices_table()
ensure_login_attempts_table()
ensure_metric_history_table()


# ---------- Brute-force protection ----------

MAX_FAILED_LOGIN_ATTEMPTS = 5
LOGIN_LOCKOUT_WINDOW_MINUTES = 10


def count_recent_failed_logins(identifier):
    db = get_db()
    row = db.execute(
        """
        SELECT COUNT(*) AS c FROM login_attempts
        WHERE identifier = ? AND success = 0
          AND attempted_at >= datetime('now', ?)
        """,
        (identifier, f"-{LOGIN_LOCKOUT_WINDOW_MINUTES} minutes"),
    ).fetchone()
    return row["c"]


def record_login_attempt(identifier, ip_address, success):
    db = get_db()
    db.execute(
        "INSERT INTO login_attempts (identifier, ip_address, success) VALUES (?, ?, ?)",
        (identifier, ip_address, 1 if success else 0),
    )
    db.commit()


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
        for device in devices:
            device["vendor"] = vendor_from_mac(device["mac"])
        enrich_with_hostnames(devices)
        return devices, None
    except Exception as exc:
        return None, f"הסריקה נכשלה (נדרשות הרשאות מנהל ו-Npcap בוינדוס): {exc}"


def mark_new_devices(user_id, devices):
    """Flags each device as is_new (its MAC was never seen before by this
    user) and records/updates its last-seen timestamp in seen_devices -
    the basis for new-device-on-the-network detection."""
    db = get_db()
    for device in devices:
        mac = device.get("mac")
        if not mac:
            device["is_new"] = False
            continue
        existing = db.execute(
            "SELECT id FROM seen_devices WHERE user_id = ? AND mac_address = ?",
            (user_id, mac),
        ).fetchone()
        if existing:
            device["is_new"] = False
            db.execute(
                "UPDATE seen_devices SET last_seen = datetime('now'), ip_address = ? WHERE id = ?",
                (device["ip"], existing["id"]),
            )
        else:
            device["is_new"] = True
            db.execute(
                "INSERT INTO seen_devices (user_id, mac_address, ip_address) VALUES (?, ?, ?)",
                (user_id, mac, device["ip"]),
            )
    db.commit()
    return devices


@app.route("/api/scan", methods=["POST"])
def api_scan():
    if not session.get("user_id"):
        return jsonify(error="לא מחובר"), 401

    subnet, local_ip = get_local_subnet()
    devices, scan_error = scan_lan(subnet)
    if scan_error:
        return jsonify(ok=False, error=scan_error, subnet=subnet), 503

    mark_new_devices(session["user_id"], devices)
    new_count = sum(1 for d in devices if d.get("is_new"))

    return jsonify(
        ok=True,
        subnet=subnet,
        local_ip=local_ip,
        count=len(devices),
        new_count=new_count,
        devices=devices,
    )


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


@app.route("/api/port-scan", methods=["POST"])
def api_port_scan():
    if not session.get("user_id"):
        return jsonify(error="לא מחובר"), 401

    data = request.get_json(silent=True) or {}
    ip = (data.get("ip") or "").strip()
    if not is_valid_ip(ip):
        return jsonify(error="כתובת IP לא תקינה"), 400

    open_ports = scan_ports(ip)
    return jsonify(ok=True, ip=ip, open_ports=open_ports)


# ---------- Live system status (real bandwidth + monitoring-server check) ----------

_last_net_io_bytes = None
_last_net_io_time = None


def measure_bandwidth_mbps():
    """Real throughput of this machine's network interfaces, in MB/s, measured
    as the delta in OS-reported byte counters since the previous call."""
    global _last_net_io_bytes, _last_net_io_time

    now = time.monotonic()
    counters = psutil.net_io_counters()
    total_bytes = counters.bytes_sent + counters.bytes_recv

    previous_bytes, previous_time = _last_net_io_bytes, _last_net_io_time
    _last_net_io_bytes, _last_net_io_time = total_bytes, now

    if previous_bytes is None:
        return 0.0

    elapsed = now - previous_time
    if elapsed <= 0:
        return 0.0

    delta_bytes = total_bytes - previous_bytes
    mbps = (delta_bytes / elapsed) / (1024 * 1024)
    return round(mbps, 3)


def is_monitor_server_alive():
    """True if monitoring/server.py's TCP listener (port 9000) is accepting
    connections right now - a direct, real check, not a hardcoded status."""
    try:
        with socket.create_connection(("127.0.0.1", 9000), timeout=0.5):
            return True
    except OSError:
        return False


@app.route("/api/system-status", methods=["GET"])
def api_system_status():
    if not session.get("user_id"):
        return jsonify(error="לא מחובר"), 401

    return jsonify(
        ok=True,
        bandwidth_mbps=measure_bandwidth_mbps(),
        monitor_server_alive=is_monitor_server_alive(),
    )


# ---------- Historical metrics (for the Overview charts) ----------

@app.route("/api/metrics-history", methods=["POST"])
def api_record_metric():
    user_id = session.get("user_id")
    if not user_id:
        return jsonify(error="לא מחובר"), 401

    data = request.get_json(silent=True) or {}
    avg_latency_ms = data.get("avg_latency_ms")
    bandwidth_mbps = data.get("bandwidth_mbps")
    device_count = data.get("device_count")

    if not isinstance(device_count, int) or device_count < 0:
        return jsonify(error="device_count לא תקין"), 400

    db = get_db()
    db.execute(
        "INSERT INTO metric_history (user_id, avg_latency_ms, bandwidth_mbps, device_count) "
        "VALUES (?, ?, ?, ?)",
        (user_id, avg_latency_ms, bandwidth_mbps, device_count),
    )
    db.commit()
    return jsonify(ok=True)


@app.route("/api/metrics-history", methods=["GET"])
def api_get_metric_history():
    user_id = session.get("user_id")
    if not user_id:
        return jsonify(error="לא מחובר"), 401

    db = get_db()
    rows = db.execute(
        "SELECT avg_latency_ms, bandwidth_mbps, device_count, recorded_at FROM metric_history "
        "WHERE user_id = ? ORDER BY recorded_at DESC LIMIT 30",
        (user_id,),
    ).fetchall()
    points = [dict(r) for r in rows]
    points.reverse()
    return jsonify(points=points)


# ---------- Manually added devices ----------

@app.route("/api/devices", methods=["GET"])
def api_list_devices():
    if not session.get("user_id"):
        return jsonify(error="לא מחובר"), 401

    db = get_db()
    rows = db.execute(
        "SELECT id, name, ip_address AS ip, mac_address AS mac FROM manual_devices WHERE added_by = ? ORDER BY created_at",
        (session["user_id"],),
    ).fetchall()
    devices = [dict(r) for r in rows]
    for device in devices:
        device["vendor"] = vendor_from_mac(device["mac"])
    enrich_with_hostnames(devices)
    return jsonify(devices=devices)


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
    return jsonify(
        id=cur.lastrowid,
        name=name,
        ip=ip,
        mac=mac or None,
        vendor=vendor_from_mac(mac),
        hostname=hostname_from_ip(ip),
    ), 201


@app.route("/api/devices/<int:device_id>", methods=["DELETE"])
def api_delete_device(device_id):
    if not session.get("user_id"):
        return jsonify(error="לא מחובר"), 401

    db = get_db()
    existing = db.execute(
        "SELECT id FROM manual_devices WHERE id = ? AND added_by = ?",
        (device_id, session["user_id"]),
    ).fetchone()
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
    remember = bool(data.get("remember"))
    client_ip = request.remote_addr

    if count_recent_failed_logins(identifier) >= MAX_FAILED_LOGIN_ATTEMPTS:
        return jsonify(
            error=f"יותר מדי ניסיונות התחברות כושלים. נסה שוב בעוד כמה דקות"
        ), 429

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE email = ?", (identifier,)).fetchone()
    if not user or not user["password_hash"] or not check_password_hash(user["password_hash"], password):
        record_login_attempt(identifier, client_ip, False)
        return jsonify(error="שם משתמש או סיסמה שגויים"), 401

    record_login_attempt(identifier, client_ip, True)
    session.permanent = remember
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


@app.route("/api/login-log")
def api_login_log():
    user_id = session.get("user_id")
    if not user_id:
        return jsonify(error="לא מחובר"), 401

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user or user["role"] != "admin":
        return jsonify(error="גישה נדחתה"), 403

    rows = db.execute(
        "SELECT identifier, ip_address, success, attempted_at FROM login_attempts "
        "ORDER BY attempted_at DESC LIMIT 50"
    ).fetchall()
    return jsonify(attempts=[dict(r) for r in rows])


if __name__ == "__main__":
    app.run(debug=True, port=5000)
