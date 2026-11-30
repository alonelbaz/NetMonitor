"""
NetMonitor - socket server (not HTTP/Flask). Listens on two endpoints:

  127.0.0.1 : 9000 : TCP  - full service; each client gets its own thread, most commands need LOGIN
  127.0.0.1 : 9001 : UDP  - quick connectionless queries (PING, STATUS, INFO), no login

Built on a custom socket layer (monitoring/socket/my_socket.py, monitoring/socket/protocol.py) that
goes directly through the Windows API (ws2_32.dll) instead of Python's built-in socket module.
"""

import os
import sqlite3
import sys
import threading

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MONITORING_DIR = os.path.normpath(os.path.join(BASE_DIR, ".."))
PROJECT_ROOT = os.path.normpath(os.path.join(MONITORING_DIR, ".."))
DB_PATH = os.path.join(PROJECT_ROOT, "database", "netmonitor.db")

sys.path.insert(0, os.path.join(MONITORING_DIR, "socket"))
import protocol
from my_socket import TCP, UDP, MySocket, MySocketError
from werkzeug.security import check_password_hash

HOST = "0.0.0.0"
TCP_PORT = 9000
UDP_PORT = 9001


# ==================== Database ====================

def ensure_table():
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS device_reports (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            hostname        TEXT NOT NULL,
            ip_address      TEXT,
            cpu_percent     REAL,
            memory_percent  REAL,
            disk_percent    REAL,
            devices_found   INTEGER,
            reported_at     TEXT NOT NULL DEFAULT (datetime('now'))
        )
        """
    )
    conn.commit()
    conn.close()


def save_report(report):
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        INSERT INTO device_reports
            (hostname, ip_address, cpu_percent, memory_percent, disk_percent, devices_found)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            report.get("hostname"),
            report.get("ip_address"),
            report.get("cpu_percent"),
            report.get("memory_percent"),
            report.get("disk_percent"),
            report.get("devices_found"),
        ),
    )
    conn.commit()
    conn.close()


def load_user_by_email(email):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    row = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    conn.close()
    return dict(row) if row else None


def load_user_by_id(user_id):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    conn.close()
    return dict(row) if row else None


def list_users():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute("SELECT id, full_name, email, role FROM users ORDER BY id").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def reports_summary():
    conn = sqlite3.connect(DB_PATH)
    total = conn.execute("SELECT COUNT(*) FROM device_reports").fetchone()[0]
    last = conn.execute("SELECT reported_at FROM device_reports ORDER BY id DESC LIMIT 1").fetchone()
    conn.close()
    return {"total_reports": total, "last_report_at": last[0] if last else None}


def last_reports(count):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT id, hostname, ip_address, cpu_percent, memory_percent, disk_percent, devices_found, reported_at "
        "FROM device_reports ORDER BY id DESC LIMIT ?",
        (count,),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


# ==================== TCP ====================

def accept_loop():
    listener = MySocket(TCP)
    listener.bind(HOST, TCP_PORT)
    listener.listen()
    print(f"[*] NetMonitor TCP server listening on {HOST}:{TCP_PORT}")

    while True:
        try:
            client = listener.accept()
        except MySocketError as exc:
            print(f"[!] accept failed: {exc}")
            continue
        threading.Thread(target=handle_tcp_client, args=(client,), daemon=True).start()


def handle_tcp_client(client):
    print(f"[+] TCP client connected: {client.remote_address}")
    session = {"user_id": None}
    try:
        while True:
            request = protocol.receive(client)
            if request is None:
                break  # client closed the connection

            response = handle_request(request, session)
            protocol.send(client, response)

            if (request.get("command") or "").upper() == "QUIT":
                break
    except Exception as exc:
        print(f"[!] TCP client {client.remote_address} dropped: {exc}")
    finally:
        client.close()
        print(f"[-] TCP client disconnected: {client.remote_address}")


def handle_request(request, session):
    command = (request.get("command") or "").strip().upper()
    args = request.get("args") or {}

    # Commands that work without logging in
    if command == "PING":
        return protocol.ok("PONG")
    if command == "INFO":
        return protocol.ok("Connection info", {"protocol": "TCP"})
    if command == "STATUS":
        return protocol.ok("Monitoring status", reports_summary())
    if command == "LOGIN":
        return do_login(args.get("email", ""), args.get("password", ""), session)
    if command == "QUIT":
        return protocol.ok("Bye")

    if session["user_id"] is None:
        return protocol.error("Please LOGIN first")

    user = load_user_by_id(session["user_id"])
    if user is None:
        session["user_id"] = None
        return protocol.error("Your user no longer exists. Please LOGIN again.")

    if command == "WHOAMI":
        return protocol.ok("Logged in", {"full_name": user["full_name"], "email": user["email"], "role": user["role"]})
    if command == "LOGOUT":
        session["user_id"] = None
        return protocol.ok("Logged out")
    if command == "REPORT":
        return do_report(args)
    if command == "REPORTS":
        count = max(1, min(int(args.get("count", 10)), 100))
        return protocol.ok(f"Last {count} reports", last_reports(count))
    if command == "USERS":
        if user["role"] != "admin":
            return protocol.error("Only an admin can list users")
        return protocol.ok("Users", list_users())

    return protocol.error(
        f"Unknown command '{request.get('command')}'. "
        "Try PING, LOGIN, REPORT, REPORTS, STATUS, USERS, WHOAMI, LOGOUT, QUIT."
    )


def do_login(email, password, session):
    user = load_user_by_email(email.strip().lower())
    if not user or not check_password_hash(user["password_hash"], password):
        return protocol.error("Wrong email or password")
    session["user_id"] = user["id"]
    return protocol.ok(f"Welcome {user['full_name']}", {"full_name": user["full_name"], "role": user["role"]})


def do_report(args):
    report = {
        "hostname": args.get("hostname"),
        "ip_address": args.get("ip_address"),
        "cpu_percent": args.get("cpu_percent"),
        "memory_percent": args.get("memory_percent"),
        "disk_percent": args.get("disk_percent"),
        "devices_found": args.get("devices_found"),
    }
    save_report(report)
    print(f"[+] Report stored: {report}")
    return protocol.ok("Report stored", report)


# ==================== UDP ====================

def udp_loop():
    udp_socket = MySocket(UDP)
    udp_socket.bind(HOST, UDP_PORT)
    print(f"[*] NetMonitor UDP server listening on {HOST}:{UDP_PORT}")

    while True:
        try:
            request, from_ip, from_port = protocol.receive_datagram(udp_socket)
        except Exception:
            continue
        if request is None:
            continue

        command = (request.get("command") or "").strip().upper()
        print(f"[UDP] {command} from {from_ip}:{from_port}")
        response = handle_udp_request(command)
        try:
            protocol.send_datagram(udp_socket, response, from_ip, from_port)
        except Exception as exc:
            print(f"[!] UDP answer to {from_ip}:{from_port} failed: {exc}")


def handle_udp_request(command):
    if command == "PING":
        return protocol.ok("PONG")
    if command == "STATUS":
        return protocol.ok("Monitoring status", reports_summary())
    if command == "INFO":
        return protocol.ok("Connection info", {"protocol": "UDP"})
    return protocol.error("Over UDP only PING, STATUS and INFO are available (no login over UDP). Use TCP for everything else.")


def main():
    ensure_table()
    tcp_thread = threading.Thread(target=accept_loop, daemon=True)
    udp_thread = threading.Thread(target=udp_loop, daemon=True)
    tcp_thread.start()
    udp_thread.start()
    tcp_thread.join()
    udp_thread.join()


if __name__ == "__main__":
    main()
