"""
NetMonitor - interactive console client.
Talks to server.py through MySocket + protocol (monitoring/socket/). You choose the server IP,
protocol (TCP/UDP) and port when it starts. Run with start_client.bat.
"""

import json
import os
import socket as os_socket  # only for hostname/local IP lookup, not for the client-server channel
import sys

import psutil

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MONITORING_DIR = os.path.normpath(os.path.join(BASE_DIR, ".."))
sys.path.insert(0, os.path.join(MONITORING_DIR, "socket"))
import protocol
from my_socket import TCP, UDP, MySocket, MySocketError

try:
    from scapy.all import ARP, Ether, srp
    SCAPY_AVAILABLE = True
except Exception:
    SCAPY_AVAILABLE = False

DEFAULT_IP = "127.0.0.1"
DEFAULT_TCP_PORT = 9000
DEFAULT_UDP_PORT = 9001
UDP_TIMEOUT_MS = 2000
SCAN_SUBNET = "192.168.1.0/24"  # change to match your actual LAN subnet


# ==================== Monitoring snapshot ====================

def get_local_ip():
    try:
        return os_socket.gethostbyname(os_socket.gethostname())
    except OSError:
        return "127.0.0.1"


def count_devices_on_lan():
    if not SCAPY_AVAILABLE:
        return 0
    try:
        arp = ARP(pdst=SCAN_SUBNET)
        ether = Ether(dst="ff:ff:ff:ff:ff:ff")
        answered, _ = srp(ether / arp, timeout=2, verbose=False)
        return len(answered)
    except Exception as exc:
        print(f"[!] Network scan failed (needs admin privileges + Npcap on Windows): {exc}")
        return 0


def collect_snapshot():
    return {
        "hostname": os_socket.gethostname(),
        "ip_address": get_local_ip(),
        "cpu_percent": psutil.cpu_percent(interval=1),
        "memory_percent": psutil.virtual_memory().percent,
        "disk_percent": psutil.disk_usage(os.sep).percent,
        "devices_found": count_devices_on_lan(),
    }


# ==================== Setup ====================

def ask(question, default, is_valid):
    while True:
        answer = input(f"{question} [{default}]: ").strip()
        if not answer:
            return default
        if is_valid(answer):
            return answer
        print("  Invalid value, try again.")


def is_valid_ip(ip):
    parts = ip.split(".")
    return len(parts) == 4 and all(part.isdigit() and 0 <= int(part) <= 255 for part in parts)


def print_response(response):
    status = "[OK]" if response.get("ok") else "[ERROR]"
    print(f"{status} {response.get('message')}")
    if response.get("data") is not None:
        print(json.dumps(response["data"], indent=2, ensure_ascii=False))
    print()


def run():
    print("=== NetMonitor - Socket Client ===")
    print("Press Enter to accept the value in [brackets].")
    print()

    ip = ask("Server IP", DEFAULT_IP, is_valid_ip)
    proto = ask("Protocol TCP/UDP", "TCP", lambda v: v.upper() in ("TCP", "UDP")).upper()
    default_port = DEFAULT_TCP_PORT if proto == "TCP" else DEFAULT_UDP_PORT
    port = int(ask("Server port", str(default_port), lambda v: v.isdigit() and 1 <= int(v) <= 65535))
    print()
    print(f"Server endpoint: {ip}:{port} ({proto})")

    if proto == "TCP":
        run_tcp(ip, port)
    else:
        run_udp(ip, port)


# ==================== TCP ====================

def run_tcp(ip, port):
    sock = MySocket(TCP)
    try:
        sock.connect(ip, port)
    except MySocketError as exc:
        print(exc)
        print("Make sure the server is running (start_monitor_server.bat).")
        return
    print(f"Connected: {sock}")
    print()

    while True:
        # name = "    dvir    "
        email = input("Email: ").strip()
        password = input("Password: ").strip()
        response = call_tcp(sock, "LOGIN", {"email": email, "password": password})
        if response is None:
            return
        print_response(response)
        if response.get("ok"):
            break

    print_tcp_help()
    while True:
        line = input("> ").strip()
        if not line:
            continue
        parts = line.split()
        command = parts[0].upper()

        if command == "HELP":
            print_tcp_help()
            continue

        args = {}
        if command == "REPORTS" and len(parts) > 1:
            args["count"] = parts[1]
        if command == "REPORT":
            args = collect_snapshot()

        response = call_tcp(sock, command, args)
        if response is None:
            break
        print_response(response)

        if command == "QUIT":
            break

    sock.close()


def call_tcp(sock, command, args):
    try:
        protocol.send(sock, {"command": command, "args": args})
        response = protocol.receive(sock)
        if response is None:
            print("The server closed the connection.")
        return response
    except MySocketError as exc:
        print(f"Connection error: {exc}")
        return None


def print_tcp_help():
    print(
        """
TCP commands:
  PING          check the connection
  INFO          connection info
  WHOAMI        who is logged in
  STATUS        monitoring status (total reports, last report time)
  REPORT        collect this machine's system/network info and send it now
  REPORTS [n]   last n reports stored on the server (default 10)
  USERS         list users (admin only)
  LOGOUT        log out
  QUIT          close the connection
"""
    )


# ==================== UDP ====================

def run_udp(ip, port):
    sock = MySocket(UDP)
    sock.set_receive_timeout(UDP_TIMEOUT_MS)
    print("UDP is connectionless: nothing is opened in advance.")
    print(f"Every command is sent as one datagram to {ip}:{port}, waiting up to {UDP_TIMEOUT_MS // 1000}s for an answer.")
    print_udp_help()

    while True:
        line = input("> ").strip()
        if not line:
            continue
        command = line.split()[0].upper()

        if command == "HELP":
            print_udp_help()
            continue
        if command == "QUIT":
            break

        try:
            protocol.send_datagram(sock, {"command": command, "args": {}}, ip, port)
            response, from_ip, from_port = protocol.receive_datagram(sock)
            print(f"(answer from {from_ip}:{from_port})")
            if response is not None:
                print_response(response)
        except MySocketError as exc:
            if exc.error_code == 10060:
                print("[NO ANSWER] No datagram came back in time. UDP does not guarantee delivery.")
            elif exc.error_code == 10054:
                print("[NO ANSWER] Nothing is listening on that UDP port.")
            else:
                print(f"[ERROR] {exc}")
            print()

    sock.close()


def print_udp_help():
    print(
        """
UDP commands (no login over UDP):
  PING          check that the server answers
  STATUS        monitoring status
  INFO          connection info as the server sees it
  QUIT          exit
"""
    )


if __name__ == "__main__":
    run()
