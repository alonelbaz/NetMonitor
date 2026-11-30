"""
Our own socket class. Every network operation goes through the Windows API (win_sock.py)
instead of Python's built-in socket module. A socket endpoint is IP + Port + Protocol.

  TCP: bind/listen/accept on the server, connect on the client, then send_all/receive_exact
  UDP: bind on the server, then send_to/receive_from - no connection, every datagram has its own address
"""

import ctypes
import struct
import threading

import win_sock as ws

TCP = "TCP"
UDP = "UDP"

_STARTUP_LOCK = threading.Lock()
_winsock_started = False

_ERROR_MESSAGES = {
    10004: "the call was interrupted (socket closed)",
    10038: "not a socket",
    10048: "the address/port is already in use",
    10053: "the connection was aborted",
    10054: "the connection was reset by the other side",
    10057: "the socket is not connected",
    10060: "the operation timed out",
    10061: "the connection was refused (is the server running?)",
}


class MySocketError(OSError):
    def __init__(self, operation, error_code):
        message = _ERROR_MESSAGES.get(error_code, "socket error")
        super().__init__(f"{operation} failed: {message} (Winsock error {error_code})")
        self.error_code = error_code


def _last_error(operation):
    return MySocketError(operation, ctypes.get_last_error())


def _ensure_winsock_started():
    global _winsock_started
    with _STARTUP_LOCK:
        if _winsock_started:
            return
        wsadata = ws.WSADATA()
        result = ws.ws2.WSAStartup(0x0202, ctypes.byref(wsadata))  # request Winsock version 2.2
        if result != 0:
            raise MySocketError("WSAStartup", result)
        _winsock_started = True


def _make_addr(ip, port):
    if not (1 <= port <= 65535):
        raise ValueError(f"invalid port: {port} (must be 1-65535)")
    addr = ws.SockAddrIn()
    addr.sin_family = ws.AF_INET
    addr.sin_port = ws.ws2.htons(port)
    addr.sin_addr = ws.ws2.inet_addr(ip.encode())
    return addr


def _format_ip(addr):
    # sin_addr is stored in network byte order; packing it back as little-endian
    # on x86/x64 recovers the four octets in their correct left-to-right order.
    raw = struct.pack("<I", addr.sin_addr & 0xFFFFFFFF)
    return ".".join(str(b) for b in raw)


class MySocket:
    """Client/server socket - connects, binds, sends and receives over TCP or UDP."""

    def __init__(self, protocol=TCP, _handle=None, _remote_ip="", _remote_port=0):
        _ensure_winsock_started()
        self.protocol = protocol
        self.remote_ip = _remote_ip
        self.remote_port = _remote_port

        if _handle is not None:
            self._handle = _handle
            return

        sock_type = ws.SOCK_STREAM if protocol == TCP else ws.SOCK_DGRAM
        ipproto = ws.IPPROTO_TCP if protocol == TCP else ws.IPPROTO_UDP
        self._handle = ws.ws2.socket(ws.AF_INET, sock_type, ipproto)
        if self._handle == ws.INVALID_SOCKET:
            raise _last_error("socket")
        print(f"[MySocket] {protocol} socket created via Windows API.")

    @property
    def remote_address(self):
        return "" if not self.remote_ip else f"{self.remote_ip}:{self.remote_port}"

    def __str__(self):
        suffix = f" -> {self.remote_address}" if self.remote_ip else ""
        return f"socket{suffix} ({self.protocol})"

    # ---------- server side ----------

    def bind(self, host, port):
        addr = _make_addr(host, port)
        if ws.ws2.bind(self._handle, ctypes.byref(addr), ctypes.sizeof(addr)) == ws.SOCKET_ERROR:
            raise _last_error("bind")

    def listen(self, backlog=5):
        self._require(TCP, "listen")
        if ws.ws2.listen(self._handle, backlog) == ws.SOCKET_ERROR:
            raise _last_error("listen")

    def accept(self):
        """Blocks until a client connects, then returns a new MySocket for talking to that client."""
        self._require(TCP, "accept")
        addr = ws.SockAddrIn()
        addr_len = ctypes.c_int(ctypes.sizeof(addr))
        handle = ws.ws2.accept(self._handle, ctypes.byref(addr), ctypes.byref(addr_len))
        if handle == ws.INVALID_SOCKET:
            raise _last_error("accept")
        return MySocket(TCP, _handle=handle, _remote_ip=_format_ip(addr), _remote_port=ws.ws2.ntohs(addr.sin_port))

    # ---------- client side ----------

    def connect(self, host, port):
        self._require(TCP, "connect")
        addr = _make_addr(host, port)
        if ws.ws2.connect(self._handle, ctypes.byref(addr), ctypes.sizeof(addr)) == ws.SOCKET_ERROR:
            raise _last_error("connect")
        self.remote_ip = host
        self.remote_port = port

    # ---------- TCP: sending and receiving ----------

    def send_all(self, data):
        """send() may send only part of the data, so keep sending until everything went out."""
        self._require(TCP, "send_all")
        sent = 0
        while sent < len(data):
            chunk = bytes(data[sent:])
            n = ws.ws2.send(self._handle, chunk, len(chunk), 0)
            if n == ws.SOCKET_ERROR:
                raise _last_error("send")
            sent += n

    def receive_exact(self, size):
        """TCP is a stream: one recv() can return less than asked for, so loop until `size` bytes
        are collected. Returns None if the other side closed the connection."""
        self._require(TCP, "receive_exact")
        buf = bytearray()
        while len(buf) < size:
            remaining = size - len(buf)
            chunk = ctypes.create_string_buffer(remaining)
            n = ws.ws2.recv(self._handle, chunk, remaining, 0)
            if n == 0:
                return None
            if n == ws.SOCKET_ERROR:
                raise _last_error("recv")
            buf += chunk.raw[:n]
        return bytes(buf)

    # ---------- UDP: sending and receiving ----------

    def send_to(self, data, ip, port):
        """Sends one datagram. UDP sends it whole or not at all - there is no partial send."""
        self._require(UDP, "send_to")
        if not data:
            raise ValueError("a datagram can't be empty")
        addr = _make_addr(ip, port)
        if ws.ws2.sendto(self._handle, data, len(data), 0, ctypes.byref(addr), ctypes.sizeof(addr)) == ws.SOCKET_ERROR:
            raise _last_error("sendto")

    def receive_from(self, buffer_size=65507):
        """Waits for one datagram. Returns (data, from_ip, from_port)."""
        self._require(UDP, "receive_from")
        buf = ctypes.create_string_buffer(buffer_size)
        addr = ws.SockAddrIn()
        addr_len = ctypes.c_int(ctypes.sizeof(addr))
        n = ws.ws2.recvfrom(self._handle, buf, buffer_size, 0, ctypes.byref(addr), ctypes.byref(addr_len))
        if n == ws.SOCKET_ERROR:
            raise _last_error("recvfrom")
        return buf.raw[:n], _format_ip(addr), ws.ws2.ntohs(addr.sin_port)

    def set_receive_timeout(self, milliseconds):
        """How long a receive may wait before failing (Winsock error 10060). Important for UDP:
        a lost datagram never arrives, so without a timeout we would wait forever."""
        timeout = ctypes.c_int(milliseconds)
        if ws.ws2.setsockopt(self._handle, ws.SOL_SOCKET, ws.SO_RCVTIMEO, ctypes.byref(timeout), ctypes.sizeof(timeout)) == ws.SOCKET_ERROR:
            raise _last_error("setsockopt")

    # ---------- closing ----------

    def close(self):
        if self._handle is None or self._handle == ws.INVALID_SOCKET:
            return
        if self.protocol == TCP:
            ws.ws2.shutdown(self._handle, ws.SD_BOTH)
        ws.ws2.closesocket(self._handle)
        self._handle = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()

    def _require(self, required_protocol, operation):
        if self.protocol != required_protocol:
            raise ValueError(f"{operation} is only valid for {required_protocol} sockets")
