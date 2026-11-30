"""
The application protocol on top of MySocket. The message itself is always UTF-8 JSON:
a dict like {"command": "LOGIN", "args": {"email": "...", "password": "..."}}
and the answer like {"ok": true, "message": "...", "data": {...}}.

TCP delivers a stream of bytes with no message boundaries, so every message is framed as:
  [ 4 bytes: payload length, big-endian ][ payload: the message as UTF-8 JSON ]
The receiver first reads exactly 4 bytes, then reads exactly that many bytes of payload.

UDP keeps message boundaries: one datagram = one whole message, so no length header is needed.
"""

import json
import struct

MAX_MESSAGE_SIZE = 1024 * 1024  # 1 MB - protects against a bad length header
MAX_DATAGRAM_SIZE = 65507       # the largest UDP payload over IPv4


def send(sock, message):
    payload = json.dumps(message).encode("utf-8")
    frame = struct.pack(">I", len(payload)) + payload
    sock.send_all(frame)


def receive(sock):
    """Returns the decoded message dict, or None if the other side closed the connection."""
    header = sock.receive_exact(4)
    if header is None:
        return None

    (length,) = struct.unpack(">I", header)
    if length > MAX_MESSAGE_SIZE:
        raise ValueError(f"invalid message length: {length}")

    payload = sock.receive_exact(length)
    if payload is None:
        return None
    return json.loads(payload.decode("utf-8"))


def send_datagram(sock, message, ip, port):
    payload = json.dumps(message).encode("utf-8")
    if len(payload) > MAX_DATAGRAM_SIZE:
        raise ValueError(f"message too big for one UDP datagram ({len(payload)} bytes)")
    sock.send_to(payload, ip, port)


def receive_datagram(sock, buffer_size=MAX_DATAGRAM_SIZE):
    """Waits for one datagram. Returns (message_dict_or_None, from_ip, from_port)."""
    data, from_ip, from_port = sock.receive_from(buffer_size)
    if not data:
        return None, from_ip, from_port
    return json.loads(data.decode("utf-8")), from_ip, from_port


def ok(message, data=None):
    return {"ok": True, "message": message, "data": data}


def error(message):
    return {"ok": False, "message": message, "data": None}
