"""
Direct calls into the Windows socket library (Winsock, ws2_32.dll).
MySocket is built on top of these functions instead of Python's built-in socket module.
The operating system still implements TCP/UDP/IP itself - we only use its API.
"""

import ctypes

ws2 = ctypes.WinDLL("ws2_32", use_last_error=True)

AF_INET = 2
SOCK_STREAM = 1      # stream socket (TCP)
SOCK_DGRAM = 2        # datagram socket (UDP)
IPPROTO_TCP = 6
IPPROTO_UDP = 17
SOCKET_ERROR = -1
SD_BOTH = 2            # shutdown sending and receiving
SOL_SOCKET = 0xFFFF
SO_RCVTIMEO = 0x1006   # receive timeout in milliseconds
INVALID_SOCKET = ctypes.c_void_p(-1).value


# struct sockaddr_in from the Windows headers: an IPv4 address + port
class SockAddrIn(ctypes.Structure):
    _fields_ = [
        ("sin_family", ctypes.c_short),
        ("sin_port", ctypes.c_ushort),    # network byte order (big-endian)
        ("sin_addr", ctypes.c_uint32),    # network byte order
        ("sin_zero", ctypes.c_char * 8),  # padding
    ]


# WSADATA is filled by Windows; its exact layout differs between 32/64 bit, so a big buffer is enough
class WSADATA(ctypes.Structure):
    _fields_ = [
        ("wVersion", ctypes.c_ushort),
        ("wHighVersion", ctypes.c_ushort),
        ("szDescription", ctypes.c_char * 257),
        ("szSystemStatus", ctypes.c_char * 129),
        ("iMaxSockets", ctypes.c_ushort),
        ("iMaxUdpDg", ctypes.c_ushort),
        ("lpVendorInfo", ctypes.c_char_p),
    ]


ws2.WSAStartup.argtypes = [ctypes.c_ushort, ctypes.POINTER(WSADATA)]
ws2.WSAStartup.restype = ctypes.c_int

ws2.socket.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int]
ws2.socket.restype = ctypes.c_void_p

ws2.bind.argtypes = [ctypes.c_void_p, ctypes.POINTER(SockAddrIn), ctypes.c_int]
ws2.bind.restype = ctypes.c_int

ws2.listen.argtypes = [ctypes.c_void_p, ctypes.c_int]
ws2.listen.restype = ctypes.c_int

ws2.accept.argtypes = [ctypes.c_void_p, ctypes.POINTER(SockAddrIn), ctypes.POINTER(ctypes.c_int)]
ws2.accept.restype = ctypes.c_void_p

ws2.connect.argtypes = [ctypes.c_void_p, ctypes.POINTER(SockAddrIn), ctypes.c_int]
ws2.connect.restype = ctypes.c_int

# "char*" here lets us send/receive from the middle of a buffer
ws2.send.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int, ctypes.c_int]
ws2.send.restype = ctypes.c_int

ws2.recv.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int, ctypes.c_int]
ws2.recv.restype = ctypes.c_int

# UDP: send one datagram to an address / receive one datagram and learn who sent it
ws2.sendto.argtypes = [
    ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int, ctypes.c_int,
    ctypes.POINTER(SockAddrIn), ctypes.c_int,
]
ws2.sendto.restype = ctypes.c_int

ws2.recvfrom.argtypes = [
    ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int, ctypes.c_int,
    ctypes.POINTER(SockAddrIn), ctypes.POINTER(ctypes.c_int),
]
ws2.recvfrom.restype = ctypes.c_int

ws2.setsockopt.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.POINTER(ctypes.c_int), ctypes.c_int]
ws2.setsockopt.restype = ctypes.c_int

# The local IP and port the operating system gave this socket
ws2.getsockname.argtypes = [ctypes.c_void_p, ctypes.POINTER(SockAddrIn), ctypes.POINTER(ctypes.c_int)]
ws2.getsockname.restype = ctypes.c_int

ws2.shutdown.argtypes = [ctypes.c_void_p, ctypes.c_int]
ws2.shutdown.restype = ctypes.c_int

ws2.closesocket.argtypes = [ctypes.c_void_p]
ws2.closesocket.restype = ctypes.c_int

ws2.htons.argtypes = [ctypes.c_ushort]
ws2.htons.restype = ctypes.c_ushort

ws2.ntohs.argtypes = [ctypes.c_ushort]
ws2.ntohs.restype = ctypes.c_ushort

# Converts text like "127.0.0.1" to the binary address Winsock expects.
ws2.inet_addr.argtypes = [ctypes.c_char_p]
ws2.inet_addr.restype = ctypes.c_uint32
