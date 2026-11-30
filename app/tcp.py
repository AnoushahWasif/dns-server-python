"""DNS over TCP (RFC 7766): every message is preceded by its length in two bytes."""

import socket
import struct
import time

from app.message import FormatError


def frame(message: bytes) -> bytes:
    if len(message) > 0xFFFF:
        raise FormatError("a DNS message over TCP is at most 65535 bytes")
    return struct.pack("!H", len(message)) + message


def read_exact(sock: socket.socket, size: int, deadline: float) -> bytes:
    """Exactly `size` bytes, or an error. The deadline covers the whole read, not each recv:
    a client sending one byte every few seconds can't keep the connection forever."""
    data = bytearray()
    while len(data) < size:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("message not complete before the deadline")
        sock.settimeout(left)
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("connection closed part way through a message")
        data += chunk
    return bytes(data)


def read_message(sock: socket.socket, timeout: float) -> bytes | None:
    """The next message, or None if the other side closed the connection between messages."""
    deadline = time.monotonic() + timeout
    sock.settimeout(timeout)
    first = sock.recv(1)
    if not first:
        return None
    (size,) = struct.unpack("!H", first + read_exact(sock, 1, deadline))
    return read_exact(sock, size, deadline)
