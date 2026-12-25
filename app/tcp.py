"""DNS over TCP (RFC 7766): every message is preceded by its length in two bytes."""

import contextlib
import logging
import os
import queue
import selectors
import socket
import struct
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

from app.message import FormatError

log = logging.getLogger("dns")


def listening_socket(address: tuple, backlog: int = 128, family=socket.AF_INET) -> socket.socket:
    """A listener that can take its port back straight after a restart. Without SO_REUSEADDR,
    Linux refuses the port for about a minute if a client was connected when the old server
    stopped. Windows doesn't need it, and there it would let another program take the port."""
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        if os.name != "nt":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(address)
        sock.listen(backlog)
    except OSError:
        sock.close()
        raise
    return sock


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


class _Connection:
    def __init__(self, sock: socket.socket, client: str, deadline: float):
        self.sock = sock
        self.client = client
        self.inbox = bytearray()
        self.outbox = bytearray()
        self.busy = False  # a query from here is with a worker
        self.done = False  # the client closed its side, or we stop reading: close once flushed
        self.deadline = deadline  # only counts while we wait on the client (not busy)
        self.events = 0


class TcpServer:
    """One thread does all the socket work with a selector; only complete queries go to a
    small pool of workers, since answering one can mean waiting on an upstream. So an idle
    connection costs a few hundred bytes, not a thread.

    Each connection has one query with a worker at a time, and its replies go out in order.
    While a query is out we stop reading from that connection, so a client can't queue up
    unbounded work or memory. `idle` covers both sending the next message and reading the
    last reply: a client that does neither is closed."""

    def __init__(
        self,
        listener: socket.socket,
        respond: Callable[[bytes, str], bytes | None],
        max_connections: int,
        idle: float,
        workers: int = 8,
    ):
        self.listener = listener
        self.respond = respond
        self.max_connections = max_connections
        self.idle = idle
        self.workers = workers
        self.selector = selectors.DefaultSelector()
        self.connections: dict[socket.socket, _Connection] = {}
        self.finished: queue.SimpleQueue[tuple[_Connection, bytes | None]] = queue.SimpleQueue()
        # workers write a byte here to wake the selector when a reply is ready
        self.wake_in, self.wake_out = socket.socketpair()

    def run(self) -> None:
        self.listener.setblocking(False)
        for sock in (self.wake_in, self.wake_out):
            sock.setblocking(False)
        self.selector.register(self.listener, selectors.EVENT_READ)
        self.selector.register(self.wake_in, selectors.EVENT_READ)
        with self.selector, self.wake_in, self.wake_out, ThreadPoolExecutor(self.workers) as pool:
            self.pool = pool
            while self.listener.fileno() != -1:
                now = time.monotonic()
                waiting = [c.deadline for c in self.connections.values() if not c.busy]
                # wake at least once a second to notice the listener being closed
                timeout = max(0.0, min([*waiting, now + 1.0]) - now)
                try:
                    events = self.selector.select(timeout)
                except OSError:  # Windows: the listener was closed under the selector
                    break
                for key, mask in events:
                    if key.fileobj is self.listener:
                        self._accept()
                    elif key.fileobj is self.wake_in:
                        self._collect()
                    elif (conn := self.connections.get(key.fileobj)) is not None:
                        if mask & selectors.EVENT_READ:
                            self._read(conn)
                        if mask & selectors.EVENT_WRITE and conn.sock in self.connections:
                            self._write(conn)
                self._expire(time.monotonic())
            for conn in list(self.connections.values()):
                self._close(conn)

    def _accept(self) -> None:
        while True:
            try:
                sock, address = self.listener.accept()
            except (BlockingIOError, InterruptedError):
                return
            except OSError:  # the listener was closed
                return
            if len(self.connections) >= self.max_connections:
                log.warning("busy: closed a tcp connection from %s", address[0])
                sock.close()
                continue
            sock.setblocking(False)
            conn = _Connection(sock, address[0], time.monotonic() + self.idle)
            self.connections[sock] = conn
            self._update(conn)

    def _read(self, conn: _Connection) -> None:
        try:
            data = conn.sock.recv(65536)
        except (BlockingIOError, InterruptedError):
            return
        except OSError as error:
            return self._end(conn, error)
        if data:
            conn.inbox += data
        else:
            conn.done = True  # it may still be waiting for replies to what it sent
        self._next(conn)

    def _next(self, conn: _Connection) -> None:
        """Hand the next complete message to a worker, if nothing from here is out."""
        if not conn.busy and len(conn.inbox) >= 2:
            (size,) = struct.unpack_from("!H", conn.inbox)
            if len(conn.inbox) >= 2 + size:
                packet = bytes(conn.inbox[2 : 2 + size])
                del conn.inbox[: 2 + size]
                conn.busy = True
                self.pool.submit(self._work, conn, packet)
        self._update(conn)

    def _work(self, conn: _Connection, packet: bytes) -> None:
        try:
            reply = self.respond(packet, conn.client)
        except Exception:  # one bad query must never stop the server
            log.exception("failed on a tcp query from %s", conn.client)
            reply = None
        self.finished.put((conn, reply))
        # a full buffer means it's already awake; an error means we're shutting down
        with contextlib.suppress(OSError):
            self.wake_out.send(b"\0")

    def _collect(self) -> None:
        try:
            while self.wake_in.recv(4096):
                pass
        except (BlockingIOError, InterruptedError):
            pass
        while not self.finished.empty():
            conn, reply = self.finished.get()
            if conn.sock not in self.connections:
                continue  # closed while the worker was busy
            conn.busy = False
            conn.deadline = time.monotonic() + self.idle
            try:
                framed = frame(reply) if reply is not None else b""
            except FormatError:
                framed = b""
            if not framed:  # nothing to say: hang up, as for a reply sent to us
                conn.done = True
                conn.inbox.clear()
            conn.outbox += framed
            # the next query goes out before this reply is written, so a client that sent
            # several and closed its side isn't hung up on after the first reply
            self._next(conn)
            if conn.sock in self.connections and conn.outbox:
                self._write(conn)

    def _write(self, conn: _Connection) -> None:
        try:
            sent = conn.sock.send(conn.outbox)
        except (BlockingIOError, InterruptedError):
            return
        except OSError as error:
            return self._end(conn, error)
        del conn.outbox[:sent]
        if not conn.outbox:
            conn.deadline = time.monotonic() + self.idle
        self._update(conn)

    def _update(self, conn: _Connection) -> None:
        """Close a finished connection, or watch for what it needs next."""
        if conn.done and not conn.busy and not conn.outbox:
            return self._close(conn)
        events = 0
        if not conn.done and not conn.busy:
            events |= selectors.EVENT_READ
        if conn.outbox:
            events |= selectors.EVENT_WRITE
        if events != conn.events:
            if conn.events and events:
                self.selector.modify(conn.sock, events)
            elif events:
                self.selector.register(conn.sock, events)
            else:
                self.selector.unregister(conn.sock)
            conn.events = events

    def _expire(self, now: float) -> None:
        for conn in list(self.connections.values()):
            if not conn.busy and now >= conn.deadline:
                self._end(conn, TimeoutError("idle too long"))

    def _end(self, conn: _Connection, error: Exception) -> None:
        log.info("%s tcp connection ended: %s", conn.client, error or type(error).__name__)
        self._close(conn)

    def _close(self, conn: _Connection) -> None:
        if conn.events:
            self.selector.unregister(conn.sock)
            conn.events = 0
        del self.connections[conn.sock]
        conn.sock.close()
