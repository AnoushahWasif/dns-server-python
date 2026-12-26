"""A fake upstream resolver and record makers shared by the tests."""

import contextlib
import os
import socket
import struct
import threading
import time
from collections.abc import Callable
from dataclasses import replace

from app.message import Header, Message, Rcode, Record, Type, encode_name
from app.tcp import frame, listening_socket, read_message
from app.zone import Zone

Reply = Callable[[Message], Message | None]


class FakeUpstream:
    """A DNS server on a local address that answers with whatever `reply` builds."""

    def __init__(
        self, reply: Reply, host: str = "127.0.0.1", port: int = 0, tcp: Reply | None = None
    ):
        self.reply = reply
        self.queries: list[Message] = []
        self.tcp_queries: list[Message] = []
        self.family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self.closed = False
        self.sock = socket.socket(self.family, socket.SOCK_DGRAM)
        self.sock.bind((host, port))
        self.address = self.sock.getsockname()
        threading.Thread(target=self.run, daemon=True).start()
        self.listener = None
        if tcp is not None:
            self.serve_tcp(tcp)

    def serve_tcp(self, reply: Reply) -> None:
        """Also answer over TCP, on the same address and port."""
        self.tcp_reply = reply
        self.listener = listening_socket(self.address, 8, self.family)
        threading.Thread(target=self.run_tcp, daemon=True).start()

    def run_tcp(self):
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            if self.closed:
                conn.close()
                return
            with conn:
                packet = read_message(conn, 2)
                if packet is None:
                    continue
                query = Message.parse(packet)
                self.tcp_queries.append(query)
                reply = self.tcp_reply(query)
                if reply is not None:
                    conn.sendall(frame(reply.to_bytes()))

    def run(self):
        while True:
            try:
                packet, client = self.sock.recvfrom(512)
            except ConnectionResetError:  # Windows: an earlier client went away
                continue
            except OSError:  # closed
                return
            if self.closed:  # on Linux, shutdown() wakes recvfrom with an empty packet
                return
            query = Message.parse(packet)
            self.queries.append(query)
            reply = self.reply(query)
            if reply is not None:
                self.sock.sendto(reply.to_bytes(), client)

    def close(self):
        # On Linux, close() alone leaves a thread blocked in recvfrom (and the port bound)
        # until a packet arrives; shutdown() wakes it.
        self.closed = True
        for sock in (self.sock, self.listener):
            if sock is None:
                continue
            # Windows refuses shutdown on an unconnected socket; close is enough there.
            with contextlib.suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)
            sock.close()


def a(name, last=1, ttl=300):
    return Record(name, Type.A, 1, ttl, bytes([192, 0, 2, last]))


def cname(name, target, ttl=300):
    return Record(name, Type.CNAME, 1, ttl, encode_name(target))


def soa(zone, minimum=60):
    data = encode_name("ns." + zone) + encode_name("h." + zone)
    return Record(zone, Type.SOA, 1, 3600, data + struct.pack("!5I", 1, 2, 3, 4, minimum))


def answering(*records, rcode=Rcode.NOERROR, authorities=(), tc=False) -> Reply:
    def reply(query):
        header = Header(id=query.header.id, qr=True, ra=True, rcode=rcode, tc=tc)
        return Message(header, query.questions, list(records), list(authorities))

    return reply


def authoritative(zone: Zone, delay: float = 0.0) -> Reply:
    """Answers like a real authoritative server for `zone`, using the real lookup code, and
    REFUSED for anything outside it. Delegations (NS records below the apex) are referrals."""

    def reply(query: Message) -> Message:
        time.sleep(delay)
        question = query.questions[0]
        header = Header(id=query.header.id, qr=True, aa=True)
        if not zone.contains(question.name):
            return Message(replace(header, aa=False, rcode=Rcode.REFUSED), query.questions)
        cut = zone.delegation(question.name)
        if cut is not None:
            ns, glue = cut
            return Message(replace(header, aa=False), query.questions, [], ns, glue)
        found = zone.lookup(question.name, question.type)
        return Message(
            replace(header, rcode=found.rcode), query.questions, found.answers, found.authorities
        )

    return reply


def serving(*replies: tuple[str, Reply]) -> Reply:
    """One server for several zones: each query goes to the deepest zone above its name."""

    def reply(query: Message) -> Message | None:
        name = query.questions[0].name.lower().rstrip(".")
        for origin, answer in sorted(replies, key=lambda r: -len(r[0])):
            if name == origin or name.endswith("." + origin):
                return answer(query)
        return replies[0][1](query)  # REFUSED, from a zone it isn't in

    return reply


def udp_round_trip(packet: bytes, port: int, size: int = 512, wait: float = 10.0) -> bytes:
    """Send `packet` to a server that is still starting until it answers. The wait is long
    because on Windows creating the server's socket alone has taken over 4 seconds."""
    deadline = time.monotonic() + wait
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(0.2)
        while time.monotonic() < deadline:
            client.sendto(packet, ("127.0.0.1", port))
            try:
                return client.recvfrom(size)[0]
            except (TimeoutError, ConnectionResetError):  # not listening yet
                continue
    raise AssertionError("no reply")


def free_port_for_udp_and_tcp() -> int:
    """A port free for both: the UDP probe's port may be taken for TCP."""
    for _ in range(20):
        with (
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp,
            socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp,
        ):
            udp.bind(("127.0.0.1", 0))
            port = udp.getsockname()[1]
            if os.name != "nt":  # as the server binds it
                tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                tcp.bind(("127.0.0.1", port))
            except OSError:
                continue
        return port
    raise RuntimeError("no port free for both")
