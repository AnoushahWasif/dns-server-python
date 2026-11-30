"""A fake upstream resolver and record makers shared by the tests."""

import socket
import struct
import threading
from collections.abc import Callable

from app.message import Header, Message, Rcode, Record, Type, encode_name

Reply = Callable[[Message], Message | None]


class FakeUpstream:
    """A resolver on a local port that answers with whatever `reply` builds."""

    def __init__(self, reply: Reply):
        self.reply = reply
        self.queries: list[Message] = []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.address = self.sock.getsockname()
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try:
                packet, client = self.sock.recvfrom(512)
            except OSError:
                return
            query = Message.parse(packet)
            self.queries.append(query)
            reply = self.reply(query)
            if reply is not None:
                self.sock.sendto(reply.to_bytes(), client)

    def close(self):
        self.sock.close()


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
