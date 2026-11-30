"""Turn one query packet into one reply packet (or into silence)."""

import ipaddress
import struct
from dataclasses import replace
from typing import Protocol

from app.message import Class, FormatError, Header, Message, Question, Rcode, Record, Type
from app.zone import Answer, Zone


class Recursor(Protocol):
    """Anything that answers questions outside our zone: the forwarder or the resolver."""

    def resolve(self, question: Question) -> Answer: ...


QUERY = 0  # the only opcode served; IQUERY, STATUS, NOTIFY and UPDATE get NOTIMP
UDP_LIMIT = 512  # without EDNS(0), a UDP reply may not be longer (RFC 1035 4.2.1)
TCP_LIMIT = 0xFFFF  # the two-byte length prefix
LOOPBACK = (ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("::1/128"))

Networks = tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]


def allowed(client: str, networks: Networks) -> bool:
    try:
        address = ipaddress.ip_address(client)
    except ValueError:
        return False
    return any(address in network for network in networks)


def as_asked(question: Question, records: list[Record]) -> list[Record]:
    """Records for the name asked carry the client's spelling (a cached copy may have come
    from a query with different case, and 0x20-checking resolvers compare it)."""
    asked = question.name.lower()
    return [replace(r, name=question.name) if r.name.lower() == asked else r for r in records]


def error_reply(
    query: Header, rcode: Rcode, message: Message | None = None, ra: bool = False
) -> bytes:
    header = Header(id=query.id, qr=True, opcode=query.opcode, rd=query.rd, ra=ra, rcode=rcode)
    return Message(header, message.questions if message else []).to_bytes()


def fit(reply: Message, limit: int = UDP_LIMIT) -> bytes:
    """The reply, or if it's too long, just the question with TC set, which tells a UDP client
    to ask again over TCP. Never a partial answer: a resolver might cache it."""
    data = reply.to_bytes()
    if len(data) <= limit:
        return data
    return Message(replace(reply.header, tc=True), reply.questions).to_bytes()


def truncated_reply(packet: bytes) -> bytes | None:
    """An empty reply with TC set, for a client over its rate limit: a real client retries
    over TCP, a spoofed victim gets one small packet. None if the packet isn't a query."""
    try:
        query = Message.parse(packet)
    except FormatError:
        return None
    if query.header.qr:
        return None
    h = query.header
    return Message(
        Header(id=h.id, qr=True, opcode=h.opcode, tc=True, rd=h.rd), query.questions
    ).to_bytes()


def handle(
    packet: bytes,
    zone: Zone | None = None,
    forwarder: Recursor | None = None,
    client: str = "127.0.0.1",
    allow: Networks = LOOPBACK,
    limit: int = UDP_LIMIT,
) -> bytes | None:
    """The reply to send, or None to send nothing. Names in the zone are answered for anyone;
    everything else is forwarded only for clients in `allow`, since an open resolver is a
    tool for amplification attacks on third parties."""
    if len(packet) < 2:
        return None  # not even an ID to answer to
    try:
        header = Header.parse(packet)
    except FormatError:
        (query_id,) = struct.unpack_from("!H", packet)
        return error_reply(Header(id=query_id), Rcode.FORMERR)
    if header.qr:
        return None  # a reply, not a query: answering it could start a loop between servers
    try:
        message = Message.parse(packet)
    except FormatError:
        return error_reply(header, Rcode.FORMERR)
    if header.opcode != QUERY:
        return error_reply(header, Rcode.NOTIMP, message)
    if len(message.questions) != 1:
        return error_reply(header, Rcode.FORMERR)  # in practice nobody sends more than one
    (question,) = message.questions
    recursion = forwarder is not None and allowed(client, allow)
    if question.type == Type.ANY:
        # RFC 8482 lets servers decline ANY; a tiny query with a huge reply is the classic
        # amplification attack.
        return error_reply(header, Rcode.NOTIMP, message, recursion)
    if question.cls != Class.IN:
        return error_reply(header, Rcode.REFUSED, message, recursion)
    reply_header = Header(id=header.id, qr=True, rd=header.rd, ra=recursion, opcode=header.opcode)
    if zone is not None and zone.contains(question.name):
        cut = zone.delegation(question.name)
        if cut is not None:  # handed to a child zone: a referral, not an answer
            ns, glue = cut
            return fit(Message(reply_header, message.questions, [], ns, glue), limit)
        found = zone.lookup(question.name, question.type)
        reply_header = replace(reply_header, aa=True, rcode=found.rcode)
        answers = found.answers
    elif recursion and header.rd:
        found = forwarder.resolve(question)
        reply_header = replace(reply_header, rcode=found.rcode)
        answers = as_asked(question, found.answers)
    else:
        return error_reply(header, Rcode.REFUSED, message, recursion)
    return fit(Message(reply_header, message.questions, answers, found.authorities), limit)
