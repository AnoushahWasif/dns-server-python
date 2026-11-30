"""Turn one query packet into one reply packet (or into silence)."""

import struct
from dataclasses import replace

from app.message import Class, FormatError, Header, Message, Rcode, Type
from app.zone import Zone

QUERY = 0  # the only opcode served; IQUERY, STATUS, NOTIFY and UPDATE get NOTIMP
UDP_LIMIT = 512  # without EDNS(0), a UDP reply may not be longer (RFC 1035 4.2.1)


def error_reply(query: Header, rcode: Rcode, message: Message | None = None) -> bytes:
    header = Header(id=query.id, qr=True, opcode=query.opcode, rd=query.rd, rcode=rcode)
    return Message(header, message.questions if message else []).to_bytes()


def fit_udp(reply: Message) -> bytes:
    """The reply, or if it's too long for UDP, just the question with TC set, which tells the
    client to ask again over TCP. Never a partial answer: a resolver might cache it."""
    data = reply.to_bytes()
    if len(data) <= UDP_LIMIT:
        return data
    return Message(replace(reply.header, tc=True), reply.questions).to_bytes()


def handle(packet: bytes, zone: Zone | None = None) -> bytes | None:
    """The reply to send, or None to send nothing."""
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
    if question.type == Type.ANY:
        # RFC 8482 lets servers decline ANY; a tiny query with a huge reply is the classic
        # amplification attack.
        return error_reply(header, Rcode.NOTIMP, message)
    if question.cls != Class.IN or zone is None or not zone.contains(question.name):
        return error_reply(header, Rcode.REFUSED, message)  # not ours, and no recursion yet
    found = zone.lookup(question.name, question.type)
    reply_header = Header(
        id=header.id, qr=True, aa=True, rd=header.rd, rcode=found.rcode, opcode=header.opcode
    )
    return fit_udp(Message(reply_header, message.questions, found.answers, found.authorities))
