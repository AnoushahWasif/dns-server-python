"""Turn one query packet into one reply packet (or into silence)."""

import struct

from app.message import FormatError, Header, Message, Rcode

QUERY = 0  # the only opcode served; IQUERY, STATUS, NOTIFY and UPDATE get NOTIMP


def error_reply(query: Header, rcode: Rcode, message: Message | None = None) -> bytes:
    header = Header(id=query.id, qr=True, opcode=query.opcode, rd=query.rd, rcode=rcode)
    return Message(header, message.questions if message else []).to_bytes()


def handle(packet: bytes) -> bytes | None:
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
    return error_reply(header, Rcode.REFUSED, message)  # nothing to answer from yet
