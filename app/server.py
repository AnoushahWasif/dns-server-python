"""Turn one query packet into one reply packet (or into silence)."""

import ipaddress
import struct
from dataclasses import dataclass, replace
from typing import Protocol

from app.message import (
    EDE_BLOCKED,
    EDNS_PAYLOAD,
    Class,
    Edns,
    FormatError,
    Header,
    Message,
    Question,
    Rcode,
    Record,
    Type,
    decode_name,
    ede_option,
    find_edns,
    opt_record,
)
from app.policy import Block, Rules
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


# Addresses a normal router never lets in from the internet. Not ipaddress's is_private,
# which also counts the documentation ranges (203.0.113.0/24 and friends).
LAN = tuple(
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    )
)


def own_device(client: str, networks: Networks) -> bool:
    """A device on the owner's network: allowed, and on a LAN address. Rate limiting is for
    spoofed floods from outside, and a router doesn't let a LAN source in from the internet;
    an allowed public range (even 0.0.0.0/0) stays limited."""
    try:
        address = ipaddress.ip_address(client)
    except ValueError:
        return False
    return allowed(client, LAN) and any(address in network for network in networks)


def as_asked(question: Question, records: list[Record]) -> list[Record]:
    """Records for the name asked carry the client's spelling (a cached copy may have come
    from a query with different case, and 0x20-checking resolvers compare it)."""
    asked = question.name.lower()
    return [replace(r, name=question.name) if r.name.lower() == asked else r for r in records]


def error_reply(
    query: Header,
    rcode: Rcode,
    message: Message | None = None,
    ra: bool = False,
    opt: list[Record] | None = None,
) -> bytes:
    header = Header(
        id=query.id, qr=True, opcode=query.opcode, rd=query.rd, ra=ra, rcode=rcode & 0xF
    )
    return Message(header, message.questions if message else [], [], [], opt or []).to_bytes()


def fit(reply: Message, limit: int = UDP_LIMIT, opt: list[Record] | None = None) -> bytes:
    """The reply, or if it's too long, just the question with TC set, which tells a UDP client
    to ask again over TCP. Never a partial answer: a resolver might cache it. `opt` (our OPT
    record, for an EDNS query) is kept in both, as RFC 6891 asks."""
    opt = opt or []
    data = replace(reply, additionals=[*reply.additionals, *opt]).to_bytes()
    if len(data) <= limit:
        return data
    return Message(replace(reply.header, tc=True), reply.questions, [], [], opt).to_bytes()


def udp_limit(edns: Edns | None) -> int:
    """How big a UDP reply may be: what the client says it takes, between 512 and our cap.
    The cap keeps replies under common path MTUs, so they aren't fragmented."""
    if edns is None:
        return UDP_LIMIT
    return max(UDP_LIMIT, min(edns.payload, EDNS_PAYLOAD))


def truncated_reply(packet: bytes) -> bytes | None:
    """An empty reply with TC set, for a client over its rate limit: a real client retries
    over TCP, a spoofed victim gets one small packet. None if the packet isn't a query."""
    try:
        query = Message.parse(packet)
    except FormatError:
        return None
    if query.header.qr:
        return None
    try:
        opt = [opt_record()] if find_edns(query) else []
    except FormatError:
        opt = []
    h = query.header
    return Message(
        Header(id=h.id, qr=True, opcode=h.opcode, tc=True, rd=h.rd), query.questions, [], [], opt
    ).to_bytes()


def cname_block(policy: Rules, question: Question, answers: list[Record]) -> Block | None:
    """A block for a CNAME target in the answer: a tracker or a malware host can hide behind
    an innocent name that points at it. Not if the owner allowed the name asked."""
    targets = [decode_name(r.data, 0)[0] for r in answers if r.type == Type.CNAME]
    if not targets or policy.allows(question.name):
        return None
    for target in targets:
        if (block := policy.check(target)) is not None:
            return block
    return None


def blocked_reply(
    query: Message, ra: bool, block: Block, edns: bool, limit: int = UDP_LIMIT
) -> bytes:
    """NXDOMAIN, and for a client that speaks EDNS an Extended DNS Error saying why. No SOA,
    so resolvers don't cache the "doesn't exist": an allow takes effect on the next query."""
    h = query.header
    header = Header(id=h.id, qr=True, opcode=h.opcode, rd=h.rd, ra=ra, rcode=Rcode.NXDOMAIN)
    opt = [opt_record(options=ede_option(EDE_BLOCKED, str(block)))] if edns else []
    return fit(Message(header, query.questions, [], []), limit, opt)


@dataclass(frozen=True)
class Outcome:
    reply: bytes | None
    block: Block | None = None  # for the query log: a client without EDNS never sees the reason


def handle(*args, **kwargs) -> bytes | None:
    """The reply to send, or None to send nothing. See decide() for the arguments."""
    return decide(*args, **kwargs).reply


def decide(
    packet: bytes,
    zone: Zone | None = None,
    forwarder: Recursor | None = None,
    client: str = "127.0.0.1",
    allow: Networks = LOOPBACK,
    limit: int = UDP_LIMIT,
    policy: Rules | None = None,
) -> Outcome:
    """The reply to send (None: send nothing), and the block if the policy made one.

    Names in the zone are answered for anyone; everything else is forwarded only for clients
    in `allow`, since an open resolver is a tool for amplification attacks on third parties.
    `limit` is the transport's own limit: UDP_LIMIT means UDP, where an EDNS query may raise
    it. A name the `policy` blocks gets NXDOMAIN, zone names included, but only where we'd
    otherwise answer: anyone else still gets REFUSED and learns nothing about the lists."""
    if len(packet) < 2:
        return Outcome(None)  # not even an ID to answer to
    try:
        header = Header.parse(packet)
    except FormatError:
        (query_id,) = struct.unpack_from("!H", packet)
        return Outcome(error_reply(Header(id=query_id), Rcode.FORMERR))
    if header.qr:
        # a reply, not a query: answering it could start a loop between servers
        return Outcome(None)
    try:
        message = Message.parse(packet)
    except FormatError:
        return Outcome(error_reply(header, Rcode.FORMERR))
    try:
        edns = find_edns(message)
    except FormatError:
        return Outcome(error_reply(header, Rcode.FORMERR))
    opt = [opt_record()] if edns else []
    if edns and edns.version != 0:  # we only speak EDNS version 0
        return Outcome(error_reply(header, Rcode.BADVERS, message, opt=[opt_record(Rcode.BADVERS)]))
    if limit == UDP_LIMIT:
        limit = udp_limit(edns)
    if header.opcode != QUERY:
        return Outcome(error_reply(header, Rcode.NOTIMP, message, opt=opt))
    if len(message.questions) != 1:
        # in practice nobody sends more than one
        return Outcome(error_reply(header, Rcode.FORMERR, opt=opt))
    (question,) = message.questions
    recursion = forwarder is not None and allowed(client, allow)
    if question.type == Type.ANY:
        # RFC 8482 lets servers decline ANY; a tiny query with a huge reply is the classic
        # amplification attack.
        return Outcome(error_reply(header, Rcode.NOTIMP, message, recursion, opt))
    if question.cls != Class.IN:
        return Outcome(error_reply(header, Rcode.REFUSED, message, recursion, opt))
    in_zone = zone is not None and zone.contains(question.name)
    if policy is not None and (in_zone or (recursion and header.rd)):
        block = policy.check(question.name)
        if block is not None:
            return Outcome(blocked_reply(message, recursion, block, edns is not None, limit), block)
    reply_header = Header(id=header.id, qr=True, rd=header.rd, ra=recursion, opcode=header.opcode)
    if in_zone:
        cut = zone.delegation(question.name)
        if cut is not None:  # handed to a child zone: a referral, not an answer
            ns, glue = cut
            return Outcome(fit(Message(reply_header, message.questions, [], ns, glue), limit, opt))
        found = zone.lookup(question.name, question.type)
        reply_header = replace(reply_header, aa=True, rcode=found.rcode)
        answers = found.answers
    elif recursion and header.rd:
        found = forwarder.resolve(question)
        reply_header = replace(reply_header, rcode=found.rcode)
        answers = as_asked(question, found.answers)
    else:
        return Outcome(error_reply(header, Rcode.REFUSED, message, recursion, opt))
    if policy is not None and (block := cname_block(policy, question, answers)) is not None:
        return Outcome(blocked_reply(message, recursion, block, edns is not None, limit), block)
    reply = Message(reply_header, message.questions, answers, found.authorities)
    return Outcome(fit(reply, limit, opt))
