"""The DNS wire format (RFC 1035 section 4): parse a packet into a Message and build it back.

Every way a packet can be malformed ends in FormatError, so the server can answer FORMERR
instead of crashing. Names are str without the trailing dot ("example.com"); the root is ".".
"""

import struct
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from enum import IntEnum

MAX_LABEL = 63
MAX_NAME = 255  # bytes on the wire, length octets and the final zero included


class FormatError(ValueError):
    """The packet isn't valid DNS."""


class Type(IntEnum):
    A = 1
    NS = 2
    CNAME = 5
    SOA = 6
    PTR = 12
    MX = 15
    TXT = 16
    AAAA = 28
    OPT = 41  # EDNS(0) pseudo-record, only ever in the additional section
    ANY = 255


class Class(IntEnum):
    IN = 1


class Rcode(IntEnum):
    NOERROR = 0
    FORMERR = 1
    SERVFAIL = 2
    NXDOMAIN = 3
    NOTIMP = 4
    REFUSED = 5
    BADVERS = 16  # EDNS only: 12 bits, the top 8 travel in the OPT record


@dataclass(frozen=True)
class Header:
    id: int
    qr: bool = False  # False for a query, True for a response
    opcode: int = 0
    aa: bool = False  # authoritative answer
    tc: bool = False  # truncated
    rd: bool = False  # recursion desired
    ra: bool = False  # recursion available
    z: int = 0
    rcode: int = 0
    qdcount: int = 0
    ancount: int = 0
    nscount: int = 0
    arcount: int = 0

    SIZE = 12

    def to_bytes(self) -> bytes:
        # A field too big for its bits would spill into its neighbour (opcode 16 sets AA).
        for name, bits in (("opcode", 4), ("z", 3), ("rcode", 4)):
            if not 0 <= getattr(self, name) < 1 << bits:
                raise FormatError(f"{name} doesn't fit in {bits} bits")
        for name in ("id", "qdcount", "ancount", "nscount", "arcount"):
            if not 0 <= getattr(self, name) <= 0xFFFF:
                raise FormatError(f"{name} doesn't fit in 16 bits")
        flags = (
            self.qr << 15
            | self.opcode << 11
            | self.aa << 10
            | self.tc << 9
            | self.rd << 8
            | self.ra << 7
            | self.z << 4
            | self.rcode
        )
        return struct.pack(
            "!6H", self.id, flags, self.qdcount, self.ancount, self.nscount, self.arcount
        )

    @classmethod
    def parse(cls, data: bytes) -> "Header":
        if len(data) < cls.SIZE:
            raise FormatError(f"a header is {cls.SIZE} bytes, got {len(data)}")
        id_, flags, qd, an, ns, ar = struct.unpack_from("!6H", data)
        return cls(
            id=id_,
            qr=bool(flags >> 15 & 1),
            opcode=flags >> 11 & 0xF,
            aa=bool(flags >> 10 & 1),
            tc=bool(flags >> 9 & 1),
            rd=bool(flags >> 8 & 1),
            ra=bool(flags >> 7 & 1),
            z=flags >> 4 & 0x7,
            rcode=flags & 0xF,
            qdcount=qd,
            ancount=an,
            nscount=ns,
            arcount=ar,
        )


def encode_name(name: str) -> bytes:
    if name in (".", ""):
        return b"\x00"
    out = bytearray()
    for label in name.rstrip(".").split("."):
        try:
            raw = label.encode("ascii")
        except UnicodeEncodeError:
            raise FormatError(f"non-ASCII label {label!r} (use the xn-- form)") from None
        if not 1 <= len(raw) <= MAX_LABEL:
            raise FormatError(f"a label is 1 to {MAX_LABEL} bytes, got {len(raw)}")
        out += bytes([len(raw)]) + raw
    out += b"\x00"
    if len(out) > MAX_NAME:
        raise FormatError(f"a name is at most {MAX_NAME} bytes, got {len(out)}")
    return bytes(out)


def decode_name(data: bytes, offset: int) -> tuple[str, int]:
    """Read a possibly compressed name at `offset`. Returns the name and the offset just after
    it in the original position (after the first pointer, if there was one)."""
    labels: list[str] = []
    wire_length = 1  # the final zero
    pos = offset
    segment_start = offset  # where the current run of labels began
    after: int | None = None
    while True:
        if pos >= len(data):
            raise FormatError("name runs past the end of the packet")
        length = data[pos]
        kind = length & 0xC0
        if kind == 0xC0:
            if pos + 1 >= len(data):
                raise FormatError("compression pointer cut off")
            target = (length & 0x3F) << 8 | data[pos + 1]
            # Every jump must land before the current run of labels started, so each jump goes
            # strictly lower and the walk ends: no loops, whatever the packet says.
            if target >= segment_start:
                raise FormatError(f"compression pointer at {pos} doesn't point backwards")
            if after is None:
                after = pos + 2
            pos = segment_start = target
            continue
        if kind:
            raise FormatError(f"unsupported label type {kind:#x} at {pos}")
        if length == 0:
            return ".".join(labels) or ".", pos + 1 if after is None else after
        end = pos + 1 + length
        if end > len(data):
            raise FormatError("label runs past the end of the packet")
        wire_length += 1 + length
        if wire_length > MAX_NAME:
            raise FormatError(f"name longer than {MAX_NAME} bytes")
        raw = data[pos + 1 : end]
        if not raw.isascii() or b"." in raw:
            raise FormatError(f"label at {pos} isn't plain ASCII")
        labels.append(raw.decode("ascii"))
        pos = end


class NameCompressor:
    """Writes names for one message, replacing any suffix already written with a pointer to it.

    Keyed on the exact case: resolvers randomise the case of their queries (0x20 encoding) and
    may check it comes back unchanged, so a name is only ever pointed at a same-case copy."""

    def __init__(self) -> None:
        self.offsets: dict[str, int] = {}

    def encode(self, name: str, at: int) -> bytes:
        """`name` as it should be written at offset `at` in the message."""
        full = encode_name(name)  # checks the lengths, and the uncompressed form is the fallback
        if full == b"\x00":
            return full
        labels = name.rstrip(".").split(".")
        out = bytearray()
        for i in range(len(labels)):
            suffix = ".".join(labels[i:])
            if suffix in self.offsets:
                return bytes(out) + struct.pack("!H", 0xC000 | self.offsets[suffix])
            if at + len(out) < 0x4000:  # a pointer only has 14 bits
                self.offsets[suffix] = at + len(out)
            out += bytes([len(labels[i])]) + labels[i].encode("ascii")
        return bytes(out) + b"\x00"


@dataclass(frozen=True)
class Question:
    name: str
    type: int = Type.A
    cls: int = Class.IN

    def to_bytes(self, names: NameCompressor | None = None, at: int = 0) -> bytes:
        name = names.encode(self.name, at) if names else encode_name(self.name)
        return name + struct.pack("!2H", self.type, self.cls)

    @classmethod
    def parse(cls, data: bytes, offset: int) -> tuple["Question", int]:
        name, offset = decode_name(data, offset)
        if offset + 4 > len(data):
            raise FormatError("question cut off after its name")
        qtype, qclass = struct.unpack_from("!2H", data, offset)
        return cls(name, qtype, qclass), offset + 4


@dataclass(frozen=True)
class Record:
    name: str
    type: int
    cls: int
    ttl: int
    data: bytes  # RDATA as it was on the wire

    def to_bytes(self, names: NameCompressor | None = None, at: int = 0) -> bytes:
        if len(self.data) > 0xFFFF:
            raise FormatError("RDATA longer than 65535 bytes")
        if not 0 <= self.ttl <= 0x7FFFFFFF:  # RFC 2181: the top bit is never set
            raise FormatError(f"TTL {self.ttl} out of range")
        if not (0 <= self.type <= 0xFFFF and 0 <= self.cls <= 0xFFFF):
            raise FormatError("type or class doesn't fit in 16 bits")
        fixed = struct.pack("!2HIH", self.type, self.cls, self.ttl, len(self.data))
        name = names.encode(self.name, at) if names else encode_name(self.name)
        return name + fixed + self.data

    @classmethod
    def parse(cls, data: bytes, offset: int) -> tuple["Record", int]:
        name, offset = decode_name(data, offset)
        if offset + 10 > len(data):
            raise FormatError("record cut off after its name")
        rtype, rclass, ttl, rdlength = struct.unpack_from("!2HIH", data, offset)
        offset += 10
        end = offset + rdlength
        if end > len(data):
            raise FormatError("RDATA runs past the end of the packet")
        return cls(name, rtype, rclass, ttl, _expand_rdata(rtype, data, offset, end)), end


NAME = "name"
# The RDATA layouts that contain names: a name, or a number of fixed bytes.
RDATA_SHAPES: dict[int, tuple[str | int, ...]] = {
    Type.CNAME: (NAME,),
    Type.NS: (NAME,),
    Type.PTR: (NAME,),
    Type.MX: (2, NAME),  # preference, exchange
    Type.SOA: (NAME, NAME, 20),  # primary, mailbox, then serial and four timers
}


def _expand_rdata(
    rtype: int, data: bytes, start: int, end: int, rename: Callable[[str], str] = str
) -> bytes:
    """RDATA with any compressed names written out in full (each passed through `rename`), so a
    Record no longer needs the packet it came from. Types not listed here never carry
    compressed names (RFC 3597)."""
    if rtype not in RDATA_SHAPES:
        return data[start:end]
    out, pos = bytearray(), start
    for part in RDATA_SHAPES[rtype]:
        if part == NAME:
            name, pos = decode_name(data, pos)
            out += encode_name(rename(name))
        else:  # that many fixed bytes
            out += data[pos : pos + part]
            pos += part
        if pos > end:
            raise FormatError(f"{Type(rtype).name} data runs past its length")
    if pos != end:
        raise FormatError(f"{Type(rtype).name} data doesn't fill its length")
    return bytes(out)


def rename_record(record: Record, rename: Callable[[str], str]) -> Record:
    """The record with `rename` applied to its owner and to any names inside its RDATA."""
    data = _expand_rdata(record.type, record.data, 0, len(record.data), rename)
    return replace(record, name=rename(record.name), data=data)


@dataclass(frozen=True)
class Message:
    header: Header
    questions: list[Question] = field(default_factory=list)
    answers: list[Record] = field(default_factory=list)
    authorities: list[Record] = field(default_factory=list)
    additionals: list[Record] = field(default_factory=list)

    def to_bytes(self) -> bytes:
        """Counts in the header are taken from the lists, whatever the header says."""
        header = replace(
            self.header,
            qdcount=len(self.questions),
            ancount=len(self.answers),
            nscount=len(self.authorities),
            arcount=len(self.additionals),
        )
        out = bytearray(header.to_bytes())
        names = NameCompressor()
        for part in (*self.questions, *self.answers, *self.authorities, *self.additionals):
            out += part.to_bytes(names, len(out))
        return bytes(out)

    @classmethod
    def parse(cls, data: bytes) -> "Message":
        header = Header.parse(data)
        offset = Header.SIZE
        questions = []
        for _ in range(header.qdcount):
            question, offset = Question.parse(data, offset)
            questions.append(question)
        sections: list[list[Record]] = []
        for count in (header.ancount, header.nscount, header.arcount):
            records = []
            for _ in range(count):
                record, offset = Record.parse(data, offset)
                records.append(record)
            sections.append(records)
        return cls(header, questions, *sections)


EDNS_PAYLOAD = 1232  # DNS flag day 2020: big enough for most replies, small enough not to fragment


@dataclass(frozen=True)
class Edns:
    """What a query's OPT record says (RFC 6891 section 6.1)."""

    payload: int  # the largest UDP reply the client can take
    version: int


def find_edns(message: Message) -> Edns | None:
    """The message's EDNS settings, or None if it has no OPT record."""
    if any(r.type == Type.OPT for r in (*message.answers, *message.authorities)):
        raise FormatError("an OPT record outside the additional section")
    opts = [r for r in message.additionals if r.type == Type.OPT]
    if not opts:
        return None
    if len(opts) > 1:
        raise FormatError("more than one OPT record")
    (opt,) = opts
    if opt.name != ".":
        raise FormatError("an OPT record not owned by the root")
    # CLASS holds the payload size; TTL holds extended rcode, version, then the DO bit and Z.
    return Edns(payload=opt.cls, version=opt.ttl >> 16 & 0xFF)


def opt_record(rcode: int = 0, payload: int = EDNS_PAYLOAD, options: bytes = b"") -> Record:
    """Our own OPT record for a reply. Only rcode's top 8 bits go here; the header keeps the
    low 4. Version 0, DO clear (no DNSSEC)."""
    return Record(".", Type.OPT, payload, (rcode >> 4) << 24, options)


EDE = 15  # the option code for Extended DNS Errors (RFC 8914)
EDE_BLOCKED = 15  # info code: blocked by the operator's own policy
MAX_EDE_TEXT = 200  # bytes; keeps a block reply well under 512


def ede_option(info_code: int, text: str = "") -> bytes:
    """An Extended DNS Error option: a code a machine can act on, and text for a person."""
    extra = text.encode("utf-8")[:MAX_EDE_TEXT].decode("utf-8", "ignore").encode("utf-8")
    data = struct.pack("!H", info_code) + extra
    return struct.pack("!2H", EDE, len(data)) + data


def edns_options(opt: Record) -> list[tuple[int, bytes]]:
    """The (code, data) options in an OPT record's RDATA."""
    options = []
    data, pos = opt.data, 0
    while pos < len(data):
        if pos + 4 > len(data):
            raise FormatError("an EDNS option cut off in its header")
        code, length = struct.unpack_from("!2H", data, pos)
        pos += 4
        if pos + length > len(data):
            raise FormatError("an EDNS option runs past the end of the record")
        options.append((code, data[pos : pos + length]))
        pos += length
    return options
