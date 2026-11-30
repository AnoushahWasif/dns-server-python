"""A zone read from a master file (a strict subset of RFC 1035 section 5), and lookups in it.

Supported: $ORIGIN, $TTL, ; comments, @, relative and absolute names, a blank owner meaning
"same as the line above", TTL and class in either order, and the types A, AAAA, CNAME, NS,
PTR, MX, TXT and SOA. Not supported, and refused with the line number rather than misread:
parentheses across lines, $INCLUDE, $GENERATE, wildcards, other classes and types.
"""

import ipaddress
import shlex
import struct
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from app.message import Rcode, Record, Type, decode_name, encode_name

MAX_CHAIN = 8  # CNAMEs followed inside the zone before giving up


class ZoneError(ValueError):
    pass


def _absolute(name: str, origin: str) -> str:
    if name == "@":
        return origin
    if name.endswith("."):
        return name[:-1] or "."
    return f"{name}.{origin}" if origin != "." else name


def within(name: str, origin: str) -> bool:
    name, origin = name.lower(), origin.lower()
    return origin == "." or name == origin or name.endswith("." + origin)


def _rdata(rtype: Type, fields: list[str], origin: str) -> bytes:
    def need(count: int) -> None:
        if len(fields) != count:
            raise ZoneError(f"{rtype.name} takes {count} field(s), got {len(fields)}")

    def name(text: str) -> bytes:
        return encode_name(_absolute(text, origin))

    if rtype is Type.A:
        need(1)
        return ipaddress.IPv4Address(fields[0]).packed
    if rtype is Type.AAAA:
        need(1)
        return ipaddress.IPv6Address(fields[0]).packed
    if rtype in (Type.CNAME, Type.NS, Type.PTR):
        need(1)
        return name(fields[0])
    if rtype is Type.MX:
        need(2)
        return struct.pack("!H", int(fields[0])) + name(fields[1])
    if rtype is Type.TXT:
        if not fields:
            raise ZoneError("TXT needs at least one string")
        out = b""
        for text in fields:
            raw = text.encode("utf-8")
            if len(raw) > 255:
                raise ZoneError("a TXT string is at most 255 bytes; split it into several")
            out += bytes([len(raw)]) + raw
        return out
    if rtype is Type.SOA:
        need(7)
        numbers = struct.pack("!5I", *(int(f) for f in fields[2:]))
        return name(fields[0]) + name(fields[1]) + numbers
    raise ZoneError(f"type {rtype.name} isn't supported")


@dataclass
class Answer:
    rcode: Rcode
    answers: list[Record] = field(default_factory=list)
    authorities: list[Record] = field(default_factory=list)


@dataclass
class Zone:
    origin: str
    records: dict[tuple[str, int], list[Record]] = field(default_factory=lambda: defaultdict(list))
    names: set[str] = field(default_factory=set)  # every name that exists, ancestors included

    def add(self, record: Record) -> None:
        key = (record.name.lower(), record.type)
        if record not in self.records[key]:
            self.records[key].append(record)
        name = record.name.lower()
        while within(name, self.origin):  # empty non-terminals exist too (RFC 4592)
            self.names.add(name)
            if name == self.origin.lower() or "." not in name:
                break
            name = name.split(".", 1)[1]

    @property
    def soa(self) -> Record | None:
        found = self.records.get((self.origin.lower(), Type.SOA))
        return found[0] if found else None

    def contains(self, name: str) -> bool:
        return within(name, self.origin)

    def delegation(self, name: str) -> tuple[list[Record], list[Record]] | None:
        """If `name` is at or below a zone cut (NS records below our apex), the NS records and
        their glue: the name belongs to another zone and the answer is a referral there."""
        labels = name.lower().rstrip(".").split(".")
        origin = self.origin.lower()
        # From just below the apex down to the name itself: the highest cut wins.
        for i in range(len(labels) - 1, -1, -1):
            cut = ".".join(labels[i:])
            if cut == origin or not within(cut, origin):
                continue
            ns = self.records.get((cut, Type.NS))
            if ns:
                targets = {decode_name(r.data, 0)[0].lower() for r in ns}
                glue = [
                    r
                    for t in sorted(targets)
                    for rtype in (Type.A, Type.AAAA)
                    for r in self.records.get((t, rtype), [])
                ]
                return list(ns), glue
        return None

    def lookup(self, qname: str, qtype: int) -> Answer:
        """The authoritative answer for a name inside this zone."""
        answers: list[Record] = []
        name, owner, seen = qname.lower(), qname, set()
        while True:
            found = self.records.get((name, qtype))
            if found:
                answers += [Record(owner, r.type, r.cls, r.ttl, r.data) for r in found]
                return Answer(Rcode.NOERROR, answers)
            cname = self.records.get((name, Type.CNAME))
            if not cname or qtype == Type.CNAME:
                break
            if name in seen or len(seen) >= MAX_CHAIN:
                return Answer(Rcode.SERVFAIL)  # a CNAME loop or a chain too long to trust
            seen.add(name)
            record = cname[0]
            answers.append(Record(owner, record.type, record.cls, record.ttl, record.data))
            owner = target = decode_name(record.data, 0)[0]
            name = target.lower()
            if not self.contains(name):
                return Answer(Rcode.NOERROR, answers)  # the rest is someone else's to answer
        negative = []
        if soa := self.soa:
            # RFC 2308: a "no such name" is cached for the smaller of the SOA's own TTL and
            # its MINIMUM field (the last four bytes).
            (minimum,) = struct.unpack_from("!I", soa.data, len(soa.data) - 4)
            negative = [Record(soa.name, soa.type, soa.cls, min(soa.ttl, minimum), soa.data)]
        rcode = Rcode.NOERROR if name in self.names else Rcode.NXDOMAIN
        return Answer(rcode, answers, negative)


def _split(line: str) -> list[str]:
    lexer = shlex.shlex(line, posix=True)
    lexer.commenters = ";"
    lexer.whitespace_split = True
    return list(lexer)


def parse(text: str, origin: str = ".") -> Zone:
    origin = _absolute(origin, ".")
    default_ttl: int | None = None
    zone_origin: str | None = None  # fixed by the first record
    records: list[Record] = []
    owner: str | None = None
    for number, line in enumerate(text.splitlines(), 1):
        try:
            fields = _split(line)
            if not fields:
                continue
            if fields[0] == "$ORIGIN":
                origin = _absolute(fields[1], ".")
                continue
            if fields[0] == "$TTL":
                default_ttl = int(fields[1])
                continue
            if fields[0].startswith("$"):
                raise ZoneError(f"{fields[0]} isn't supported")
            if "(" in fields or ")" in fields:
                raise ZoneError("records spread over lines with ( ) aren't supported")
            if line[0] in " 	":
                if owner is None:
                    raise ZoneError("no owner name, and no line above to take it from")
            else:
                owner = _absolute(fields.pop(0), origin)
            if "*" in owner.split("."):
                raise ZoneError("wildcards aren't supported")
            zone_origin = zone_origin or origin
            if not within(owner, zone_origin):
                raise ZoneError(f"{owner} is outside the zone {zone_origin}")
            ttl = default_ttl
            while fields and (fields[0].isdigit() or fields[0].upper() == "IN"):
                token = fields.pop(0)
                if token.isdigit():
                    ttl = int(token)
            if not fields:
                raise ZoneError("no type")
            if fields[0].upper() in ("CH", "HS", "CS"):
                raise ZoneError("only class IN is supported")
            try:
                rtype = Type[fields.pop(0).upper()]
            except KeyError:
                raise ZoneError("unknown or unsupported type") from None
            if ttl is None:
                raise ZoneError("no TTL, and no $TTL above")
            record = Record(owner, rtype, 1, ttl, _rdata(rtype, fields, origin))
            record.to_bytes()  # checks the TTL and the name now, not when a client asks
        except (ValueError, IndexError, struct.error) as error:  # FormatError is a ValueError
            raise ZoneError(f"line {number}: {error}") from None
        records.append(record)
    if zone_origin is None:
        raise ZoneError("the zone has no records")
    zone = Zone(zone_origin)
    for record in records:
        zone.add(record)
    _check(zone)
    return zone


def _check(zone: Zone) -> None:
    owners = defaultdict(set)
    for name, rtype in zone.records:
        owners[name].add(rtype)
    for name, types in owners.items():
        if Type.CNAME in types and len(types) > 1:
            raise ZoneError(f"{name} has a CNAME and other records; a CNAME must be alone")
        if len(zone.records.get((name, Type.CNAME), [])) > 1:
            raise ZoneError(f"{name} has more than one CNAME")
    soas = [name for name, rtype in zone.records if rtype == Type.SOA]
    if soas and soas != [zone.origin.lower()]:
        raise ZoneError("the only SOA allowed is at the zone's origin")


def load(path: Path, origin: str = ".") -> Zone:
    return parse(path.read_text(encoding="utf-8"), origin)
