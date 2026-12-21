"""Ask a DNS server one question and print the reply, like a very small dig.

uv run python -m app.query docs.example.test A --port 2053
"""

import argparse
import ipaddress
import secrets
import socket
import struct
import sys
import time
from dataclasses import replace

from app.message import (
    EDE,
    FormatError,
    Header,
    Message,
    Question,
    Rcode,
    Record,
    Type,
    decode_name,
    edns_options,
    opt_record,
    rename_record,
)
from app.tcp import frame, read_message


def mixed_case(name: str) -> str:
    """0x20 encoding: each letter upper or lower at random. Servers echo the question byte for
    byte, so a forged reply has to guess this too, about one more bit per letter on top of
    the 16-bit ID."""
    return "".join(c.upper() if secrets.randbits(1) else c.lower() for c in name)


def family_of(server: str) -> socket.AddressFamily:
    return socket.AF_INET6 if ":" in server else socket.AF_INET


def random_port_socket(
    family: socket.AddressFamily = socket.AF_INET, attempts: int = 10
) -> socket.socket:
    """A UDP socket on a source port picked with `secrets`, not left to the OS: the port is
    the other secret (16 bits) an off-path attacker has to guess.

    Bound on all interfaces because the route to the server decides which one is used. It's
    a client socket, connected to one server straight after, so nothing else can reach it."""
    anywhere = "::" if family == socket.AF_INET6 else "0.0.0.0"  # noqa: S104
    for _ in range(attempts):
        # nosemgrep: python.lang.security.audit.network.bind.avoid-bind-to-all-interfaces
        sock = socket.socket(family, socket.SOCK_DGRAM)
        try:
            sock.bind((anywhere, 1024 + secrets.randbelow(65536 - 1024)))
            return sock
        except OSError:  # in use: try another
            sock.close()
    # nosemgrep: python.lang.security.audit.network.bind.avoid-bind-to-all-interfaces
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.bind((anywhere, 0))  # the OS's choice, rather than failing outright
    return sock


def ask(
    name: str,
    qtype: int,
    server: str,
    port: int = 53,
    timeout: float = 2.0,
    recursion: bool = True,
    randomise_case: bool = False,
    tcp: bool = False,
    edns: bool = False,
) -> Message:
    """Send one query and wait for its reply. Anything that isn't the reply to this exact
    query (another ID, another question, not a reply, not DNS) is ignored, not trusted.
    With `randomise_case`, the name goes out in 0x20 mixed case and the reply has to echo it;
    records for that name come back in the caller's spelling. Over TCP the reply is never
    truncated, and a reply that doesn't match is an error (the connection is to one server).
    With `edns`, the query carries an OPT record saying we take UDP replies up to 1232 bytes."""
    sent = mixed_case(name) if randomise_case else name
    header = Header(id=secrets.randbelow(1 << 16), rd=recursion)
    opt = [opt_record()] if edns else []
    query = Message(header, [Question(sent, qtype)], additionals=opt)
    if tcp:
        with socket.create_connection((server, port), timeout=timeout) as conn:
            conn.sendall(frame(query.to_bytes()))
            data = read_message(conn, timeout)
        if data is None:
            raise ConnectionError(f"{server}:{port} closed the connection without replying")
        reply = Message.parse(data)
        if not _is_reply_to(reply, query):
            raise ConnectionError(f"{server}:{port} sent a reply to some other question")
        return _in_callers_case(reply, sent, name) if randomise_case else reply
    deadline = time.monotonic() + timeout
    with random_port_socket(family_of(server)) as sock:
        sock.connect((server, port))  # the OS drops datagrams from any other address
        sock.send(query.to_bytes())
        while (left := deadline - time.monotonic()) > 0:
            sock.settimeout(left)
            try:
                reply = Message.parse(sock.recv(4096))
            except FormatError:
                continue
            except ConnectionResetError:  # Windows: ICMP port unreachable, nothing listening
                raise ConnectionRefusedError(f"nothing is listening on {server}:{port}") from None
            except TimeoutError:
                break
            if _is_reply_to(reply, query):
                return _in_callers_case(reply, sent, name) if randomise_case else reply
    raise TimeoutError(f"no reply from {server}:{port} within {timeout}s")


def ask_untruncated(
    name: str,
    qtype: int,
    server: str,
    port: int = 53,
    timeout: float = 2.0,
    recursion: bool = True,
    randomise_case: bool = False,
) -> Message:
    """Ask over UDP with EDNS(0); if the reply is still truncated, ask the same server again
    over TCP, where it can send the whole answer. A broken TCP reply is an OSError like any
    other failure.

    A server without EDNS answers FORMERR or NOTIMP, and is asked once more without it. A
    server that doesn't answer at all isn't: since DNS Flag Day 2019, silence is not taken as
    "try without EDNS"."""
    args = (name, qtype, server, port, timeout, recursion, randomise_case)
    edns = True
    reply = ask(*args, edns=edns)
    # with an OPT of its own, the server does speak EDNS: the error is about something else
    has_opt = any(r.type == Type.OPT for r in reply.additionals)
    if reply.header.rcode in (Rcode.FORMERR, Rcode.NOTIMP) and not has_opt:
        edns = False
        reply = ask(*args, edns=edns)
    if not reply.header.tc:
        return reply
    try:
        return ask(*args, tcp=True, edns=edns)
    except FormatError as error:
        raise ConnectionError(f"unreadable tcp reply from {server}:{port}: {error}") from None


def _is_reply_to(reply: Message, query: Message) -> bool:
    return (
        reply.header.qr
        and reply.header.id == query.header.id
        and reply.questions == query.questions  # exact, so 0x20 case must be echoed too
    )


def _in_callers_case(reply: Message, sent: str, name: str) -> Message:
    """Undo the 0x20 mixing. Servers copy our mixed-case question into their reply, often
    through compression pointers into names we didn't ask about (a CNAME target, an SOA
    owner). Trailing labels that match what we sent exactly, case included, came from our
    question, so they get the caller's spelling back."""
    sent_labels, caller_labels = sent.split("."), name.split(".")

    def restore(other: str) -> str:
        labels = other.split(".")
        same = 0
        while (
            same < min(len(labels), len(sent_labels))
            and labels[-1 - same] == sent_labels[-1 - same]
        ):
            same += 1
        if not same:
            return other
        return ".".join(labels[: len(labels) - same] + caller_labels[len(caller_labels) - same :])

    def fix(records: list[Record]) -> list[Record]:
        return [rename_record(r, restore) for r in records]

    return Message(
        reply.header,
        [replace(q, name=name) for q in reply.questions],
        fix(reply.answers),
        fix(reply.authorities),
        fix(reply.additionals),
    )


def fqdn(name: str) -> str:
    """The name with its final dot; the root is just "." (a null MX points there, RFC 7505)."""
    return name if name == "." else name + "."


def record_text(record: Record) -> str:
    """A record in zone-file form."""
    data = record.data
    try:
        rtype = Type(record.type)
    except ValueError:
        rtype = None
    if rtype is Type.A:
        value = str(ipaddress.IPv4Address(data))
    elif rtype is Type.AAAA:
        value = str(ipaddress.IPv6Address(data))
    elif rtype in (Type.CNAME, Type.NS, Type.PTR):
        value = fqdn(decode_name(data, 0)[0])
    elif rtype is Type.MX:
        value = f"{struct.unpack_from('!H', data)[0]} {fqdn(decode_name(data, 2)[0])}"
    elif rtype is Type.TXT:
        parts, pos = [], 0
        while pos < len(data):
            parts.append(data[pos + 1 : pos + 1 + data[pos]].decode("utf-8", "replace"))
            pos += 1 + data[pos]
        value = " ".join(f'"{p}"' for p in parts)
    elif rtype is Type.SOA:
        mname, pos = decode_name(data, 0)
        rname, pos = decode_name(data, pos)
        numbers = " ".join(str(n) for n in struct.unpack_from("!5I", data, pos))
        value = f"{fqdn(mname)} {fqdn(rname)} {numbers}"
    else:  # RFC 3597's form for types we don't know
        value = f"\\# {len(data)} {data.hex()}"
    type_name = rtype.name if rtype else f"TYPE{record.type}"
    return f"{fqdn(record.name)}\t{record.ttl}\tIN\t{type_name}\t{value}"


# RFC 8914 section 4
EDE_NAMES = (
    "Other Error",
    "Unsupported DNSKEY Algorithm",
    "Unsupported DS Digest Type",
    "Stale Answer",
    "Forged Answer",
    "DNSSEC Indeterminate",
    "DNSSEC Bogus",
    "Signature Expired",
    "Signature Not Yet Valid",
    "DNSKEY Missing",
    "RRSIGs Missing",
    "No Zone Key Bit Set",
    "NSEC Missing",
    "Cached Error",
    "Not Ready",
    "Blocked",
    "Censored",
    "Filtered",
    "Prohibited",
    "Stale NXDomain Answer",
    "Not Authoritative",
    "Not Supported",
    "No Reachable Authority",
    "Network Error",
    "Invalid Data",
)


def extended_errors(opt: Record) -> list[str]:
    """Each Extended DNS Error in an OPT record, as text. A broken one is said to be broken,
    since this is a tool for looking at what a server sent."""
    try:
        options = edns_options(opt)
    except FormatError:
        return ["(options cut off)"]
    lines = []
    for code, data in options:
        if code != EDE:
            continue
        if len(data) < 2:
            lines.append("(too short)")
            continue
        info = int.from_bytes(data[:2], "big")
        name = EDE_NAMES[info] if info < len(EDE_NAMES) else "Unknown"
        text = data[2:].decode("utf-8", "replace")
        lines.append(f"{info} ({name})" + (f": {text}" if text else ""))
    return lines


def show(reply: Message) -> str:
    h = reply.header
    flags = " ".join(f for f in ("qr", "aa", "tc", "rd", "ra") if getattr(h, f))
    lines = [f";; status: {Rcode(h.rcode).name}, id: {h.id}, flags: {flags}"]
    opts = [r for r in reply.additionals if r.type == Type.OPT]
    for opt in opts:
        lines += [f";; EXTENDED ERROR {e}" for e in extended_errors(opt)]
    additionals = [r for r in reply.additionals if r.type != Type.OPT]
    for title, records in (
        ("ANSWER", reply.answers),
        ("AUTHORITY", reply.authorities),
        ("ADDITIONAL", additionals),
    ):
        if records:
            lines += [f";; {title}"] + [record_text(r) for r in records]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m app.query")
    parser.add_argument("name")
    parser.add_argument("type", nargs="?", default="A", type=str.upper, choices=Type.__members__)
    parser.add_argument("--server", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=2053)
    parser.add_argument("--timeout", type=float, default=2.0)
    parser.add_argument("--tcp", action="store_true", help="ask over TCP instead of UDP")
    args = parser.parse_args(argv)
    try:
        reply = ask(
            args.name,
            Type[args.type],
            args.server,
            args.port,
            args.timeout,
            tcp=args.tcp,
            edns=True,
        )
    except (OSError, FormatError) as error:
        sys.exit(str(error))
    print(show(reply))


if __name__ == "__main__":
    main()
