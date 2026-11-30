import argparse
import ipaddress
import logging
import socket
import sys
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path

from app.forwarder import Forwarder
from app.message import FormatError, Message, Rcode, Type
from app.resolver import Resolver
from app.server import LOOPBACK, TCP_LIMIT, Networks, Recursor, handle
from app.tcp import frame, read_message
from app.zone import Zone, ZoneError, load

log = logging.getLogger("dns")

TCP_IDLE = 10.0  # seconds a connection may sit between messages, or take over one message
MAX_CONNECTIONS = 64


def describe(reply: bytes) -> str:
    """name, type and result of a reply we built, for the query log."""
    try:
        message = Message.parse(reply)
    except FormatError:
        return "unreadable reply"
    rcode = Rcode(message.header.rcode).name
    if not message.questions:
        return f"- - {rcode}"
    question = message.questions[0]
    qtype = Type(question.type).name if question.type in Type else str(question.type)
    return f"{question.name} {qtype} {rcode}" + (" TC" if message.header.tc else "")


def serve_tcp(
    listener: socket.socket,
    respond: Callable[[bytes, str], bytes | None],
    max_connections: int = MAX_CONNECTIONS,
    idle: float = TCP_IDLE,
) -> None:
    """Accept TCP connections, each on its own thread, at most `max_connections` at once.
    Past that, new connections are closed straight away: a pile of idle connections can't
    take the server's threads."""
    slots = threading.BoundedSemaphore(max_connections)
    while True:
        try:
            conn, client = listener.accept()
        except OSError:  # the listener was closed
            return
        if not slots.acquire(blocking=False):
            log.warning("busy: closed a tcp connection from %s", client[0])
            conn.close()
            continue
        threading.Thread(
            target=_connection, args=(conn, client[0], respond, slots, idle), daemon=True
        ).start()


def _connection(
    conn: socket.socket,
    client: str,
    respond: Callable[[bytes, str], bytes | None],
    slots: threading.BoundedSemaphore,
    idle: float,
) -> None:
    """Several queries may come over one connection (RFC 7766), each answered in turn."""
    try:
        with conn:
            while (packet := read_message(conn, idle)) is not None:
                reply = respond(packet, client)
                if reply is None:
                    return
                conn.sendall(frame(reply))
    except (OSError, FormatError) as error:  # timeouts, resets and closes are all OSError
        log.info("%s tcp connection ended: %s", client, error or type(error).__name__)
    except Exception:
        log.exception("failed on a tcp connection from %s", client)
    finally:
        slots.release()


def serve(
    host: str,
    port: int,
    zone: Zone | None = None,
    forwarder: Recursor | None = None,
    allow: Networks = LOOPBACK,
    workers: int = 16,
    tcp: bool = True,
) -> None:
    """UDP on the main thread and, with `tcp`, a TCP listener on the same port.

    Each UDP query runs on a worker thread, so one slow upstream doesn't hold up everyone
    else. At most `workers * 4` queries wait at once; past that, packets are dropped rather
    than queued without limit (a flood should cost the flooder, not our memory)."""
    slots = threading.BoundedSemaphore(workers * 4)
    with ExitStack() as stack:
        sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        pool = stack.enter_context(ThreadPoolExecutor(max_workers=workers))
        sock.bind((host, port))
        log.info("listening on %s:%d/udp", host, port)
        if tcp:
            listener = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            listener.bind((host, port))
            listener.listen(128)
            log.info("listening on %s:%d/tcp", host, port)

            def respond(packet: bytes, client: str) -> bytes | None:
                reply = handle(packet, zone, forwarder, client, allow, TCP_LIMIT)
                log.info("%s %s (tcp)", client, describe(reply) if reply else "dropped")
                return reply

            threading.Thread(target=serve_tcp, args=(listener, respond), daemon=True).start()

        def answer(packet: bytes, client: tuple[str, int]) -> None:
            try:
                reply = handle(packet, zone, forwarder, client[0], allow)
                if reply is None:
                    log.info("%s dropped (not a query)", client[0])
                    return
                log.info("%s %s", client[0], describe(reply))
                sock.sendto(reply, client)
            except OSError as error:  # an unreachable client is its problem, not ours
                log.warning("couldn't reply to %s: %s", client[0], error)
            except Exception:  # one bad packet must never stop the server
                log.exception("failed on a packet from %s", client[0])
            finally:
                slots.release()

        while True:
            try:
                packet, client = sock.recvfrom(512)
            except ConnectionResetError:
                # Windows reports an earlier reply's "port unreachable" here; nothing to do.
                continue
            if not slots.acquire(blocking=False):
                log.warning("busy: dropped a packet from %s", client[0])
                continue
            pool.submit(answer, packet, client)


def upstream(text: str) -> tuple[str, int]:
    """An upstream as an IPv4 address with an optional port. Not a hostname: looking up the
    upstream's own name would need the DNS we're providing."""
    host, _, port = text.partition(":")
    try:
        ipaddress.IPv4Address(host)
        return host, int(port or 53)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} isn't an IPv4 address[:port]") from None


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m app.main")
    # Loopback by default: a DNS server open to the internet is an amplification tool.
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=2053)
    parser.add_argument("--zone", type=Path, help="a zone file to answer from")
    parser.add_argument("--origin", default=".", help="origin if the file has no $ORIGIN")
    recursion = parser.add_mutually_exclusive_group()
    recursion.add_argument(
        "--forward", type=upstream, action="append", default=[], help="upstream resolver"
    )
    recursion.add_argument(
        "--recursive", action="store_true", help="resolve from the root servers ourselves"
    )
    parser.add_argument(
        "--allow",
        type=ipaddress.ip_network,
        action="append",
        help="network allowed to use recursion (default: loopback only)",
    )
    parser.add_argument("--workers", type=int, default=16)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    zone = None
    if args.zone:
        try:
            zone = load(args.zone, args.origin)
        except (OSError, ZoneError) as error:
            sys.exit(f"can't load {args.zone}: {error}")
        log.info("answering for %s from %s", zone.origin, args.zone)
    allow = tuple(args.allow) if args.allow else LOOPBACK
    recursor: Recursor | None = None
    if args.forward:
        recursor = Forwarder(args.forward)
        log.info("forwarding to %s for %s", args.forward, ", ".join(map(str, allow)))
    elif args.recursive:
        recursor = Resolver()
        log.info("resolving from the root for %s", ", ".join(map(str, allow)))
    serve(args.host, args.port, zone, recursor, allow, args.workers)


if __name__ == "__main__":
    main()
