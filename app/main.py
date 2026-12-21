import argparse
import ipaddress
import logging
import socket
import sys
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path

from app.forwarder import Forwarder
from app.message import EDE, EDE_BLOCKED, FormatError, Message, Rcode, Type, edns_options
from app.policy import DomainList, Policy, load_list
from app.ratelimit import Decision, RateLimiter, response_key
from app.resolver import Resolver
from app.server import LOOPBACK, TCP_LIMIT, Networks, Recursor, handle, truncated_reply
from app.tcp import TcpServer
from app.zone import Zone, ZoneError, load

log = logging.getLogger("dns")

TCP_IDLE = 10.0  # seconds a connection may sit before sending a message or reading a reply
# Idle connections cost memory, not threads, so the cap can be high. Not above about 510:
# on Windows the selector is select(), which takes at most 512 sockets.
MAX_CONNECTIONS = 500
SUMMARY_EVERY = 10.0  # seconds between "rate limited" log lines


class Limited:
    """Counts rate-limited replies and logs a summary now and then, not a line per packet:
    under a flood, a log line per dropped packet would be a second flood, onto the disk."""

    def __init__(self, clock: Callable[[], float] = time.monotonic):
        self.clock = clock
        self.dropped = self.slipped = 0
        self.since = clock()
        self._lock = threading.Lock()

    def count(self, decision: Decision) -> None:
        with self._lock:
            if decision is Decision.DROP:
                self.dropped += 1
            else:
                self.slipped += 1
        self.report_if_due()

    def report_if_due(self) -> None:
        """Also called for replies that went out normally, so a flood that has stopped still
        gets its summary. Nothing counted means nothing to do, without taking the lock."""
        if not (self.dropped or self.slipped):
            return
        with self._lock:
            now = self.clock()
            if now - self.since < SUMMARY_EVERY or not (self.dropped or self.slipped):
                return
            log.warning(
                "rate limited in the last %.0fs: %d dropped, %d sent truncated",
                now - self.since,
                self.dropped,
                self.slipped,
            )
            self.dropped = self.slipped = 0
            self.since = now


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
    flags = " TC" if message.header.tc else ""
    return f"{question.name} {qtype} {rcode}{flags}{blocked_note(message)}"


def blocked_note(message: Message) -> str:
    """ " blocked: <reason>" if the reply carries our Extended DNS Error for a block."""
    for record in message.additionals:
        if record.type == Type.OPT:
            for code, data in edns_options(record):
                if code == EDE and data[:2] == EDE_BLOCKED.to_bytes(2, "big"):
                    return " blocked: " + data[2:].decode("utf-8", "replace")
    return ""


def serve_tcp(
    listener: socket.socket,
    respond: Callable[[bytes, str], bytes | None],
    max_connections: int = MAX_CONNECTIONS,
    idle: float = TCP_IDLE,
) -> None:
    """Serve TCP connections on one thread with a selector, at most `max_connections` at
    once. Past that, new connections are closed straight away."""
    TcpServer(listener, respond, max_connections, idle).run()


def serve(
    host: str,
    port: int,
    zone: Zone | None = None,
    forwarder: Recursor | None = None,
    allow: Networks = LOOPBACK,
    workers: int = 16,
    tcp: bool = True,
    limiter: RateLimiter | None = None,
    policy: Policy | None = None,
) -> None:
    """UDP on the main thread and, with `tcp`, a TCP listener on the same port.

    Each UDP query runs on a worker thread, so one slow upstream doesn't hold up everyone
    else. At most `workers * 4` queries wait at once; past that, packets are dropped rather
    than queued without limit (a flood should cost the flooder, not our memory). With a
    `limiter`, UDP replies are rate limited per client network and response; TCP isn't, since
    it can't be spoofed and has its own connection cap."""
    slots = threading.BoundedSemaphore(workers * 4)
    limited = Limited()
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
                reply = handle(packet, zone, forwarder, client, allow, TCP_LIMIT, policy)
                log.info("%s %s (tcp)", client, describe(reply) if reply else "dropped")
                return reply

            threading.Thread(target=serve_tcp, args=(listener, respond), daemon=True).start()

        def answer(packet: bytes, client: tuple[str, int]) -> None:
            try:
                reply = handle(packet, zone, forwarder, client[0], allow, policy=policy)
                if reply is None:
                    log.info("%s dropped (not a query)", client[0])
                    return
                # checked after the reply is built, since the limit is keyed on the reply
                if limiter is not None:
                    decision = limiter.check(client[0], response_key(reply))
                    if decision is not Decision.SEND:
                        limited.count(decision)
                        if decision is Decision.SLIP and (reply := truncated_reply(packet)):
                            sock.sendto(reply, client)
                        return
                limited.report_if_due()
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


def read_list(path: Path) -> DomainList:
    """A block or allow list, or exit with why not. Some bad lines are a warning; a file
    with names in it but none valid is the wrong format, and serving without it would
    quietly block nothing."""
    try:
        listed = load_list(path)
    except (OSError, UnicodeDecodeError) as error:
        sys.exit(f"can't read {path}: {error}")
    if listed.bad_lines and not listed.names:
        sys.exit(
            f"{path}: none of its {len(listed.bad_lines)} lines is a domain name "
            f"(line {listed.bad_lines[0]} first); expected one domain per line"
        )
    if listed.bad_lines:
        shown = ", ".join(map(str, listed.bad_lines[:5]))
        more = "..." if len(listed.bad_lines) > 5 else ""
        log.warning("%s: skipped %d bad lines (%s%s)", path, len(listed.bad_lines), shown, more)
    return listed


def build_policy(blocklists: list[Path], allowlists: list[Path]) -> Policy | None:
    """Each blocklist is named after its file, and the name is what a block's reason shows."""
    if not blocklists:
        return None
    names = [path.stem for path in blocklists]
    if len(set(names)) != len(names):
        sys.exit("two blocklists have the same file name; a block's reason couldn't say which")
    blocked = {path.stem: read_list(path).names for path in blocklists}
    allowed = frozenset().union(*(read_list(path).names for path in allowlists))
    policy = Policy(blocked, allowed)
    log.info("blocking %d names, allowing %d", policy.blocked_count, policy.allowed_count)
    return policy


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m app.main")
    # Loopback by default: a DNS server open to the internet is an amplification tool.
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=2053)
    parser.add_argument("--zone", type=Path, help="a zone file to answer from")
    parser.add_argument("--origin", default=".", help="origin if the file has no $ORIGIN")
    recursion = parser.add_mutually_exclusive_group()
    recursion.add_argument(
        "--forward",
        "--resolver",  # the name CodeCrafters' tester uses
        type=upstream,
        action="append",
        default=[],
        help="upstream resolver",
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
    parser.add_argument(
        "--rate", type=float, default=20.0, help="UDP replies a second per client network (0: off)"
    )
    parser.add_argument("--burst", type=int, default=40, help="replies allowed at once")
    parser.add_argument(
        "--all-rate",
        type=float,
        help="UDP replies a second per client network, all responses together (default: 5x rate)",
    )
    parser.add_argument(
        "--blocklist",
        type=Path,
        action="append",
        default=[],
        help="file of domains to block, one per line, names under them too",
    )
    parser.add_argument(
        "--allowlist",
        type=Path,
        action="append",
        default=[],
        help="file of domains never to block, whatever a blocklist says",
    )
    args = parser.parse_args(argv)
    if args.allowlist and not args.blocklist:
        parser.error("--allowlist only makes sense with --blocklist")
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
    limiter = None
    if args.rate > 0:
        all_rate = 5 * args.rate if args.all_rate is None else args.all_rate
        try:
            limiter = RateLimiter(args.rate, args.burst, all_rate=all_rate)
        except ValueError as error:
            parser.error(str(error))
    policy = build_policy(args.blocklist, args.allowlist)
    serve(args.host, args.port, zone, recursor, allow, args.workers, limiter=limiter, policy=policy)


if __name__ == "__main__":
    main()
