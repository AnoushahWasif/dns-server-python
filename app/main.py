import argparse
import ipaddress
import logging
import signal
import socket
import sys
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path

from app.config import ConfigError, flags_from, given
from app.detect.detector import Detector
from app.detect.model import ModelError
from app.detect.model import load as load_model
from app.detect.tunnel import load_never_flag
from app.feeds import FEED_NAME, KNOWN_FEEDS, FeedStore
from app.forwarder import Forwarder
from app.message import EDE, EDE_BLOCKED, FormatError, Message, Rcode, Type, edns_options
from app.policy import Block, Rules
from app.querylog import Entry, LogError, QueryLog, load_key
from app.ratelimit import Decision, RateLimiter, response_key
from app.resolver import Resolver
from app.server import (
    LOOPBACK,
    TCP_LIMIT,
    Networks,
    Recursor,
    decide,
    own_device,
    truncated_reply,
)
from app.tcp import TcpServer, listening_socket
from app.updater import ListProblem, Sources, Updater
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
    """name, type and result of a reply we built, for the console."""
    try:
        message = Message.parse(reply)
    except FormatError:
        return "unreadable reply"
    return describe_message(message, block_reason(message))


def describe_message(message: Message, reason: str | None = None) -> str:
    rcode = Rcode(message.header.rcode).name
    if not message.questions:
        return f"- - {rcode}"
    question = message.questions[0]
    qtype = Type(question.type).name if question.type in Type else str(question.type)
    flags = " TC" if message.header.tc else ""
    return f"{question.name} {qtype} {rcode}{flags}" + (f" blocked: {reason}" if reason else "")


def block_reason(message: Message) -> str | None:
    """The reason for a block, if the reply carries our Extended DNS Error for one."""
    for record in message.additionals:
        if record.type == Type.OPT:
            for code, data in edns_options(record):
                if code == EDE and data[:2] == EDE_BLOCKED.to_bytes(2, "big"):
                    return data[2:].decode("utf-8", "replace")
    return None


def record(
    reply: bytes,
    client: str,
    transport: str,
    querylog: QueryLog | None,
    block: Block | None = None,
) -> None:
    """A row in the query log for a reply we sent, or a line on the console if there's no log.
    Never both: Docker and journald keep the console, so a line there would hold on to the
    addresses and names that the log hashes and deletes. The row goes on the log's queue,
    which never waits. The block comes from the policy, not the reply: a client without EDNS
    never gets the reason."""
    try:
        message = Message.parse(reply)
    except FormatError:
        log.info("%s unreadable reply", client)
        return
    reason = str(block) if block else None
    if querylog is None:
        tcp = " (tcp)" if transport == "tcp" else ""
        log.info("%s %s%s", client, describe_message(message, reason), tcp)
        return
    if not message.questions:
        return
    question = message.questions[0]
    querylog.put(
        Entry(
            time.time(),
            client,
            question.name,
            question.type,
            message.header.rcode,
            reason,
            transport,
        )
    )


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
    policy: Rules | None = None,
    querylog: QueryLog | None = None,
    limit_allowed: bool = False,
) -> None:
    """UDP on the main thread and, with `tcp`, a TCP listener on the same port.

    Each UDP query runs on a worker thread, so one slow upstream doesn't hold up everyone
    else. At most `workers * 4` queries wait at once; past that, packets are dropped rather
    than queued without limit (a flood should cost the flooder, not our memory). With a
    `limiter`, UDP replies are rate limited per client network and response; TCP isn't, since
    it can't be spoofed and has its own connection cap, and neither are the owner's own
    devices (allowed and private) unless `limit_allowed`. With a `querylog`, every reply sent
    is logged after it's sent; rate-limited and dropped packets are only counted."""
    slots = threading.BoundedSemaphore(workers * 4)
    limited = Limited()
    with ExitStack() as stack:
        sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        pool = stack.enter_context(ThreadPoolExecutor(max_workers=workers))
        sock.bind((host, port))
        log.info("listening on %s:%d/udp", host, port)
        if tcp:
            listener = stack.enter_context(listening_socket((host, port)))
            log.info("listening on %s:%d/tcp", host, port)

            def respond(packet: bytes, client: str) -> bytes | None:
                outcome = decide(packet, zone, forwarder, client, allow, TCP_LIMIT, policy)
                if outcome.reply is None:
                    log.info("%s dropped (tcp)", client)
                else:
                    record(outcome.reply, client, "tcp", querylog, outcome.block)
                return outcome.reply

            threading.Thread(target=serve_tcp, args=(listener, respond), daemon=True).start()

        def answer(packet: bytes, client: tuple[str, int]) -> None:
            try:
                outcome = decide(packet, zone, forwarder, client[0], allow, policy=policy)
                reply = outcome.reply
                if reply is None:
                    log.info("%s dropped (not a query)", client[0])
                    return
                # checked after the reply is built, since the limit is keyed on the reply
                if limiter is not None and (limit_allowed or not own_device(client[0], allow)):
                    decision = limiter.check(client[0], response_key(reply))
                    if decision is not Decision.SEND:
                        limited.count(decision)
                        if decision is Decision.SLIP and (reply := truncated_reply(packet)):
                            sock.sendto(reply, client)
                        return
                limited.report_if_due()
                try:
                    sock.sendto(reply, client)
                except OSError as error:  # an unreachable client is its problem, not ours
                    log.warning("couldn't reply to %s: %s", client[0], error)
                # logged even if the send failed: the query still happened
                record(reply, client[0], "udp", querylog, outcome.block)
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


def feed(text: str) -> tuple[str, str]:
    """`cert-pl` for a known feed, or `name=https://...` for any other."""
    name, sep, url = text.partition("=")
    if not sep:
        if name not in KNOWN_FEEDS:
            known = ", ".join(KNOWN_FEEDS)
            raise argparse.ArgumentTypeError(f"no known feed {name!r} (known: {known})")
        url = KNOWN_FEEDS[name]
    if not FEED_NAME.fullmatch(name):
        raise argparse.ArgumentTypeError(
            f"{name!r}: a feed name is lower-case letters, digits and hyphens"
        )
    if not url.startswith("https://"):
        raise argparse.ArgumentTypeError(f"{url!r}: feeds are fetched over HTTPS only")
    return name, url


def build_updater(args: argparse.Namespace) -> Updater | None:
    """The updater for the block lists, already holding the rules, or None without lists.
    Exits if a local list can't be used: better not to start than to block less."""
    if not args.blocklist and not args.feed:
        return None
    feeds = dict(args.feed)
    names = [path.stem for path in args.blocklist] + [name for name, _ in args.feed]
    clashes = sorted({n for n in names if names.count(n) > 1})
    if clashes:
        sys.exit(f"two lists are called {clashes[0]}; a block's reason couldn't say which")
    sources = Sources(args.blocklist, args.allowlist, feeds)
    updater = Updater(sources, FeedStore(args.feed_dir), every=args.feed_every * 3600)
    try:
        updater.start()
    except ListProblem as error:
        sys.exit(str(error))
    return updater


def device(text: str) -> str:
    """One IPv4 address. Not a network: a wrong prefix would quietly stop the whole log."""
    try:
        return str(ipaddress.IPv4Address(text))
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} isn't a single IPv4 address") from None


def open_query_log(
    path: Path, retention_days: int, hash_clients: bool, no_log: list[str]
) -> QueryLog:
    """The log, or exit with why not. The hashing key sits next to the database, so the
    hashes stay the same across restarts."""
    try:
        key = load_key(path.with_suffix(".key")) if hash_clients else None
        querylog = QueryLog(path, retention_days, key, skip=no_log)
    except LogError as error:
        sys.exit(str(error))
    log.info(
        "logging queries to %s for %d days%s%s",
        path,
        retention_days,
        ", clients hashed" if hash_clients else "",
        f", leaving out {len(set(no_log))} by address" if no_log else "",
    )
    return querylog


def build_detector(path: Path) -> Detector:
    """The detector on the query log the server just opened. A model file that doesn't check
    out turns DGA detection off, not the server (docs/SENSOR.md, S8)."""
    try:
        model = load_model()
    except ModelError as error:
        log.warning("DGA detection off: %s", error)
        model = None
    try:
        detector = Detector(path, model, load_never_flag())
    except LogError as error:
        sys.exit(str(error))
    log.info(
        "detection on: tunnelling rules%s, every minute", " and the DGA model" if model else ""
    )
    return detector


def stop(signum: int, frame: object) -> None:
    """SIGTERM (docker stop, systemd) ends the server the way Ctrl+C does, so the query
    log still writes what's queued."""
    raise KeyboardInterrupt


def main(argv: list[str] | None = None) -> None:
    # no abbreviations: an option has one spelling, so a clash with the config file is clear
    parser = argparse.ArgumentParser(prog="python -m app.main", allow_abbrev=False)
    parser.add_argument("--config", type=Path, help="TOML file with any of the settings below")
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
    parser.add_argument(
        "--limit-allowed",
        action="store_true",
        help="rate limit private addresses in --allow networks too (default: they aren't)",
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
    parser.add_argument(
        "--feed",
        type=feed,
        action="append",
        default=[],
        help=f"threat feed to block: {', '.join(KNOWN_FEEDS)}, or name=https://...",
    )
    parser.add_argument(
        "--feed-dir",
        type=Path,
        default=Path("feeds"),
        help="where the last good copy of each feed is kept (default: ./feeds)",
    )
    parser.add_argument(
        "--feed-every", type=float, default=6.0, help="hours between feed downloads (default: 6)"
    )
    parser.add_argument("--query-log", type=Path, help="SQLite file to log every query to")
    parser.add_argument(
        "--retention-days", type=int, help="days of the query log to keep (default: 30)"
    )
    parser.add_argument(
        "--hash-clients",
        action="store_true",
        help="log a keyed hash of each client address, not the address",
    )
    parser.add_argument(
        "--no-log",
        type=device,
        action="append",
        default=[],
        help="address of a device to keep out of the query log and detection; what the log "
        "already has on it is deleted",
    )
    parser.add_argument(
        "--detect",
        action="store_true",
        help="flag DGA names and DNS tunnels in the query log every minute (needs --query-log)",
    )
    cli = sys.argv[1:] if argv is None else argv
    args = parser.parse_args(cli)
    if args.config:
        try:
            from_file = flags_from(args.config, parser)
        except ConfigError as error:
            parser.error(str(error))
        clash = given(parser, cli) & given(parser, from_file)
        if clash:
            parser.error(f"set both in {args.config} and as a flag: {', '.join(sorted(clash))}")
        parser.prog += f" (with {args.config})"  # errors from here on may be the file's
        args = parser.parse_args(from_file + cli)
    if args.allowlist and not (args.blocklist or args.feed):
        parser.error("--allowlist only makes sense with --blocklist or --feed")
    if args.feed_every < 0.25:
        parser.error(
            "--feed-every is at least 0.25 hours: feeds don't change faster, and "
            "their owners shouldn't be hammered"
        )
    if (args.hash_clients or args.retention_days is not None) and not args.query_log:
        parser.error("--hash-clients and --retention-days only make sense with --query-log")
    if args.no_log and not args.query_log:
        parser.error("--no-log only makes sense with --query-log")
    if args.detect and not args.query_log:
        parser.error("--detect reads the query log: give --query-log too")
    retention_days = 30 if args.retention_days is None else args.retention_days
    if retention_days < 1:
        parser.error("--retention-days must be at least 1")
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
    updater = build_updater(args)
    stopping = threading.Event()
    updating = None
    if updater is not None:
        updating = threading.Thread(
            target=updater.run, args=(stopping,), name="updater", daemon=True
        )
        updating.start()
    querylog = None
    if args.query_log:
        querylog = open_query_log(args.query_log, retention_days, args.hash_clients, args.no_log)
    detecting = None
    if args.detect:
        detecting = threading.Thread(
            target=build_detector(args.query_log).run,
            args=(stopping,),
            name="detector",
            daemon=True,
        )
        detecting.start()
    signal.signal(signal.SIGTERM, stop)
    try:
        serve(
            args.host,
            args.port,
            zone,
            recursor,
            allow,
            args.workers,
            limiter=limiter,
            limit_allowed=args.limit_allowed,
            policy=updater.live if updater else None,
            querylog=querylog,
        )
    finally:
        stopping.set()
        if updating is not None:
            updating.join(5)  # it may be mid-download; daemon, so it can't hold up the exit
        if detecting is not None:
            detecting.join(5)  # a run over a big window may be under way
        if querylog is not None:
            querylog.close()  # writes what's still queued


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:  # Ctrl+C or SIGTERM: a normal stop, not a crash
        log.info("stopped")
