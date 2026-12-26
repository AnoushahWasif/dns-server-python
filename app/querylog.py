"""The query log: every answered query, written to SQLite off the answer path
(docs/SENSOR.md, S5 and S6)."""

import contextlib
import hashlib
import hmac
import json
import logging
import os
import queue
import secrets
import sqlite3
import stat
import threading
import time
from collections.abc import Callable, Collection, Iterable
from dataclasses import dataclass, field
from pathlib import Path

log = logging.getLogger("dns")

SCHEMA_VERSION = 2
SCHEMA = """
CREATE TABLE queries (
    id INTEGER PRIMARY KEY,
    time REAL NOT NULL,        -- seconds since the epoch, UTC
    client TEXT NOT NULL,      -- the address, or its keyed hash
    name TEXT NOT NULL,        -- lower-cased, no trailing dot
    qtype INTEGER NOT NULL,
    rcode INTEGER NOT NULL,
    blocked TEXT,              -- the reason, if the policy blocked it
    transport TEXT NOT NULL    -- udp or tcp
);
CREATE INDEX queries_time ON queries (time);
"""
# Added in schema 2: what the detector found. One row per kind, rule, client and domain; a
# finding that keeps firing updates last_seen and times instead of adding rows.
FLAGS = """
CREATE TABLE flags (
    id INTEGER PRIMARY KEY,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    client TEXT NOT NULL,
    domain TEXT NOT NULL,      -- the registered domain
    kind TEXT NOT NULL,        -- dga or tunnel
    rule TEXT NOT NULL,
    reason TEXT NOT NULL,      -- in plain words, with the numbers
    details TEXT NOT NULL,     -- the numbers as JSON
    times INTEGER NOT NULL DEFAULT 1,
    UNIQUE (kind, rule, client, domain)
);
CREATE INDEX flags_last_seen ON flags (last_seen);
"""
DAY = 86_400
PURGE_EVERY = 3600.0  # seconds between deletes of rows past the retention period
REPORT_EVERY = 10.0  # seconds between warnings about lost rows
KEY_BYTES = 32


class LogError(Exception):
    """The log can't start: an unreadable file, unsafe permissions, a newer schema."""


@dataclass(frozen=True)
class Entry:
    time: float
    client: str
    name: str
    qtype: int
    rcode: int
    blocked: str | None
    transport: str


@dataclass(frozen=True)
class Flag:
    client: str
    domain: str
    kind: str
    rule: str
    reason: str
    details: dict = field(default_factory=dict)


def save_flags(db: sqlite3.Connection, flags: Iterable[Flag], now: float) -> None:
    """Add new findings and refresh ones already there, in one transaction."""
    with db:
        db.executemany(
            "INSERT INTO flags (first_seen, last_seen, client, domain, kind, rule, reason, details)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
            " ON CONFLICT (kind, rule, client, domain) DO UPDATE SET"
            " last_seen = excluded.last_seen, reason = excluded.reason,"
            " details = excluded.details, times = times + 1",
            [
                (now, now, f.client, f.domain, f.kind, f.rule, f.reason, json.dumps(f.details))
                for f in flags
            ],
        )


def check_private(path: Path) -> None:
    """Refuse a file others can read. On Windows the mode bits don't describe who can read
    a file, so there's nothing to check (a documented limitation)."""
    if os.name == "nt":
        return
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        raise LogError(f"{path} can be read by others (mode {mode:o}); chmod 600 it")


def create_private(path: Path) -> None:
    """Create the file readable by its owner only, if it doesn't exist yet."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(FileExistsError):
        os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))


def load_key(path: Path) -> bytes:
    """The key for hashing client addresses, made on first use. Kept in a file so hashes
    stay the same across restarts, which is what lets detection group by device."""
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        pass
    else:
        with os.fdopen(fd, "w") as file:
            file.write(secrets.token_hex(KEY_BYTES))
    try:
        check_private(path)
        key = bytes.fromhex(path.read_text(encoding="ascii").strip())
    except (OSError, ValueError) as error:
        raise LogError(f"can't use the key in {path}: {error}") from None
    if len(key) < 16:
        raise LogError(f"the key in {path} is {len(key)} bytes; at least 16 are needed")
    return key


def hash_client(key: bytes, client: str) -> str:
    """64 bits of an HMAC: the same device gets the same value, and nobody without the key
    can go back from the value to the address by trying all 2^32 IPv4 addresses."""
    return hmac.new(key, client.encode(), hashlib.sha256).hexdigest()[:16]


class QueryLog:
    """`put()` never waits: the record goes on a bounded queue, or if that's full (a flood, a
    slow disk) it's dropped and counted. A writer thread inserts batches. Losing log rows
    under a flood is better than answering slower, which would make the flood worse.

    Nothing is kept for the addresses in `skip`: their lookups aren't written, and rows and
    flags from before they were listed are deleted on opening."""

    def __init__(
        self,
        path: Path,
        retention_days: int = 30,
        key: bytes | None = None,
        max_queue: int = 10_000,
        batch: int = 500,
        clock: Callable[[], float] = time.time,
        skip: Collection[str] = (),
    ):
        if retention_days < 1:
            raise ValueError("keep the log at least 1 day")
        self.path = path
        self.retention = retention_days * DAY
        self.key = key
        self.skip = frozenset(skip)
        self.batch = batch
        self.clock = clock
        self.dropped = 0  # records the full queue turned away
        self.failed = 0  # records lost to write errors
        self.written = 0
        self._last_error = ""
        self._reported = (0, 0)
        self._counts = threading.Lock()
        self._queue: queue.Queue[Entry | None] = queue.Queue(max_queue)
        self._db = self._open()
        self._thread = threading.Thread(target=self._run, name="querylog", daemon=True)
        self._thread.start()

    def _open(self) -> sqlite3.Connection:
        try:
            create_private(self.path)
            check_private(self.path)
            # used only by the writer thread once it starts; opened here so a bad file
            # stops the start instead of failing quietly later
            db = sqlite3.connect(self.path, check_same_thread=False)
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version > SCHEMA_VERSION:
                db.close()
                raise LogError(f"{self.path} was made by a newer version (schema {version})")
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=NORMAL")  # with WAL: safe, and no fsync per batch
            db.execute("PRAGMA secure_delete=ON")  # or deleted names stay readable in the file
            if version == 0:
                db.executescript(SCHEMA + FLAGS + f"PRAGMA user_version={SCHEMA_VERSION};")
            elif version == 1:  # a log from before flags: keep its rows
                db.executescript(f"BEGIN; {FLAGS} PRAGMA user_version=2; COMMIT;")
            self._forget_skipped(db)
        except (OSError, sqlite3.Error) as error:
            raise LogError(f"can't open the query log {self.path}: {error}") from None
        return db

    def _forget_skipped(self, db: sqlite3.Connection) -> None:
        # both forms, in case hashing was switched on or off while the log was in use
        stored = [(client,) for client in self.skip]
        if self.key:
            stored += [(hash_client(self.key, client),) for client in self.skip]
        with db:
            db.executemany("DELETE FROM queries WHERE client = ?", stored)
            db.executemany("DELETE FROM flags WHERE client = ?", stored)
        if stored:  # the write-ahead file may still hold the rows
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    def put(self, entry: Entry) -> None:
        if entry.client in self.skip:
            return
        try:
            self._queue.put_nowait(entry)
        except queue.Full:
            with self._counts:
                self.dropped += 1

    def close(self, wait: float = 10.0) -> None:
        """Write what's queued, then stop. Gives up after `wait` seconds: a stuck disk must
        not stop the server from shutting down."""
        with contextlib.suppress(queue.Full):
            self._queue.put(None, timeout=wait)
        self._thread.join(wait)
        if self._thread.is_alive():
            log.warning("query log: writer still stuck after %.0fs; queued rows lost", wait)
            return  # closing the connection under the writer's feet would only add errors
        self._db.close()

    def _run(self) -> None:
        next_purge = 0.0
        next_report = time.monotonic() + REPORT_EVERY
        stop = False
        while not stop:
            batch: list[Entry] = []
            try:
                item = self._queue.get(timeout=1.0)
                while item is not None:
                    batch.append(item)
                    if len(batch) >= self.batch:
                        break
                    item = self._queue.get_nowait()
                else:
                    stop = True
            except queue.Empty:
                pass
            if batch:
                self._write(batch)
            now = time.monotonic()
            if now >= next_purge or stop:
                self._purge()
                next_purge = now + PURGE_EVERY
            if now >= next_report or stop:
                self._report()
                next_report = now + REPORT_EVERY

    def _write(self, batch: list[Entry]) -> None:
        rows = [
            (
                e.time,
                hash_client(self.key, e.client) if self.key else e.client,
                e.name.lower().rstrip(".") or ".",
                e.qtype,
                e.rcode,
                e.blocked,
                e.transport,
            )
            for e in batch
        ]
        try:
            with self._db:  # one transaction: all of the batch or none of it
                self._db.executemany(
                    "INSERT INTO queries (time, client, name, qtype, rcode, blocked, transport)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?)",
                    rows,
                )
            self.written += len(rows)
        except sqlite3.Error as error:  # a full disk must not stop DNS
            with self._counts:
                self.failed += len(rows)
            self._last_error = str(error)

    def _purge(self) -> None:
        try:
            cutoff = self.clock() - self.retention
            with self._db:
                self._db.execute("DELETE FROM queries WHERE time < ?", (cutoff,))
                self._db.execute("DELETE FROM flags WHERE last_seen < ?", (cutoff,))
        except sqlite3.Error as error:
            self._last_error = str(error)

    def _report(self) -> None:
        """A warning when rows were lost since the last one, not a line per row."""
        with self._counts:
            counts = (self.dropped, self.failed)
        dropped, failed = counts[0] - self._reported[0], counts[1] - self._reported[1]
        if dropped or failed:
            log.warning(
                "query log: %d rows dropped (queue full), %d lost to write errors%s",
                dropped,
                failed,
                f" ({self._last_error})" if failed else "",
            )
        self._reported = counts
