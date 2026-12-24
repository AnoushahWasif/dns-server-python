"""What the admin app reads and writes (docs/SENSOR.md, S10). It reads the query log through
a read-only connection, so a bug here can't change the log, and it writes one thing: a
domain added to the allowlist file, which the DNS server's updater picks up.
"""

import contextlib
import csv
import io
import json
import os
import sqlite3
import threading
import time
from collections.abc import Callable, Iterable
from pathlib import Path

from app.detect.psl import registered_domain
from app.policy import normalise, valid_name

DAY = 86_400
FORMULA = ("=", "+", "-", "@", "\t", "\r")  # what a spreadsheet may read as a formula
_allowing = threading.Lock()


class AllowError(Exception):
    """The domain can't be allowed, with why."""


class Store:
    def __init__(self, path: Path, clock: Callable[[], float] = time.time):
        self.uri = path.resolve().as_uri() + "?mode=ro"
        self.clock = clock

    def _rows(self, sql: str, params: tuple) -> list[dict]:
        with contextlib.closing(sqlite3.connect(self.uri, uri=True)) as db:
            db.row_factory = sqlite3.Row
            return [dict(row) for row in db.execute(sql, params)]

    def flags(self, days: int = 7, limit: int = 200) -> list[dict]:
        return self._rows(
            "SELECT first_seen, last_seen, client, domain, kind, rule, reason, times FROM flags"
            " WHERE last_seen >= ? ORDER BY last_seen DESC LIMIT ?",
            (self.clock() - days * DAY, limit),
        )

    def has_flag(self, kind: str, rule: str, client: str, domain: str) -> bool:
        return bool(
            self._rows(
                "SELECT 1 FROM flags WHERE kind = ? AND rule = ? AND client = ? AND domain = ?",
                (kind, rule, client, domain),
            )
        )

    def blocks(self, hours: int = 24, limit: int = 200) -> list[dict]:
        return self._rows(
            "SELECT name, blocked, COUNT(*) AS times, COUNT(DISTINCT client) AS clients,"
            " MAX(time) AS last FROM queries WHERE blocked IS NOT NULL AND time >= ?"
            " GROUP BY name, blocked ORDER BY last DESC LIMIT ?",
            (self.clock() - hours * 3600, limit),
        )

    def search(self, text: str, days: int = 30, limit: int = 500) -> list[dict]:
        """Lookups whose name contains `text`, newest first."""
        pattern = "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        return self._rows(
            "SELECT time, client, name, qtype, rcode, blocked FROM queries"
            " WHERE time >= ? AND name LIKE ? ESCAPE '\\' ORDER BY time DESC LIMIT ?",
            (self.clock() - days * DAY, pattern, limit),
        )


def safe_cell(value: object) -> str:
    """A crafted domain name or reason must not become a formula in a spreadsheet: a cell
    that starts like one gets a leading apostrophe (OWASP's advice for CSV injection)."""
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(FORMULA) else text


TIMES = ("time", "last", "first_seen", "last_seen")


def to_csv(rows: Iterable[dict], columns: list[str]) -> str:
    """Times as UTC dates a spreadsheet can read, not seconds since 1970."""
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(columns)
    for row in rows:
        writer.writerow([safe_cell(utc(row.get(c)) if c in TIMES else row.get(c)) for c in columns])
    return out.getvalue()


def utc(seconds: float | None) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(seconds)) if seconds else ""


def check_allowable(domain: str) -> str:
    name = normalise(domain.strip())
    if not valid_name(name):
        raise AllowError(f"{domain!r} isn't a domain name")
    if registered_domain(name) is None:  # com, co.uk: allowing it would unblock everything
        raise AllowError(f"{name} is a public suffix; allow a domain under it instead")
    return name


def allow(
    allowlist: Path,
    domain: str,
    audit: Path,
    client: str,
    clock: Callable[[], float] = time.time,
) -> bool:
    """Add the domain to the allowlist file. False if it was already there. The new file is
    written next to the old one and renamed over it, so the DNS server never reads half a
    file, and a crash leaves the old one."""
    name = check_allowable(domain)
    with _allowing:
        try:
            text = allowlist.read_text(encoding="utf-8")
        except FileNotFoundError:
            text = ""
        listed = {normalise(line.split("#", 1)[0].strip()) for line in text.splitlines()}
        if name in listed:
            return False
        when = time.strftime("%Y-%m-%d %H:%M", time.gmtime(clock()))
        if text and not text.endswith("\n"):
            text += "\n"
        text += f"{name}  # allowed in the admin page from {client}, {when} UTC\n"
        tmp = allowlist.with_name(allowlist.name + ".tmp")
        with open(tmp, "w", encoding="utf-8") as file:
            file.write(text)
            file.flush()
            os.fsync(file.fileno())
        os.replace(tmp, allowlist)
        record(audit, {"time": clock(), "who": "admin", "from": client, "allowed": name})
    return True


def record(audit: Path, entry: dict) -> None:
    """Who did what and when, one JSON line each, in a file only its owner can read."""
    fd = os.open(audit, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as file:
        file.write(json.dumps(entry) + "\n")
