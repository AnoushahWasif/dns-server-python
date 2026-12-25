"""The detector: every minute, the DGA model and the tunnelling rules over the newest rows of
the query log, findings into its flags table (docs/SENSOR.md, S7). It runs beside the server
and never touches the answer path; if it fails, DNS carries on.
"""

import logging
import sqlite3
import threading
import time
from collections import defaultdict
from collections.abc import Callable
from pathlib import Path

from app.detect import tunnel
from app.detect.model import Model
from app.detect.psl import registered_domain, under_private_suffix
from app.querylog import SCHEMA_VERSION, Flag, LogError, save_flags

log = logging.getLogger("dns")

EVERY = 60.0  # seconds between runs over the last 10 minutes
DAY_EVERY = 3600.0  # seconds between runs over the last day
MAX_ROWS = 500_000  # per window; more than a home network makes in a day
BURST = 3  # made-up looking names that don't exist, from one device in 10 minutes
NXDOMAIN = 3
MAX_CACHE = 100_000


class Detector:
    def __init__(
        self,
        path: Path,
        model: Model | None,
        never: frozenset[str] = frozenset(),
        clock: Callable[[], float] = time.time,
        max_rows: int = MAX_ROWS,
    ):
        self.model = model
        self.never = never
        self.clock = clock
        self.max_rows = max_rows
        self.next_day = 0.0
        self.reported: set[tuple[str, str, str, str]] = set()
        self.scores: dict[str, float | None] = {}
        self.db = self._open(path)

    @staticmethod
    def _open(path: Path) -> sqlite3.Connection:
        """Its own connection, opened on the log the server made; WAL lets it read while the
        log writer writes. It never creates or changes the schema."""
        try:
            db = sqlite3.connect(f"file:{path}?mode=rw", uri=True, check_same_thread=False)
            version = db.execute("PRAGMA user_version").fetchone()[0]
        except sqlite3.Error as error:
            raise LogError(f"detection can't open {path}: {error}") from None
        if version != SCHEMA_VERSION:
            db.close()
            raise LogError(f"detection needs schema {SCHEMA_VERSION}, {path} has {version}")
        return db

    def rows(self, since: float, until: float) -> list[tuple[str, str, int, int, str | None]]:
        found = self.db.execute(
            "SELECT client, name, qtype, rcode, blocked FROM queries"
            " WHERE time >= ? AND time < ? ORDER BY time DESC LIMIT ?",
            (since, until, self.max_rows + 1),
        ).fetchall()
        if len(found) > self.max_rows:
            log.warning("detection: over %d rows in the window; checked the newest", self.max_rows)
            found = found[: self.max_rows]
        return found

    def score(self, name: str) -> float | None:
        if self.model is None:
            return None
        if name not in self.scores:
            if len(self.scores) >= MAX_CACHE:
                self.scores.clear()
            self.scores[name] = self.model.score(name)
        return self.scores[name]

    def dga(self, rows: list) -> list[Flag]:
        """Two rules. A burst: one device asking for several made-up looking names that don't
        exist, which is what malware looking for its server does. And a single made-up looking
        name that does exist: worth a look, but the model's false alarms land here."""
        if self.model is None:
            return []
        missing: dict[str, dict[str, float]] = defaultdict(dict)
        resolved: dict[tuple[str, str], float] = {}
        for client, name, _qtype, rcode, blocked in rows:
            if blocked:  # already stopped, with its reason
                continue
            name = name.lower().rstrip(".")
            if "." not in name or name.rsplit(".", 1)[1] in tunnel.LOCAL:
                continue
            domain = registered_domain(name)
            score = self.score(domain) if domain else None
            if score is None or score < self.model.threshold:
                continue
            if rcode == NXDOMAIN:
                missing[client][domain] = score
            elif rcode == 0 and not under_private_suffix(domain):
                # a name under a private suffix (d1a2b3c4.cloudfront.net) that exists was
                # picked by the hosting company, often at random. Still scored in bursts:
                # DGAs on dynamic DNS (no-ip.org, ddns.net) ask for names that don't exist.
                resolved[client, domain] = score
        flags = []
        for client, domains in missing.items():
            if len(domains) >= BURST:
                top = sorted(domains, key=domains.get, reverse=True)
                flags.append(
                    Flag(
                        client,
                        "(several)",
                        "dga",
                        "burst/10m",
                        f"{len(domains)} made-up looking names that don't exist in 10 minutes, "
                        f"like {', '.join(top[:3])} (limit {BURST}). Malware looking for its "
                        "server does this.",
                        {"names": len(domains), "examples": top[:10]},
                    )
                )
        for (client, domain), score in resolved.items():
            flags.append(
                Flag(
                    client,
                    domain,
                    "dga",
                    "name",
                    f"{domain} looks made up (score {score:.3f}, limit "
                    f"{self.model.threshold:.3f}) and exists. Worth a look; short or "
                    "run-together real names score high too.",
                    {"score": round(score, 4), "threshold": self.model.threshold},
                )
            )
        return flags

    def tick(self) -> list[Flag]:
        now = self.clock()
        recent = self.rows(now - 600, now)
        flags = tunnel.find(((c, n, q) for c, n, q, _, _ in recent), tunnel.TEN_MINUTES, self.never)
        flags += self.dga(recent)
        if now >= self.next_day:
            day = self.rows(now - 86_400, now)
            flags += tunnel.find(((c, n, q) for c, n, q, _, _ in day), tunnel.ONE_DAY, self.never)
            self.next_day = now + DAY_EVERY
        if flags:
            save_flags(self.db, flags, now)
        for flag in flags:
            key = (flag.kind, flag.rule, flag.client, flag.domain)
            if key not in self.reported:
                self.reported.add(key)
                log.warning("flag: %s: %s", flag.client, flag.reason)
        return flags

    def run(self, stop: threading.Event, every: float = EVERY) -> None:
        while not stop.wait(every):
            try:
                self.tick()
            except sqlite3.Error as error:  # a locked or broken file: try again next time
                log.warning("detection: this run failed: %s", error)
            except Exception:  # a bug in one run must not end detection, or DNS
                log.exception("detection: this run failed")
        self.db.close()
