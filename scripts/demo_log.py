"""A made-up day in a query log, to try the admin page and the report without a network.

    python -m scripts.demo_log demo

It writes demo/queries.db: 24 hours of a generated household ending now, a tunnel in the
afternoon, an infected device asking for made-up names, and lookups blocked by a list. The
flags come from the real detector run over it, not from this script.
"""

import argparse
import random
import sqlite3
import sys
import time
from pathlib import Path

from app.main import build_detector
from app.querylog import QueryLog
from scripts import traffic

DAY = 86_400
STEP = 300  # seconds between detector runs; the server does one a minute
BLOCKED = ("ads-metrics.example", "login-verify.example", "free-prizes.example")


def rows(rng: random.Random, start: float) -> list[tuple]:
    """(time, client, name, qtype, rcode, blocked)"""
    found = [
        (start + t, client, name, qtype, 0, None)
        for t, client, name, qtype in traffic.normal_day(rng, hours=24.0)
    ]
    found += [
        (start + 17 * 3600 + t, client, name, qtype, 0, None)
        for t, client, name, qtype in traffic.dnscat2(rng, client="192.168.1.14", rate=2.0)
    ]
    for i in range(40):  # what a DGA does: many names, hardly any of them registered
        label = "".join(rng.choices("bcdfghjklmnpqrstvwxz0123456789", k=14))
        when = start + 20 * 3600 + 12 * i
        found.append((when, "192.168.1.12", f"{label}.com", 1, 3, None))
    for _ in range(400):
        name = rng.choice(BLOCKED)
        client = f"192.168.1.{rng.randrange(10, 18)}"
        reason = f"{name} is on the demo list"
        found.append((start + rng.random() * DAY, client, name, 1, 3, reason))
    return sorted(found)


def write(folder: Path, seed: int = 7, clock=time.time) -> Path:
    path = folder / "queries.db"
    if path.exists():  # it could be a real log
        raise FileExistsError(f"{path} is already there; give another folder")
    folder.mkdir(parents=True, exist_ok=True)
    QueryLog(path).close()
    end = clock()
    start = end - DAY
    with sqlite3.connect(path) as db:
        db.executemany(
            "INSERT INTO queries (time, client, name, qtype, rcode, blocked, transport)"
            " VALUES (?, ?, ?, ?, ?, ?, 'udp')",
            rows(random.Random(seed), start),
        )
    db.close()
    detector = build_detector(path)
    now = start
    detector.clock = lambda: now
    while now < end:
        now = min(now + STEP, end)
        detector.tick()
    return path


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m scripts.demo_log")
    parser.add_argument("folder", type=Path)
    args = parser.parse_args(argv)
    try:
        path = write(args.folder)
    except FileExistsError as error:
        sys.exit(str(error))
    print(f"wrote {path}")


if __name__ == "__main__":
    main()
