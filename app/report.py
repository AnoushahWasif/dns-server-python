"""python -m app.report: the pilot's numbers as markdown, from the query log and the verdicts
file (docs/SENSOR.md, phase 7). Read-only, like the admin page.

python -m app.report --db queries.db --days 28 > pilot.md

A finding is one kind, device and domain, as on the admin page: a tunnel that sets off five rules
is one find, or one false alarm, not five. Days are UTC. A day with no lookups is still listed,
so a gap where the sensor was down shows.
"""

import argparse
import contextlib
import re
import sqlite3
import sys
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from app import verdicts
from app.querylog import SCHEMA_VERSION

DAY = 86_400
LIST = re.compile(r" is on the (.+) list$")


class ReportError(Exception):
    """The log can't be reported on, with why."""


@dataclass
class Day:
    lookups: int = 0
    devices: int = 0
    blocked: int = 0
    findings: Counter = field(default_factory=Counter)  # verdict (or "open") -> new findings


@dataclass
class Report:
    start: int  # first UTC day, as days since 1970
    days: dict[int, Day]
    rules: dict[tuple[str, str], Counter]  # (kind, rule) -> verdict -> flags
    lists: Counter  # block list -> blocked lookups
    devices: int


def gather(
    path: Path,
    verdicts_path: Path | None,
    days: int = 28,
    clock: Callable[[], float] = time.time,
) -> Report:
    if days < 1:
        raise ReportError("--days must be at least 1")
    if not path.exists():
        raise ReportError(f"{path} doesn't exist")
    today = int(clock() // DAY)
    start = today - days + 1
    since = start * DAY
    with contextlib.closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        try:
            version = db.execute("PRAGMA user_version").fetchone()[0]
        except sqlite3.DatabaseError as error:
            raise ReportError(f"{path} isn't a query log: {error}") from error
        if version != SCHEMA_VERSION:
            raise ReportError(
                f"{path} has schema {version}, this needs {SCHEMA_VERSION}; "
                "start the DNS server on it once to upgrade it"
            )
        report = Report(start, {d: Day() for d in range(start, today + 1)}, {}, Counter(), 0)
        for day, lookups, devices, blocked in db.execute(
            "SELECT CAST(time / ? AS INTEGER) AS day, COUNT(*), COUNT(DISTINCT client),"
            " COUNT(blocked) FROM queries WHERE time >= ? GROUP BY day",
            (DAY, since),
        ):
            if day in report.days:  # a clock set wrong can put rows in the future
                report.days[day] = Day(lookups, devices, blocked)
        report.devices = db.execute(
            "SELECT COUNT(DISTINCT client) FROM queries WHERE time >= ?", (since,)
        ).fetchone()[0]
        for reason, count in db.execute(
            "SELECT blocked, COUNT(*) FROM queries WHERE time >= ? AND blocked IS NOT NULL"
            " GROUP BY blocked",
            (since,),
        ):
            named = LIST.search(reason)
            report.lists[named.group(1) if named else "other"] += count
        marked = verdicts.load(verdicts_path)
        found: dict[tuple[str, str, str], tuple[float, set[str]]] = {}
        for kind, rule, client, domain, first_seen in db.execute(
            "SELECT kind, rule, client, domain, first_seen FROM flags"
        ):
            verdict = marked.get((kind, rule, client, domain), "open")
            earliest, given = found.get((kind, client, domain), (first_seen, set()))
            found[kind, client, domain] = min(earliest, first_seen), given | {verdict}
            if first_seen >= since:
                report.rules.setdefault((kind, rule), Counter())[verdict] += 1
        for first_seen, given in found.values():
            day = int(first_seen // DAY)
            if day in report.days:
                # rules that disagree: one fired after the verdict, so it needs another look
                report.days[day].findings[given.pop() if len(given) == 1 else "open"] += 1
    return report


def render(report: Report) -> str:
    days = report.days
    first, last = min(days), max(days)
    live = [d for d in days.values() if d.lookups]
    lookups = sum(d.lookups for d in days.values())
    blocked = sum(d.blocked for d in days.values())
    totals = sum((d.findings for d in days.values()), Counter())
    lines = [f"## Pilot, {date(first)} to {date(last)} (UTC)", ""]
    if not live:
        return "\n".join([*lines, "No lookups in this period.", ""])
    share = f"{blocked / lookups:.1%}"
    per_day = totals[verdicts.FALSE_ALARM] / len(live)
    lines += [
        f"- {len(live)} of {len(days)} days with lookups; {lookups:,} lookups from "
        f"{report.devices} devices",
        f"- {blocked:,} blocked ({share})",
        f"- {sum(totals.values())} findings: {totals[verdicts.REAL]} real, "
        f"{totals[verdicts.FALSE_ALARM]} false alarms, {totals['open']} not reviewed",
        f"- {per_day:.2f} false alarms a day (over days with lookups)",
        "",
        "### Per day",
        "",
        "| Day | Lookups | Devices | Blocked | New findings | Real | False alarms | Not reviewed |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for number, day in sorted(days.items()):
        f = day.findings
        lines.append(
            f"| {date(number)} | {day.lookups:,} | {day.devices} | {day.blocked:,} | "
            f"{sum(f.values())} | {f[verdicts.REAL]} | {f[verdicts.FALSE_ALARM]} | {f['open']} |"
        )
    lines += ["", "### Flags by rule", ""]
    if report.rules:
        lines += [
            "| Kind | Rule | Flags | Real | False alarms | Not reviewed |",
            "|---|---|---:|---:|---:|---:|",
        ]
        for (kind, rule), counts in sorted(report.rules.items()):
            lines.append(
                f"| {kind} | {cell(rule)} | {sum(counts.values())} | {counts[verdicts.REAL]} | "
                f"{counts[verdicts.FALSE_ALARM]} | {counts['open']} |"
            )
    else:
        lines.append("No flags.")
    lines += ["", "### Blocked, by list", ""]
    if report.lists:
        lines += ["| List | Lookups |", "|---|---:|"]
        lines += [f"| {cell(name)} | {n:,} |" for name, n in report.lists.most_common()]
    else:
        lines.append("Nothing blocked.")
    return "\n".join([*lines, ""])


def date(day: int) -> str:
    return time.strftime("%Y-%m-%d", time.gmtime(day * DAY))


def cell(text: str) -> str:
    """A list name or rule can't break the markdown table."""
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m app.report", allow_abbrev=False)
    parser.add_argument("--db", type=Path, required=True, help="the query log")
    parser.add_argument(
        "--verdicts", type=Path, help="the admin page's verdicts file (default: next to --db)"
    )
    parser.add_argument("--days", type=int, default=28, help="how many days back, today included")
    args = parser.parse_args(argv)
    try:
        report = gather(args.db, args.verdicts or args.db.with_name("verdicts.jsonl"), args.days)
    except ReportError as error:
        sys.exit(str(error))
    sys.stdout.write(render(report))


if __name__ == "__main__":
    main()
