"""What a person decided about each flag: a real find or a false alarm. The pilot's false-alarm
rate comes from these (docs/SENSOR.md, phase 7).

They live in their own append-only file of JSON lines rather than in the query log, so the admin
page keeps opening the log read-only. The last line for a flag wins. A flag is named by its unique
key (kind, rule, client, domain), not its row id, so a verdict still applies after retention
deletes the flag and the detector finds it again.
"""

import json
import logging
import os
import threading
import time
from collections.abc import Callable
from pathlib import Path

log = logging.getLogger("dns")

REAL = "real"
FALSE_ALARM = "false_alarm"
CLEAR = "clear"  # undo: back to not reviewed
CHOICES = (REAL, FALSE_ALARM, CLEAR)
KEY_FIELDS = ("kind", "rule", "client", "domain")
MAX_FIELD = 300  # longer than any name or rule the detector writes

Key = tuple[str, str, str, str]
_writing = threading.Lock()


class VerdictError(Exception):
    """The verdict can't be recorded, with why."""


def key_of(row: dict) -> Key:
    return tuple(str(row[f]) for f in KEY_FIELDS)  # type: ignore[return-value]


def save(
    path: Path,
    key: Key,
    verdict: str,
    by: str,
    clock: Callable[[], float] = time.time,
) -> None:
    if verdict not in CHOICES:
        raise VerdictError(f"unknown verdict {verdict!r}")
    if any(not part or len(part) > MAX_FIELD for part in key):
        raise VerdictError("not a flag")
    entry = dict(zip(KEY_FIELDS, key, strict=True))
    entry.update(time=clock(), verdict=verdict, by=by)
    with _writing:
        fd = os.open(path, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as file:
            file.write(json.dumps(entry) + "\n")


def load(path: Path | None) -> dict[Key, str]:
    """Each flag's latest verdict. A missing file means nothing reviewed yet. A line that
    doesn't parse (a crash mid-write, a hand edit) is skipped with a warning rather than
    losing every other verdict."""
    verdicts: dict[Key, str] = {}
    if path is None:
        return verdicts
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return verdicts
    bad = 0
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
            key = tuple(entry[f] for f in KEY_FIELDS)
            verdict = entry["verdict"]
        except (ValueError, KeyError, TypeError):
            bad += 1
            continue
        if verdict not in CHOICES or not all(isinstance(part, str) for part in key):
            bad += 1
            continue
        if verdict == CLEAR:
            verdicts.pop(key, None)  # type: ignore[arg-type]
        else:
            verdicts[key] = verdict  # type: ignore[index]
    if bad:
        log.warning("verdicts: skipped %d unreadable lines in %s", bad, path)
    return verdicts
