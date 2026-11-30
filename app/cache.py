"""Answers remembered for as long as their TTL allows, and no longer."""

import struct
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass

from app.message import Rcode, Record, Type
from app.zone import Answer

MAX_TTL = 86_400  # a day: a poisoned entry, if one ever gets in, can't stay for weeks


@dataclass(frozen=True)
class _Entry:
    rcode: int
    answers: tuple[Record, ...]
    authorities: tuple[Record, ...]
    stored: float
    expires: float


def negative_ttl(authorities: list[Record]) -> int | None:
    """How long a "no such name" or "no such type" may be remembered: the smaller of the SOA's
    TTL and its MINIMUM field (RFC 2308). None without an SOA: then it mustn't be cached."""
    for record in authorities:
        if record.type == Type.SOA and len(record.data) >= 20:
            (minimum,) = struct.unpack_from("!I", record.data, len(record.data) - 4)
            return min(record.ttl, minimum)
    return None


class Cache:
    def __init__(
        self,
        max_entries: int = 10_000,
        max_ttl: int = MAX_TTL,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.max_entries = max_entries
        self.max_ttl = max_ttl
        self.clock = clock
        self._entries: OrderedDict[tuple[str, int], _Entry] = OrderedDict()
        self._lock = threading.Lock()

    def __len__(self) -> int:
        return len(self._entries)

    def put(self, name: str, qtype: int, answer: Answer) -> None:
        if answer.rcode == Rcode.NOERROR and answer.answers:
            ttl = min(r.ttl for r in answer.answers)
        elif answer.rcode in (Rcode.NOERROR, Rcode.NXDOMAIN):
            ttl = negative_ttl(answer.authorities)
        else:
            return  # SERVFAIL and the rest: try again next time
        if ttl is None or ttl <= 0:
            return
        now = self.clock()
        entry = _Entry(
            answer.rcode,
            tuple(answer.answers),
            tuple(answer.authorities),
            now,
            now + min(ttl, self.max_ttl),
        )
        key = (name.lower(), qtype)
        with self._lock:
            self._entries[key] = entry
            self._entries.move_to_end(key)
            while len(self._entries) > self.max_entries:
                self._entries.popitem(last=False)  # the least recently used goes first

    def get(self, name: str, qtype: int) -> Answer | None:
        """The cached answer with TTLs counted down to what's left, or None."""
        key = (name.lower(), qtype)
        now = self.clock()
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return None
            if now >= entry.expires:
                del self._entries[key]
                return None
            self._entries.move_to_end(key)
        elapsed = int(now - entry.stored)
        left = int(entry.expires - now)

        def aged(records: tuple[Record, ...]) -> list[Record]:
            return [
                Record(r.name, r.type, r.cls, max(0, min(r.ttl - elapsed, left)), r.data)
                for r in records
            ]

        return Answer(Rcode(entry.rcode), aged(entry.answers), aged(entry.authorities))
