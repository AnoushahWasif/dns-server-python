"""Tunnelling rules: data hidden in query names, per device and domain over a window
(docs/SENSOR.md, S7).

A tunnel has to put its data somewhere, and in DNS that is the name: many different names
under one domain, often long and encoded, often asking for record types that carry data back
(TXT, NULL). Each rule says which numbers crossed which line, so a person can judge the flag.
Two windows: 10 minutes for a tunnel in use, a day for one leaking slowly.
"""

import math
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from app.detect.psl import registered_domain
from app.querylog import Flag

NEVER_FLAG = Path(__file__).with_name("never_flag.txt")
# Record types that carry data back. A, AAAA, HTTPS, PTR and the like are what devices ask
# for all day.
DATA_TYPES = {10: "NULL", 16: "TXT", 15: "MX", 25: "KEY", 33: "SRV", 65399: "PRIVATE"}
LOCAL = ("local", "lan", "home", "internal", "localdomain", "arpa")
LONG = 52  # characters in front of the registered domain; tunnels fill names to carry more


@dataclass(frozen=True)
class Limits:
    tag: str  # in the rule name, so the same rule over two windows makes two flags
    window: str  # in words, for the reason
    names: int  # distinct names under one domain
    long_names: int  # distinct names with LONG or more characters in front of the domain
    data_queries: int  # distinct names asked for with a data-carrying type


TEN_MINUTES = Limits("10m", "10 minutes", names=300, long_names=20, data_queries=30)
ONE_DAY = Limits("1d", "a day", names=2000, long_names=100, data_queries=200)


@dataclass
class Stats:
    queries: int = 0
    names: set[str] = field(default_factory=set)
    data_names: set[str] = field(default_factory=set)
    types: Counter[str] = field(default_factory=Counter)

    @property
    def long_names(self) -> int:
        return sum(len(n) >= LONG for n in self.names)

    def numbers(self) -> dict:
        lengths = [len(n) for n in self.names]
        text = "".join(n.replace(".", "") for n in self.names)
        counts = Counter(text)
        bits = (
            -sum(c / len(text) * math.log2(c / len(text)) for c in counts.values()) if text else 0
        )
        return {
            "queries": self.queries,
            "names": len(self.names),
            "long_names": self.long_names,
            "data_queries": len(self.data_names),
            "longest": max(lengths, default=0),
            "mean_length": round(sum(lengths) / len(lengths), 1) if lengths else 0,
            "entropy": round(bits, 2),  # bits per character over all the names
            "types": dict(self.types.most_common(5)),
        }


def load_never_flag(path: Path = NEVER_FLAG) -> frozenset[str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    return frozenset(s for line in lines if (s := line.split("#", 1)[0].strip().lower()))


def type_name(qtype: int) -> str:
    return DATA_TYPES.get(qtype) or {1: "A", 28: "AAAA", 65: "HTTPS", 12: "PTR"}.get(
        qtype, f"TYPE{qtype}"
    )


def split(name: str) -> tuple[str, str] | None:
    """(the part in front, the registered domain), or None for names not worth looking at:
    local names, reverse lookups, and names with nothing in front of their domain."""
    name = name.lower().rstrip(".")
    if "." not in name or name.rsplit(".", 1)[1] in LOCAL:
        return None
    domain = registered_domain(name)
    if domain is None or name == domain:
        return None
    return name[: -len(domain) - 1], domain


def gather(rows: Iterable[tuple[str, str, int]], never: frozenset[str]) -> dict:
    """Stats per (client, domain) from (client, name, qtype) rows."""
    groups: dict[tuple[str, str], Stats] = defaultdict(Stats)
    for client, name, qtype in rows:
        parts = split(name)
        if parts is None:
            continue
        front, domain = parts
        if domain in never or any(domain.endswith("." + n) for n in never):
            continue
        stats = groups[client, domain]
        stats.queries += 1
        stats.names.add(front)
        stats.types[type_name(qtype)] += 1
        if qtype in DATA_TYPES:
            stats.data_names.add(front)
    return groups


def check(client: str, domain: str, stats: Stats, limits: Limits) -> list[Flag]:
    numbers = stats.numbers()
    found = []

    def flag(rule: str, reason: str) -> None:
        found.append(
            Flag(client, domain, "tunnel", rule, reason, {**numbers, "window": limits.window})
        )

    if stats.long_names >= limits.long_names:
        flag(
            f"long_names/{limits.tag}",
            f"{stats.long_names} different names of {LONG}+ characters under {domain} in "
            f"{limits.window} (limit {limits.long_names}). Data hidden in names looks like this.",
        )
    if len(stats.names) >= limits.names:
        flag(
            f"many_names/{limits.tag}",
            f"{len(stats.names)} different names under {domain} in {limits.window} "
            f"(limit {limits.names}).",
        )
    if len(stats.data_names) >= limits.data_queries:
        kinds = ", ".join(t for t in stats.types if t in DATA_TYPES.values())
        flag(
            f"data_records/{limits.tag}",
            f"{len(stats.data_names)} different names under {domain} asked for {kinds} records "
            f"in {limits.window} (limit {limits.data_queries}). These carry data back.",
        )
    return found


def find(rows: Iterable[tuple[str, str, int]], limits: Limits, never: frozenset[str]) -> list[Flag]:
    """Every rule that fires, for every device and domain in the rows of one window."""
    flags = []
    for (client, domain), stats in gather(rows, never).items():
        flags += check(client, domain, stats, limits)
    return flags
