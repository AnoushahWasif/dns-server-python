"""Which names to block, and why (docs/SENSOR.md, S1 to S3)."""

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

MAX_NAME = 253  # in text form, without the trailing dot
# Letters, digits, hyphens and underscores (_dmarc, _sip). No hyphen at either end.
LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")


@dataclass(frozen=True)
class Block:
    source: str  # the list it came from, e.g. "local"
    entry: str  # the listed name that matched: the name asked, or a parent of it

    def __str__(self) -> str:
        return f"{self.entry} is on the {self.source} list"


@dataclass(frozen=True)
class DomainList:
    names: frozenset[str]
    bad_lines: tuple[int, ...]  # line numbers that weren't a domain name
    addresses: int = 0  # IP addresses skipped: DNS can't block those


def normalise(name: str) -> str:
    return name.lower().rstrip(".")


def valid_name(name: str) -> bool:
    return 0 < len(name) <= MAX_NAME and all(LABEL.fullmatch(x) for x in name.split("."))


def parse_list(text: str) -> DomainList:
    """One domain per line; `#` starts a comment. A bad line is skipped and its number kept,
    never guessed at: `*.example.com` or a URL could mean several things."""
    names = set()
    bad = []
    for number, line in enumerate(text.splitlines(), start=1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        name = normalise(line)
        if valid_name(name):
            names.add(name)
        else:
            bad.append(number)
    return DomainList(frozenset(names), tuple(bad))


def load_list(path: Path) -> DomainList:
    """Raises OSError if the file can't be read, UnicodeDecodeError if it isn't UTF-8."""
    return parse_list(path.read_text(encoding="utf-8"))


def suffixes(name: str) -> list[str]:
    """The name and each parent: a.b.example -> a.b.example, b.example, example."""
    labels = name.split(".")
    return [".".join(labels[i:]) for i in range(len(labels))]


class Policy:
    """Blocks a listed name and everything under it, unless the name or a parent is on the
    allowlist: an allow always wins, whatever a list says."""

    def __init__(self, blocklists: dict[str, frozenset[str]], allowlist: frozenset[str]):
        self._blocked: dict[str, str] = {}
        for source, names in blocklists.items():
            for name in names:
                self._blocked.setdefault(name, source)
        self._allowed = allowlist

    @property
    def blocked_count(self) -> int:
        return len(self._blocked)

    @property
    def allowed_count(self) -> int:
        return len(self._allowed)

    def allows(self, name: str) -> bool:
        """True if the name or a parent is on the allowlist."""
        return any(p in self._allowed for p in suffixes(normalise(name)))

    def check(self, name: str) -> Block | None:
        name = normalise(name)
        if not name:
            return None  # the root
        parents = suffixes(name)
        if any(p in self._allowed for p in parents):
            return None
        for p in parents:  # most specific first, so the reason names the closest entry
            if (source := self._blocked.get(p)) is not None:
                return Block(source, p)
        return None


class Rules(Protocol):
    """What the server asks: a Policy, or a LivePolicy that wraps one."""

    def check(self, name: str) -> Block | None: ...

    def allows(self, name: str) -> bool: ...


class LivePolicy:
    """A Policy that can be replaced while queries are being answered. Replacing it is one
    assignment, so a lookup sees the old rules or the new ones, never half of each."""

    def __init__(self, policy: Policy):
        self.current = policy

    def check(self, name: str) -> Block | None:
        return self.current.check(name)

    def allows(self, name: str) -> bool:
        return self.current.allows(name)
