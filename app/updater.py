"""Keeps the policy current: feeds on a schedule, local list files when they change."""

import logging
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from app.feeds import FeedError, FeedStore, download, load_never_block, update
from app.policy import DomainList, LivePolicy, Policy, load_list

log = logging.getLogger("dns")

CHECK_EVERY = 10.0  # seconds between looks at the list files and the feed schedule
RETRY_AFTER = 1800.0  # a failed feed is tried again after this, or `every` if that's sooner


class ListProblem(Exception):
    """A local list that can't be used, with the reason in words."""


def read_list(path: Path) -> DomainList:
    """A block or allow list, or ListProblem. Some bad lines are a warning; a file with names
    in it but none valid is the wrong format, and using it would quietly block nothing."""
    try:
        listed = load_list(path)
    except (OSError, UnicodeDecodeError) as error:
        raise ListProblem(f"can't read {path}: {error}") from None
    if listed.bad_lines and not listed.names:
        raise ListProblem(
            f"{path}: none of its {len(listed.bad_lines)} lines is a domain name "
            f"(line {listed.bad_lines[0]} first); expected one domain per line"
        )
    if listed.bad_lines:
        shown = ", ".join(map(str, listed.bad_lines[:5]))
        more = "..." if len(listed.bad_lines) > 5 else ""
        log.warning("%s: skipped %d bad lines (%s%s)", path, len(listed.bad_lines), shown, more)
    return listed


def stamp(path: Path) -> tuple[int, int] | None:
    """What tells us a file changed: its modification time and size."""
    try:
        info = path.stat()
    except OSError:
        return None
    return info.st_mtime_ns, info.st_size


@dataclass
class Sources:
    blocklists: list[Path] = field(default_factory=list)
    allowlists: list[Path] = field(default_factory=list)
    feeds: dict[str, str] = field(default_factory=dict)  # name -> URL


class Updater:
    def __init__(
        self,
        sources: Sources,
        store: FeedStore,
        every: float = 6 * 3600.0,
        never: frozenset[str] | None = None,
        get: Callable[[str], bytes] = download,
        clock: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
    ):
        self.sources = sources
        self.store = store
        self.every = every
        self.never = load_never_block() if never is None else never
        self.get = get
        self.clock = clock
        self.monotonic = monotonic
        self.local: dict[str, frozenset[str]] = {}
        self.allowed: dict[Path, frozenset[str]] = {}
        self.feeds: dict[str, frozenset[str]] = {}
        self.stamps: dict[Path, tuple[int, int] | None] = {}
        self.due: dict[str, float] = {}
        self.live: LivePolicy | None = None

    def start(self) -> LivePolicy:
        """Read the local lists (ListProblem if one can't be used: better not to start than
        to start blocking less than asked) and the stored feed copies, so blocking works
        from the first query, even offline."""
        for path in self.sources.blocklists:
            self.local[path.stem] = read_list(path).names
            self.stamps[path] = stamp(path)
        for path in self.sources.allowlists:
            self.allowed[path] = read_list(path).names
            self.stamps[path] = stamp(path)
        now, wall = self.monotonic(), self.clock()
        for name in self.sources.feeds:
            stored = self.store.load(name)
            if stored is None:
                self.due[name] = now
                log.info("feed %s: no stored copy yet, fetching", name)
                continue
            self.feeds[name] = stored.names
            age = max(0.0, wall - stored.fetched)
            self.due[name] = now + max(0.0, self.every - age)
            log.info(
                "feed %s: %d names from a copy %.1f h old", name, len(stored.names), age / 3600
            )
        self.live = LivePolicy(self._policy())
        return self.live

    def run(self, stop: threading.Event) -> None:
        while True:
            try:
                self.tick()
            except Exception:  # the updater must outlive any one bad update
                log.exception("updating the block lists failed")
            if stop.wait(CHECK_EVERY):
                return

    def tick(self) -> None:
        changed = self._reload_changed_files()
        now = self.monotonic()
        for name, url in self.sources.feeds.items():
            if now >= self.due[name]:
                changed |= self._refresh(name, url)
        if changed and self.live is not None:
            self.live.current = self._policy()

    def _refresh(self, name: str, url: str) -> bool:
        previous = self.feeds.get(name)
        try:
            listed = update(name, url, self.store, previous, self.never, self.get, self.clock)
        except (FeedError, OSError) as error:
            kept = f"{len(previous):,} names" if previous else "nothing yet"
            log.warning("feed %s: kept the last good copy (%s): %s", name, kept, error)
            self.due[name] = self.monotonic() + min(self.every, RETRY_AFTER)
            return False
        self.due[name] = self.monotonic() + self.every
        names = self.feeds[name] = listed.names
        old = previous or frozenset()
        skipped = f", {listed.addresses:,} IP addresses skipped" if listed.addresses else ""
        added, removed = len(names - old), len(old - names)
        log.info(
            "feed %s: %s names (+%s, -%s)%s",
            name,
            f"{len(names):,}",
            f"{added:,}",
            f"{removed:,}",
            skipped,
        )
        return names != old

    def _reload_changed_files(self) -> bool:
        changed = False
        for path in [*self.sources.blocklists, *self.sources.allowlists]:
            now = stamp(path)
            if now == self.stamps[path]:
                continue
            self.stamps[path] = now
            try:
                names = read_list(path).names
            except ListProblem as error:
                log.warning("kept the previous rules: %s", error)
                continue
            if path in self.allowed:
                self.allowed[path] = names
            else:
                self.local[path.stem] = names
            log.info("reloaded %s: %d names", path, len(names))
            changed = True
        return changed

    def _policy(self) -> Policy:
        """Local lists first, so a block's reason names your own list when both have it."""
        policy = Policy({**self.local, **self.feeds}, frozenset().union(*self.allowed.values()))
        log.info("blocking %d names, allowing %d", policy.blocked_count, policy.allowed_count)
        return policy
