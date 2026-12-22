"""Threat feeds: download, check, keep the last good copy (docs/SENSOR.md, S4)."""

import hashlib
import ipaddress
import json
import os
import re
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from app.policy import DomainList, normalise, parse_list, suffixes, valid_name

# Checked for licence before being added; source and licence are in the README.
KNOWN_FEEDS = {
    # malware-filter's mirror of URLhaus (abuse.ch): malware download hosts. CC0 and MIT.
    "urlhaus-filter": "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains.txt",
    # CERT Polska's warning list: phishing and scam domains. Any use allowed, commercial too.
    "cert-pl": "https://hole.cert.pl/domains/v2/domains.txt",
}
FEED_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")  # also its file name, so nothing like ../
MAX_BYTES = 50 * 2**20
TIMEOUT = 30.0
MAX_BAD_SHARE = 0.10  # more bad lines than this and the format has probably changed
MAX_CHANGE = 0.5  # refuse a feed that shrinks or grows by more than half at once
# the address column of a hosts-format line (text to match, not an address to bind)
SINKS = {"0.0.0.0", "127.0.0.1", "::", "::1"}  # noqa: S104
HOSTS_BOILERPLATE = {"localhost", "localhost.localdomain", "local", "broadcasthost"}
NEVER_BLOCK = Path(__file__).with_name("never_block.txt")


class FeedError(Exception):
    """A download or an update refused, with the reason in words."""


class HttpsOnly(urllib.request.HTTPRedirectHandler):
    """Follow redirects only to HTTPS: a redirect to plain HTTP would let anyone on the path
    rewrite the feed."""

    schemes: tuple[str, ...] = ("https",)

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme not in self.schemes:
            raise FeedError(f"refused a redirect to {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download(
    url: str,
    max_bytes: int = MAX_BYTES,
    timeout: float = TIMEOUT,
    schemes: tuple[str, ...] = ("https",),
) -> bytes:
    """The feed's bytes, or FeedError. `schemes` is widened only by tests, for a local server."""
    if urllib.parse.urlsplit(url).scheme not in schemes:
        raise FeedError(f"{url}: feeds are fetched over HTTPS only")
    redirects = type("Redirects", (HttpsOnly,), {"schemes": schemes})
    opener = urllib.request.build_opener(redirects)
    # the scheme was checked above, and redirects are checked by HttpsOnly
    request = urllib.request.Request(url, headers={"User-Agent": "dns-server-python feeds"})  # noqa: S310
    try:
        with opener.open(request, timeout=timeout) as response:
            length = response.headers.get("Content-Length")
            if length and length.isdigit() and int(length) > max_bytes:
                raise FeedError(f"{url}: {int(length):,} bytes is over the {max_bytes:,} byte cap")
            data = response.read(max_bytes + 1)
    except (urllib.error.URLError, OSError, ValueError) as error:
        raise FeedError(f"{url}: download failed: {error}") from None
    if len(data) > max_bytes:
        raise FeedError(f"{url}: over the {max_bytes:,} byte cap")
    return data


def is_address(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def parse_feed(text: str) -> DomainList:
    """One domain per line, or hosts format (`0.0.0.0 evil.example`). IP addresses are
    skipped and counted: nobody looks one up, so DNS can't block it. Anything else is a bad
    line, counted and skipped."""
    names = set()
    bad = []
    addresses = 0
    for number, line in enumerate(text.splitlines(), start=1):
        fields = line.split("#", 1)[0].split()
        if not fields:
            continue
        if len(fields) == 2 and fields[0] in SINKS:
            fields = fields[1:]
        name = normalise(fields[0]) if len(fields) == 1 else ""
        if name in HOSTS_BOILERPLATE:
            continue
        if is_address(name):
            addresses += 1
        elif valid_name(name):
            names.add(name)
        else:
            bad.append(number)
    return DomainList(frozenset(names), tuple(bad), addresses)


def load_never_block(path: Path = NEVER_BLOCK) -> frozenset[str]:
    return parse_list(path.read_text(encoding="utf-8")).names


def few(names: list[str], shown: int = 5) -> str:
    more = f" and {len(names) - shown} more" if len(names) > shown else ""
    return ", ".join(names[:shown]) + more


def check_feed(listed: DomainList, previous: frozenset[str] | None, never: frozenset[str]) -> None:
    """Raise FeedError if this update shouldn't replace the last good copy."""
    names = listed.names
    if not names:
        only = f" (only {listed.addresses:,} IP addresses)" if listed.addresses else ""
        raise FeedError(f"no domain names in it{only}")
    lines = len(names) + len(listed.bad_lines)
    if len(listed.bad_lines) > MAX_BAD_SHARE * lines:
        raise FeedError(
            f"{len(listed.bad_lines):,} of {lines:,} lines aren't domain names "
            f"(line {listed.bad_lines[0]} first); has the format changed?"
        )
    tlds = sorted(n for n in names if "." not in n)
    if tlds:
        raise FeedError(f"lists whole top-level domains: {few(tlds)}")
    hits = sorted(n for n in never if any(p in names for p in suffixes(n)))
    if hits:
        raise FeedError(f"would block names that must resolve: {few(hits)}")
    if previous:
        ratio = len(names) / len(previous)
        if not 1 - MAX_CHANGE <= ratio <= 1 + MAX_CHANGE:
            raise FeedError(
                f"went from {len(previous):,} to {len(names):,} names at once; "
                "more than half changed"
            )


@dataclass(frozen=True)
class Stored:
    names: frozenset[str]
    fetched: float  # seconds since the epoch


class FeedStore:
    """The last good copy of each feed, one file of names and one of facts about it."""

    def __init__(self, folder: Path):
        self.folder = folder

    def save(self, name: str, url: str, names: frozenset[str], fetched: float) -> None:
        self.folder.mkdir(parents=True, exist_ok=True)
        body = "".join(f"{n}\n" for n in sorted(names)).encode()
        facts = {
            "url": url,
            "fetched": fetched,
            "names": len(names),
            "sha256": hashlib.sha256(body).hexdigest(),
        }
        # names first: a crash between the two leaves facts that don't match, caught on load
        self._replace(self.folder / f"{name}.txt", body)
        self._replace(self.folder / f"{name}.json", json.dumps(facts, indent=1).encode())

    def load(self, name: str) -> Stored | None:
        """The stored copy, or None if there's none or it doesn't match its facts."""
        try:
            body = (self.folder / f"{name}.txt").read_bytes()
            facts = json.loads((self.folder / f"{name}.json").read_text(encoding="utf-8"))
            if hashlib.sha256(body).hexdigest() != facts["sha256"]:
                return None
            return Stored(parse_list(body.decode()).names, float(facts["fetched"]))
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def _replace(self, path: Path, data: bytes) -> None:
        """Write aside, then rename over: a reader sees the old file or the new, never half."""
        fd, temp = tempfile.mkstemp(dir=self.folder, prefix=f".{path.name}.")
        try:
            with os.fdopen(fd, "wb") as file:
                file.write(data)
            os.replace(temp, path)
        except BaseException:
            Path(temp).unlink(missing_ok=True)
            raise


def update(
    name: str,
    url: str,
    store: FeedStore,
    previous: frozenset[str] | None,
    never: frozenset[str],
    get=download,
    clock=time.time,
) -> DomainList:
    """Fetch, check and store one feed; what it lists, or FeedError with why not."""
    try:
        text = get(url).decode("utf-8")
    except UnicodeDecodeError:
        raise FeedError("not UTF-8 text") from None
    listed = parse_feed(text)
    check_feed(listed, previous, never)
    store.save(name, url, listed.names, clock())
    return listed
