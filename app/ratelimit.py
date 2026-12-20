"""Response rate limiting for UDP: how a DNS server avoids being the gun in a reflection attack.

An attacker sends us small queries with the victim's address as the source, and we send the
replies to the victim. Spoofed sources usually rotate through a range, so the limit is per
network (/24 for IPv4, /56 for IPv6), not per address. Over the limit, some replies "slip"
out as empty truncated replies: a real client retries over TCP, which can't be spoofed, and
a victim gets a few tiny packets instead of full answers. The rest are dropped.

Like BIND's RRL, the limit is also keyed on the response, so a client asking for many
different names isn't limited as hard as a flood repeating one. A flood can't escape by
varying the name: every NXDOMAIN from one zone shares a bucket, every error shares one,
and all responses to a network together still have a wider cap.
"""

import ipaddress
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from enum import Enum

from app.message import FormatError, Message, Rcode, Type


class Decision(Enum):
    SEND = "send"
    SLIP = "slip"  # an empty truncated reply instead of the answer
    DROP = "drop"


def network_of(client: str) -> str:
    try:
        address = ipaddress.ip_address(client)
    except ValueError:
        return client
    prefix = 24 if address.version == 4 else 56
    return str(ipaddress.ip_network(f"{address}/{prefix}", strict=False))


def response_key(reply: bytes) -> str:
    """What a reply counts against, besides its client's network."""
    try:
        message = Message.parse(reply)
    except FormatError:
        return "error"
    rcode = message.header.rcode
    if rcode == Rcode.NXDOMAIN:
        # keyed on the zone, not the name: random names would each get a fresh bucket
        soa = [r.name for r in message.authorities if r.type == Type.SOA]
        return f"nxdomain {soa[0].lower()}" if soa else "nxdomain"
    if rcode != Rcode.NOERROR or not message.questions:
        return "error"
    question = message.questions[0]
    if message.answers:
        return f"answer {question.name.lower()} {question.type}"
    # no data or a referral: keyed on the zone or cut the authority names
    owner = message.authorities[0].name.lower() if message.authorities else question.name.lower()
    return f"empty {owner} {question.type}"


class RateLimiter:
    def __init__(
        self,
        rate: float = 20.0,
        burst: int = 40,
        slip: int = 2,
        all_rate: float = 0.0,
        max_buckets: int = 100_000,
        clock: Callable[[], float] = time.monotonic,
    ):
        """`rate` replies a second per network and response, with up to `burst` at once.
        `all_rate` (0: off) caps all responses to a network together, with a burst of the
        same number of seconds' worth. Over a limit, one reply in `slip` goes out truncated
        (0: never). At most `max_buckets` are tracked; the least recently used goes first."""
        if rate <= 0 or burst < 1 or all_rate < 0:
            raise ValueError("rate must be above 0, burst at least 1 and all_rate not below 0")
        self.rate = rate
        self.burst = burst
        self.slip = slip
        self.all_rate = all_rate
        self.all_burst = max(1.0, all_rate * burst / rate)
        self.max_buckets = max_buckets
        self.clock = clock
        # key -> [tokens, when they were counted, replies refused since the last one sent]
        self._buckets: OrderedDict[tuple[str, ...], list[float]] = OrderedDict()
        self._lock = threading.Lock()

    def __len__(self) -> int:
        return len(self._buckets)

    def _bucket(self, key: tuple[str, ...], rate: float, burst: float, now: float) -> list[float]:
        bucket = self._buckets.get(key) or [burst, now, 0]
        bucket[0] = min(burst, bucket[0] + (now - bucket[1]) * rate)
        bucket[1] = now
        self._buckets[key] = bucket
        self._buckets.move_to_end(key)
        return bucket

    def check(self, client: str, response: str | None = None) -> Decision:
        """Whether to send a reply to `client`. `response` is the reply's response_key;
        without one, every reply to the network shares a bucket."""
        network = network_of(client)
        now = self.clock()
        with self._lock:
            buckets = [self._bucket((network, response or ""), self.rate, self.burst, now)]
            if response is not None and self.all_rate:
                buckets.append(self._bucket((network,), self.all_rate, self.all_burst, now))
            empty = next((b for b in buckets if b[0] < 1), None)
            if empty is None:
                for bucket in buckets:
                    bucket[0] -= 1
                    bucket[2] = 0
                decision = Decision.SEND
            else:
                empty[2] += 1
                slipping = self.slip and empty[2] % self.slip == 0
                decision = Decision.SLIP if slipping else Decision.DROP
            while len(self._buckets) > self.max_buckets:
                self._buckets.popitem(last=False)
        return decision
