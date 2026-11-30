"""Response rate limiting for UDP: how a DNS server avoids being the gun in a reflection attack.

An attacker sends us small queries with the victim's address as the source, and we send the
replies to the victim. Spoofed sources usually rotate through a range, so the limit is per
network (/24 for IPv4, /56 for IPv6), not per address. Over the limit, some replies "slip"
out as empty truncated replies: a real client retries over TCP, which can't be spoofed, and
a victim gets a few tiny packets instead of full answers. The rest are dropped.
"""

import ipaddress
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from enum import Enum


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


class RateLimiter:
    def __init__(
        self,
        rate: float = 20.0,
        burst: int = 40,
        slip: int = 2,
        max_networks: int = 100_000,
        clock: Callable[[], float] = time.monotonic,
    ):
        """`rate` replies a second per network, with up to `burst` at once. Over the limit,
        one reply in `slip` goes out truncated (0: never). At most `max_networks` are
        tracked; the one heard from least recently is forgotten first."""
        if rate <= 0 or burst < 1:
            raise ValueError("rate must be above 0 and burst at least 1")
        self.rate = rate
        self.burst = burst
        self.slip = slip
        self.max_networks = max_networks
        self.clock = clock
        # network -> (tokens, when they were counted, replies refused since the last one sent)
        self._buckets: OrderedDict[str, tuple[float, float, int]] = OrderedDict()
        self._lock = threading.Lock()

    def __len__(self) -> int:
        return len(self._buckets)

    def check(self, client: str) -> Decision:
        network = network_of(client)
        now = self.clock()
        with self._lock:
            tokens, then, refused = self._buckets.get(network, (float(self.burst), now, 0))
            tokens = min(float(self.burst), tokens + (now - then) * self.rate)
            if tokens >= 1:
                decision, tokens, refused = Decision.SEND, tokens - 1, 0
            else:
                refused += 1
                slipping = self.slip and refused % self.slip == 0
                decision = Decision.SLIP if slipping else Decision.DROP
            self._buckets[network] = (tokens, now, refused)
            self._buckets.move_to_end(network)
            while len(self._buckets) > self.max_networks:
                self._buckets.popitem(last=False)
        return decision
