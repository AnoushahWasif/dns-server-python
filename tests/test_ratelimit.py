import threading

import pytest

from app.ratelimit import Decision, RateLimiter, network_of


class Clock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


def decisions(limiter, client, count):
    return [limiter.check(client) for _ in range(count)]


def test_a_burst_goes_through_then_replies_slip_and_drop_in_turn():
    limiter = RateLimiter(rate=1, burst=3, slip=2, clock=Clock())
    got = decisions(limiter, "198.51.100.7", 7)
    assert got == [Decision.SEND] * 3 + [Decision.DROP, Decision.SLIP, Decision.DROP, Decision.SLIP]


def test_tokens_come_back_at_the_rate():
    clock = Clock()
    limiter = RateLimiter(rate=4, burst=1, slip=0, clock=clock)
    assert decisions(limiter, "198.51.100.7", 2) == [Decision.SEND, Decision.DROP]
    clock.now += 0.25  # one token's worth (a binary fraction, so no rounding)
    assert decisions(limiter, "198.51.100.7", 2) == [Decision.SEND, Decision.DROP]
    clock.now += 60  # a long quiet spell refills only up to the burst
    assert decisions(limiter, "198.51.100.7", 2) == [Decision.SEND, Decision.DROP]


def test_addresses_in_one_network_share_a_bucket():
    limiter = RateLimiter(rate=1, burst=2, slip=0, clock=Clock())
    spoofed = [f"203.0.113.{i}" for i in range(1, 5)]  # a flood rotating through a /24
    assert [limiter.check(ip) for ip in spoofed] == [Decision.SEND] * 2 + [Decision.DROP] * 2
    assert limiter.check("192.0.2.1") == Decision.SEND  # another network is untouched


def test_ipv6_is_grouped_by_56():
    assert network_of("2001:db8:aa:bb00::1") == network_of("2001:db8:aa:bbff::9")
    assert network_of("2001:db8:aa:bb00::1") != network_of("2001:db8:aa:cc00::1")
    assert network_of("not-an-address") == "not-an-address"


def test_memory_is_bounded_by_forgetting_the_quietest_network():
    limiter = RateLimiter(max_networks=3, clock=Clock())
    for i in range(10):
        limiter.check(f"10.0.{i}.1")
    assert len(limiter) == 3


def test_bad_settings_are_refused():
    with pytest.raises(ValueError):
        RateLimiter(rate=0)
    with pytest.raises(ValueError):
        RateLimiter(burst=0)


def test_threads_never_get_more_than_the_burst():
    limiter = RateLimiter(rate=0.001, burst=50, slip=0)
    sent = []

    def flood():
        sent.extend(d for d in decisions(limiter, "198.51.100.1", 100) if d is Decision.SEND)

    threads = [threading.Thread(target=flood) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(sent) == 50
