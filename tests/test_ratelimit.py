import threading

import pytest

from app.message import Header, Message, Question, Rcode, Type
from app.ratelimit import Decision, RateLimiter, network_of, response_key
from tests.fakes import a, soa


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
    limiter = RateLimiter(max_buckets=3, clock=Clock())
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


def reply(name="www.example.com", qtype=Type.A, rcode=Rcode.NOERROR, answers=(), auth=()):
    header = Header(id=1, qr=True, rcode=rcode)
    return Message(header, [Question(name, qtype)], list(answers), list(auth)).to_bytes()


def test_answers_are_keyed_on_name_and_type_whatever_the_case():
    answer = reply(answers=[a("www.example.com")])
    assert response_key(answer) == f"answer www.example.com {Type.A}"
    shouted = reply("WWW.Example.COM", answers=[a("WWW.Example.COM")])
    assert response_key(shouted) == response_key(answer)  # case can't buy a fresh bucket
    assert response_key(reply("mail.example.com", answers=[a("mail.example.com")])) != (
        response_key(answer)
    )


def test_every_nxdomain_in_a_zone_shares_one_key():
    names = ["a1.example.com", "zz9.example.com", "x.y.example.com"]
    keys = {response_key(reply(n, rcode=Rcode.NXDOMAIN, auth=[soa("example.com")])) for n in names}
    assert keys == {"nxdomain example.com"}
    assert response_key(reply(rcode=Rcode.NXDOMAIN)) == "nxdomain"  # no SOA to go by


def test_errors_share_one_key_and_garbage_counts_as_one():
    assert response_key(reply(rcode=Rcode.REFUSED)) == "error"
    assert response_key(reply("other.test", rcode=Rcode.SERVFAIL)) == "error"
    assert response_key(b"\x00\x01") == "error"


def test_no_data_and_referrals_are_keyed_on_the_authority():
    nodata = reply("www.example.com", Type.AAAA, auth=[soa("example.com")])
    assert response_key(nodata) == f"empty example.com {Type.AAAA}"
    assert response_key(reply("www.example.com", Type.AAAA)) == f"empty www.example.com {Type.AAAA}"


def test_different_answers_to_one_network_have_their_own_buckets():
    limiter = RateLimiter(rate=1, burst=2, slip=0, clock=Clock())
    www, mail = f"answer www.example.com {Type.A}", f"answer mail.example.com {Type.A}"
    assert [limiter.check("192.0.2.1", www) for _ in range(3)] == [Decision.SEND] * 2 + [
        Decision.DROP
    ]
    assert limiter.check("192.0.2.1", mail) == Decision.SEND  # a normal client asking around


def test_the_wider_cap_stops_a_flood_rotating_through_names():
    limiter = RateLimiter(rate=1, burst=2, slip=0, all_rate=2, clock=Clock())
    assert limiter.all_burst == 4  # two seconds' worth, like the narrow burst
    got = [limiter.check("192.0.2.1", f"answer n{i}.example.com 1") for i in range(6)]
    assert got == [Decision.SEND] * 4 + [Decision.DROP] * 2
    assert limiter.check("198.51.100.1", "answer n0.example.com 1") == Decision.SEND


def test_a_refused_reply_takes_no_token_from_the_other_bucket():
    clock = Clock()
    limiter = RateLimiter(rate=1, burst=1, slip=0, all_rate=10, clock=clock)
    assert limiter.check("192.0.2.1", "error") == Decision.SEND
    for _ in range(20):  # a flood of one response, refused by its own bucket
        assert limiter.check("192.0.2.1", "error") == Decision.DROP
    assert limiter.check("192.0.2.1", "answer www.example.com 1") == Decision.SEND


def test_slips_are_counted_by_the_bucket_that_said_no():
    limiter = RateLimiter(rate=1, burst=1, slip=2, all_rate=1, clock=Clock())
    keys = [f"answer n{i}.example.com 1" for i in range(5)]
    got = [limiter.check("192.0.2.1", key) for key in keys]
    assert got == [Decision.SEND, Decision.DROP, Decision.SLIP, Decision.DROP, Decision.SLIP]


def test_a_negative_wider_rate_is_refused():
    with pytest.raises(ValueError):
        RateLimiter(all_rate=-1)
