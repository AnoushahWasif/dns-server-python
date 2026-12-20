"""A small internet on loopback: a root, two TLDs and four zones, each a fake server on its
own 127.0.0.x address and the same port, answering from real zone files."""

import socket
import threading
from dataclasses import replace

import pytest

from app.message import Header, Message, Question, Rcode, Record, Type, encode_name
from app.resolver import MAX_REFERRALS, Resolver, _Budget
from app.zone import parse
from tests.fakes import FakeUpstream, a, authoritative, serving

ZONES = {
    "127.0.0.2": (
        ".",
        """$TTL 60
test. IN NS ns.nic.test.
ns.nic.test. IN A 127.0.0.3
alt. IN NS ns.nic.alt.
ns.nic.alt. IN A 127.0.0.6
""",
    ),
    "127.0.0.3": (
        "test",
        """$TTL 60
@ IN SOA ns.nic hostmaster 1 2 3 4 30
@ IN NS ns.nic
ns.nic IN A 127.0.0.3
example IN NS ns1.example
ns1.example IN A 127.0.0.4
other IN NS ns.other
ns.other IN A 127.0.0.5
noglue IN NS ns.provider.alt.
v6only IN NS ns.v6only
ns.v6only IN AAAA ::1
v6noglue IN NS ns6.provider.alt.
dual IN NS ns.dual
ns.dual IN A 127.0.0.8
ns.dual IN AAAA ::1
dead4 IN NS ns.dead4
ns.dead4 IN A 127.0.0.9
ns.dead4 IN AAAA ::1
badglue IN NS ns.badglue
""",
    ),
    "127.0.0.4": (
        "example.test",
        """$TTL 60
@ IN SOA ns1 hostmaster 1 2 3 4 30
@ IN NS ns1
ns1 IN A 127.0.0.4
www IN A 192.0.2.10
out IN CNAME www.other.test.
""",
    ),
    "127.0.0.5": ("other.test", "$TTL 60\n@ IN NS ns\nns IN A 127.0.0.5\nwww IN A 192.0.2.50\n"),
    "127.0.0.6": (
        "alt",
        "$TTL 60\n@ IN NS ns.nic\nns.nic IN A 127.0.0.6\nns.provider IN A 127.0.0.7\n"
        "ns6.provider IN AAAA ::1\n",
    ),
    "127.0.0.7": ("noglue.test", "$TTL 60\n@ IN NS ns.provider.alt.\nwww IN A 192.0.2.70\n"),
}


# Zones on an IPv6 nameserver at ::1, and one more IPv4 server, for the IPv6 tests only.
V6_ZONES = {
    "::1": [
        (origin, f"$TTL 60\n@ IN NS ns\nwww IN A 192.0.2.{last}\n")
        for origin, last in (("v6only.test", 60), ("v6noglue.test", 61), ("dual.test", 62))
    ]
    + [("dead4.test", "$TTL 60\n@ IN NS ns\nwww IN A 192.0.2.63\n")],
    "127.0.0.8": [("dual.test", "$TTL 60\n@ IN NS ns\nwww IN A 192.0.2.62\n")],
}


class Internet:
    def __init__(self, extra=None):
        # Every server needs the same free port on its own address; if another socket takes
        # it between the probe and the binds, start again with a new one.
        for _ in range(20):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                probe.bind(("127.0.0.2", 0))
                self.port = probe.getsockname()[1]
            self.servers = {}
            try:
                for ip, (origin, text) in ZONES.items():
                    zone = authoritative(parse(text, origin))
                    self.servers[ip] = FakeUpstream(zone, ip, self.port)
                for ip, zones in (extra or {}).items():
                    reply = serving(*((o, authoritative(parse(t, o))) for o, t in zones))
                    self.servers[ip] = FakeUpstream(reply, ip, self.port)
                return
            except OSError:
                self.close()
        raise RuntimeError("no port free on every loopback address")

    def resolver(self, **kwargs) -> Resolver:
        return Resolver(roots=("127.0.0.2",), port=self.port, timeout=0.5, **kwargs)

    def queries(self, ip: str) -> int:
        return len(self.servers[ip].queries)

    def replace(self, ip: str, reply) -> None:
        self.servers[ip].reply = reply

    def close(self):
        for server in self.servers.values():
            server.close()


@pytest.fixture
def net():
    internet = Internet()
    yield internet
    internet.close()


@pytest.fixture
def net6():
    if not socket.has_ipv6:
        pytest.skip("no IPv6 here")
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as probe:
            probe.bind(("::1", 0))
    except OSError:
        pytest.skip("no IPv6 loopback here")
    internet = Internet(V6_ZONES)
    yield internet
    internet.close()


def addresses(answer):
    return [".".join(map(str, r.data)) for r in answer.answers if r.type == Type.A]


def test_resolves_from_the_root_down(net):
    answer = net.resolver().resolve(Question("www.example.test"))
    assert answer.rcode == Rcode.NOERROR and addresses(answer) == ["192.0.2.10"]
    assert [net.queries(ip) for ip in ("127.0.0.2", "127.0.0.3", "127.0.0.4")] == [1, 1, 1]


def test_the_second_name_starts_from_the_cached_delegation(net):
    resolver = net.resolver()
    resolver.resolve(Question("www.example.test"))
    resolver.resolve(Question("ns1.example.test"))
    resolver.resolve(Question("www.other.test"))
    assert net.queries("127.0.0.2") == 1  # the root, only once
    assert net.queries("127.0.0.3") == 2  # the TLD, once per new zone under it


def test_a_cname_into_another_zone_is_followed_from_that_zone(net):
    answer = net.resolver().resolve(Question("out.example.test"))
    assert [r.type for r in answer.answers] == [Type.CNAME, Type.A]
    assert addresses(answer) == ["192.0.2.50"] and net.queries("127.0.0.5") == 1


def test_nameservers_without_glue_are_looked_up_first(net):
    answer = net.resolver().resolve(Question("www.noglue.test"))
    assert addresses(answer) == ["192.0.2.70"]
    assert net.queries("127.0.0.6") == 1  # alt. was asked for ns.provider.alt


def test_nxdomain_comes_back_with_the_zones_soa(net):
    answer = net.resolver().resolve(Question("missing.example.test"))
    assert answer.rcode == Rcode.NXDOMAIN
    assert [r.name for r in answer.authorities] == ["example.test"]


def test_answers_for_names_outside_the_servers_zone_are_not_believed(net):
    def poisoning(query):
        q = query.questions[0]
        cname = Record(q.name, Type.CNAME, 1, 60, encode_name("www.other.test"))
        forged = a("www.other.test", last=66)  # example.test has no say over other.test
        return Message(Header(id=query.header.id, qr=True, aa=True), [q], [cname, forged])

    net.replace("127.0.0.4", poisoning)
    resolver = net.resolver()
    answer = resolver.resolve(Question("out.example.test"))
    assert addresses(answer) == ["192.0.2.50"]  # asked other.test's own server instead
    assert resolver.cache.get("www.other.test", Type.A) is None  # the forgery never got in


def test_glue_outside_the_referring_zone_is_ignored(net):
    good = net.servers["127.0.0.3"].reply

    def tld(query):
        reply = good(query)
        # The .test server tries to plant an address for a name under .alt.
        planted = Record("ns.provider.alt", Type.A, 1, 60, bytes([6, 6, 6, 6]))
        return Message(reply.header, reply.questions, reply.answers, reply.authorities, [planted])

    net.replace("127.0.0.3", tld)
    resolver = net.resolver()
    assert addresses(resolver.resolve(Question("www.noglue.test"))) == ["192.0.2.70"]
    assert addresses(resolver.delegations.get("ns.provider.alt", Type.A)) == ["127.0.0.7"]


def test_a_referral_upwards_is_servfail_not_a_loop(net):
    def upwards(query):
        ns = Record("test", Type.NS, 1, 60, encode_name("ns.nic.test"))
        return Message(Header(id=query.header.id, qr=True), query.questions, [], [ns])

    net.replace("127.0.0.4", upwards)
    assert net.resolver().resolve(Question("www.example.test")).rcode == Rcode.SERVFAIL
    assert net.queries("127.0.0.4") == 1


def test_endless_referrals_downwards_stop_at_the_limit(net):
    def deeper(query):
        """Always refers one label further down, to itself."""
        name = query.questions[0].name.lower().split(".")
        asked_zone = getattr(deeper, "zone", "example.test").split(".")
        child = ".".join(name[len(name) - len(asked_zone) - 1 :])
        deeper.zone = child
        ns = Record(child, Type.NS, 1, 60, encode_name("ns." + child))
        glue = Record("ns." + child, Type.A, 1, 60, bytes([127, 0, 0, 4]))
        return Message(Header(id=query.header.id, qr=True), query.questions, [], [ns], [glue])

    net.replace("127.0.0.4", deeper)
    name = ".".join(f"l{i}" for i in range(40)) + ".example.test"
    assert net.resolver().resolve(Question(name)).rcode == Rcode.SERVFAIL
    assert net.queries("127.0.0.4") == MAX_REFERRALS - 2  # root and TLD took the first two


def test_a_dead_nameserver_is_servfail(net):
    net.replace("127.0.0.4", lambda query: None)
    resolver = Resolver(roots=("127.0.0.2",), port=net.port, timeout=0.2)
    assert resolver.resolve(Question("www.example.test")).rcode == Rcode.SERVFAIL


def test_identical_questions_in_flight_share_one_lookup(net):
    origin, text = ZONES["127.0.0.4"]
    net.replace("127.0.0.4", authoritative(parse(text, origin), delay=0.3))
    resolver = net.resolver()
    results = []
    threads = [
        threading.Thread(
            target=lambda: results.append(resolver.resolve(Question("www.example.test")))
        )
        for _ in range(8)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert [addresses(r) for r in results] == [["192.0.2.10"]] * 8
    assert net.queries("127.0.0.4") == 1


def test_upstream_queries_go_out_without_rd_and_in_mixed_case(net):
    net.resolver().resolve(Question("www.example.test"))
    (query,) = net.servers["127.0.0.4"].queries
    assert not query.header.rd and query.questions[0].name.lower() == "www.example.test"


def test_a_truncated_answer_is_fetched_again_over_tcp(net):
    origin, text = ZONES["127.0.0.4"]
    whole = authoritative(parse(text, origin))

    def truncated(query):
        reply = whole(query)
        return Message(replace(reply.header, tc=True), reply.questions)

    net.replace("127.0.0.4", truncated)
    net.servers["127.0.0.4"].serve_tcp(whole)
    answer = net.resolver().resolve(Question("www.example.test"))
    assert addresses(answer) == ["192.0.2.10"]
    assert len(net.servers["127.0.0.4"].tcp_queries) == 1


def test_glue_is_used_to_find_servers_but_never_served_as_an_answer(net):
    resolver = net.resolver()
    resolver.resolve(Question("www.example.test"))
    assert resolver.cache.get("ns1.example.test", Type.A) is None
    assert addresses(resolver.delegations.get("ns1.example.test", Type.A)) == ["127.0.0.4"]
    before = net.queries("127.0.0.4")
    answer = resolver.resolve(Question("ns1.example.test"))
    assert addresses(answer) == ["127.0.0.4"]
    assert net.queries("127.0.0.4") == before + 1  # asked the zone itself, not the glue


def test_a_zone_with_only_aaaa_glue_is_reached_over_ipv6(net6):
    answer = net6.resolver().resolve(Question("www.v6only.test"))
    assert answer.rcode == Rcode.NOERROR and addresses(answer) == ["192.0.2.60"]
    assert net6.queries("::1") == 1


def test_a_nameserver_with_only_an_ipv6_address_is_looked_up_by_aaaa(net6):
    answer = net6.resolver().resolve(Question("www.v6noglue.test"))
    assert addresses(answer) == ["192.0.2.61"]
    asked = [q.questions[0] for q in net6.servers["127.0.0.6"].queries]
    # A first, which has nothing, then AAAA
    assert [(q.name.lower(), q.type) for q in asked] == [
        ("ns6.provider.alt", Type.A),
        ("ns6.provider.alt", Type.AAAA),
    ]


def test_ipv4_is_tried_before_ipv6(net6):
    resolver = net6.resolver()
    for _ in range(5):  # the order within a family is random; across families it isn't
        resolver.cache = type(resolver.cache)()
        assert addresses(resolver.resolve(Question("www.dual.test"))) == ["192.0.2.62"]
    assert net6.queries("127.0.0.8") == 5 and net6.queries("::1") == 0


def test_a_dead_ipv4_nameserver_falls_back_to_ipv6(net6):
    answer = net6.resolver().resolve(Question("www.dead4.test"))  # nothing on 127.0.0.9
    assert addresses(answer) == ["192.0.2.63"] and net6.queries("::1") == 1


def test_aaaa_glue_of_the_wrong_size_or_out_of_bailiwick_is_ignored(net6):
    bad = [
        Record("ns.badglue.test", Type.AAAA, 1, 60, b"\x00" * 15),  # one byte short
        Record("ns.badglue.test", Type.A, 1, 60, b"\x7f\x00\x00\x01\x00"),
    ]
    stranger = Record("ns.badglue.test", Type.AAAA, 1, 60, bytes(15) + b"\x01")
    referral_ns = Record("badglue.test", Type.NS, 1, 60, encode_name("ns.badglue.test"))
    resolver = net6.resolver()
    servers = resolver._follow("test", "badglue.test", [referral_ns], bad, _Budget(), 4)
    assert servers == []
    # well-formed, but from a server for "alt", which has no say over test. names
    servers = resolver._follow("alt", "badglue.test", [referral_ns], [stranger], _Budget(), 4)
    assert servers == []
    good = resolver._follow("test", "badglue.test", [referral_ns], [stranger], _Budget(), 4)
    assert good == ["::1"]
