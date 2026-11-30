import socket
import struct
import threading
from collections.abc import Callable

import pytest

from app.forwarder import Forwarder, covering_soa, on_the_chain
from app.message import Header, Message, Question, Rcode, Record, Type, encode_name

Reply = Callable[[Message], Message | None]


class FakeUpstream:
    """A resolver on a local port that answers with whatever `reply` builds."""

    def __init__(self, reply: Reply):
        self.reply = reply
        self.queries: list[Message] = []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.address = self.sock.getsockname()
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try:
                packet, client = self.sock.recvfrom(512)
            except OSError:
                return
            query = Message.parse(packet)
            self.queries.append(query)
            reply = self.reply(query)
            if reply is not None:
                self.sock.sendto(reply.to_bytes(), client)

    def close(self):
        self.sock.close()


def a(name, last=1, ttl=300):
    return Record(name, Type.A, 1, ttl, bytes([192, 0, 2, last]))


def cname(name, target, ttl=300):
    return Record(name, Type.CNAME, 1, ttl, encode_name(target))


def soa(zone, minimum=60):
    data = encode_name("ns." + zone) + encode_name("h." + zone)
    return Record(zone, Type.SOA, 1, 3600, data + struct.pack("!5I", 1, 2, 3, 4, minimum))


def answering(*records, rcode=Rcode.NOERROR, authorities=(), tc=False) -> Reply:
    def reply(query):
        header = Header(id=query.header.id, qr=True, ra=True, rcode=rcode, tc=tc)
        return Message(header, query.questions, list(records), list(authorities))

    return reply


@pytest.fixture
def upstreams():
    made = []

    def make(reply):
        made.append(FakeUpstream(reply))
        return made[-1]

    yield make
    for upstream in made:
        upstream.close()


def test_an_answer_is_forwarded_then_served_from_the_cache(upstreams):
    up = upstreams(answering(a("example.com")))
    forwarder = Forwarder([up.address])
    for _ in range(3):
        answer = forwarder.resolve(Question("example.com"))
        assert answer.rcode == Rcode.NOERROR and answer.answers[0].data == bytes([192, 0, 2, 1])
    assert len(up.queries) == 1


def test_records_off_the_chain_are_dropped_and_never_cached(upstreams):
    poison = a("bank.test", last=66)
    up = upstreams(answering(a("example.com"), poison))
    forwarder = Forwarder([up.address])
    answer = forwarder.resolve(Question("example.com"))
    assert answer.answers == [a("example.com")]
    assert forwarder.cache.get("bank.test", Type.A) is None


def test_a_cname_chain_is_kept_in_order_whatever_order_it_arrives_in(upstreams):
    chain = [
        a("edge.cdn.test"),
        cname("www.example.com", "cdn.test"),
        cname("cdn.test", "edge.cdn.test"),
    ]
    up = upstreams(answering(*chain))
    answer = Forwarder([up.address]).resolve(Question("www.example.com"))
    assert [r.name for r in answer.answers] == ["www.example.com", "cdn.test", "edge.cdn.test"]


def test_a_cname_loop_from_upstream_ends(upstreams):
    up = upstreams(answering(cname("x.test", "y.test"), cname("y.test", "x.test")))
    answer = Forwarder([up.address]).resolve(Question("x.test"))
    assert len(answer.answers) <= 9


def test_servfail_truncated_or_silent_upstreams_are_skipped(upstreams):
    broken = upstreams(answering(rcode=Rcode.SERVFAIL))
    truncated = upstreams(answering(tc=True))
    silent = upstreams(lambda query: None)
    good = upstreams(answering(a("example.com")))
    forwarder = Forwarder(
        [broken.address, truncated.address, silent.address, good.address], timeout=0.3
    )
    assert forwarder.resolve(Question("example.com")).rcode == Rcode.NOERROR
    assert [len(u.queries) for u in (broken, truncated, silent, good)] == [1, 1, 1, 1]


def test_no_working_upstream_is_servfail_and_not_cached(upstreams):
    up = upstreams(answering(rcode=Rcode.REFUSED))
    forwarder = Forwarder([up.address])
    assert forwarder.resolve(Question("example.com")).rcode == Rcode.SERVFAIL
    assert forwarder.resolve(Question("example.com")).rcode == Rcode.SERVFAIL
    assert len(up.queries) == 2


def test_nxdomain_is_cached_with_the_right_soa_only(upstreams):
    up = upstreams(
        answering(rcode=Rcode.NXDOMAIN, authorities=[soa("other.test"), soa("example.com")])
    )
    forwarder = Forwarder([up.address])
    answer = forwarder.resolve(Question("nope.example.com"))
    assert answer.rcode == Rcode.NXDOMAIN and [r.name for r in answer.authorities] == [
        "example.com"
    ]
    forwarder.resolve(Question("nope.example.com"))
    assert len(up.queries) == 1


def test_the_soa_must_cover_the_end_of_the_chain():
    records = [soa("example.com"), soa("cdn.test")]
    assert [r.name for r in covering_soa("edge.cdn.test", records)] == ["cdn.test"]
    assert covering_soa("evil.test", records) == []


def test_asking_for_the_cname_itself_stops_at_it():
    records = [cname("www.example.com", "cdn.test"), a("cdn.test")]
    kept = on_the_chain(Question("www.example.com", Type.CNAME), records)
    assert kept == [records[0]]


def test_at_least_one_upstream_is_required():
    with pytest.raises(ValueError):
        Forwarder([])
