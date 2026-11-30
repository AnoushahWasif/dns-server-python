import struct
import threading

from app.cache import Cache, negative_ttl
from app.message import Rcode, Record, Type, encode_name
from app.zone import Answer


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def a(name="example.com", ttl=300, last=1):
    return Record(name, Type.A, 1, ttl, bytes([192, 0, 2, last]))


def soa(ttl=3600, minimum=60):
    data = encode_name("ns.example.com") + encode_name("h.example.com")
    return Record("example.com", Type.SOA, 1, ttl, data + struct.pack("!5I", 1, 2, 3, 4, minimum))


def test_an_answer_is_returned_with_its_ttl_counting_down():
    clock = Clock()
    cache = Cache(clock=clock)
    cache.put("example.com", Type.A, Answer(Rcode.NOERROR, [a(ttl=300)]))
    clock.now += 100
    (record,) = cache.get("EXAMPLE.com", Type.A).answers
    assert record.ttl == 200


def test_it_expires_at_the_smallest_ttl_in_the_answer():
    clock = Clock()
    cache = Cache(clock=clock)
    cache.put("example.com", Type.A, Answer(Rcode.NOERROR, [a(ttl=300), a(ttl=30, last=2)]))
    clock.now += 29
    assert [r.ttl for r in cache.get("example.com", Type.A).answers] == [1, 1]
    clock.now += 1
    assert cache.get("example.com", Type.A) is None and len(cache) == 0


def test_ttls_are_capped_at_a_day():
    clock = Clock()
    cache = Cache(clock=clock)
    cache.put("example.com", Type.A, Answer(Rcode.NOERROR, [a(ttl=2_000_000_000)]))
    assert cache.get("example.com", Type.A).answers[0].ttl == 86_400
    clock.now += 86_400
    assert cache.get("example.com", Type.A) is None


def test_nxdomain_is_cached_for_the_soa_minimum():
    clock = Clock()
    cache = Cache(clock=clock)
    cache.put("nope.example.com", Type.A, Answer(Rcode.NXDOMAIN, [], [soa(3600, 60)]))
    clock.now += 59
    assert cache.get("nope.example.com", Type.A).rcode == Rcode.NXDOMAIN
    clock.now += 1
    assert cache.get("nope.example.com", Type.A) is None


def test_negative_answers_without_an_soa_are_not_cached():
    cache = Cache()
    cache.put("nope.example.com", Type.A, Answer(Rcode.NXDOMAIN))
    cache.put("example.com", Type.TXT, Answer(Rcode.NOERROR))
    assert len(cache) == 0


def test_failures_and_zero_ttls_are_not_cached():
    cache = Cache()
    cache.put("example.com", Type.A, Answer(Rcode.SERVFAIL))
    cache.put("example.com", Type.AAAA, Answer(Rcode.NOERROR, [a(ttl=0)]))
    cache.put("example.com", Type.MX, Answer(Rcode.REFUSED, [a()]))
    assert len(cache) == 0


def test_the_least_recently_used_entry_goes_first_when_full():
    cache = Cache(max_entries=2)
    for name in ("one.test", "two.test"):
        cache.put(name, Type.A, Answer(Rcode.NOERROR, [a(name)]))
    cache.get("one.test", Type.A)  # one is now the most recently used
    cache.put("three.test", Type.A, Answer(Rcode.NOERROR, [a("three.test")]))
    assert cache.get("two.test", Type.A) is None
    assert cache.get("one.test", Type.A) and cache.get("three.test", Type.A)


def test_types_are_cached_separately():
    cache = Cache()
    cache.put("example.com", Type.A, Answer(Rcode.NOERROR, [a()]))
    assert cache.get("example.com", Type.AAAA) is None


def test_negative_ttl_needs_a_whole_soa():
    assert negative_ttl([soa(30, 600)]) == 30
    assert negative_ttl([a()]) is None
    short = Record("x", Type.SOA, 1, 60, b"\x00" * 10)
    assert negative_ttl([short]) is None


def test_many_threads_never_push_it_over_its_size():
    cache = Cache(max_entries=50)

    def work(n):
        for i in range(500):
            cache.put(f"{n}-{i}.test", Type.A, Answer(Rcode.NOERROR, [a(f"{n}-{i}.test")]))
            cache.get(f"{n}-{i - 1}.test", Type.A)

    threads = [threading.Thread(target=work, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(cache) == 50
