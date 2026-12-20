import argparse
import ipaddress
import socket
import threading
from pathlib import Path

import pytest

from app.forwarder import Forwarder
from app.main import Limited, main, serve, upstream
from app.message import Header, Message, Question, Rcode, Type
from app.ratelimit import Decision, RateLimiter
from app.server import LOOPBACK, allowed, handle, truncated_reply
from app.zone import load, parse
from tests.fakes import a, answering

QUERY = Message(Header(id=0x1234, rd=True), [Question("example.com")]).to_bytes()


def reply_to(packet: bytes) -> Message:
    reply = handle(packet)
    assert reply is not None
    return Message.parse(reply)


def test_a_query_gets_a_reply_with_its_id_and_question():
    reply = reply_to(QUERY)
    assert reply.header.id == 0x1234 and reply.header.qr and reply.header.rd
    assert reply.questions == [Question("example.com")]
    assert reply.header.rcode == Rcode.REFUSED  # nothing to answer from yet


def test_a_broken_body_gets_formerr_with_the_same_id():
    reply = reply_to(QUERY[:-3])
    assert (reply.header.id, reply.header.rcode, reply.questions) == (0x1234, Rcode.FORMERR, [])


def test_a_packet_shorter_than_a_header_still_gets_formerr():
    assert reply_to(b"\x12\x34\x01").header.rcode == Rcode.FORMERR


def test_one_byte_or_nothing_gets_no_reply():
    assert handle(b"") is None and handle(b"\x01") is None


def test_replies_are_never_answered():
    reply = Message(Header(id=1, qr=True), [Question("example.com")]).to_bytes()
    assert handle(reply) is None


def test_other_opcodes_get_notimp():
    update = Message(Header(id=2, opcode=5), [Question("example.com")]).to_bytes()
    assert reply_to(update).header.rcode == Rcode.NOTIMP


def test_zero_or_two_questions_get_formerr():
    none = Message(Header(id=3)).to_bytes()
    two = Message(Header(id=4), [Question("a.com"), Question("b.com")]).to_bytes()
    assert reply_to(none).header.rcode == reply_to(two).header.rcode == Rcode.FORMERR


def test_the_server_answers_over_real_udp():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    threading.Thread(target=serve, args=("127.0.0.1", port), daemon=True).start()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(0.2)
        for _ in range(20):  # the server thread may not be bound yet
            client.sendto(QUERY, ("127.0.0.1", port))
            try:
                data, _ = client.recvfrom(512)
                break
            except (TimeoutError, ConnectionResetError):  # not listening yet
                continue
        else:
            raise AssertionError("no reply")
    assert Message.parse(data).header.id == 0x1234


class FlakySocket:
    """Fails each kind of call once, then serves one query, then stops the loop."""

    def __init__(self):
        self.calls = []
        self.incoming = [
            ConnectionResetError(),
            (QUERY, ("10.0.0.9", 53)),
            (QUERY, ("10.0.0.9", 53)),
        ]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def bind(self, address):
        pass

    def recvfrom(self, size):
        if not self.incoming:
            raise KeyboardInterrupt  # end of the script
        item = self.incoming.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def sendto(self, data, address):
        self.calls.append(data)
        if len(self.calls) == 1:
            raise OSError("network is unreachable")


def test_the_loop_survives_resets_and_failed_sends(monkeypatch):
    fake = FlakySocket()
    monkeypatch.setattr("app.main.socket.socket", lambda *a: fake)
    with pytest.raises(KeyboardInterrupt):
        serve("127.0.0.1", 2053, tcp=False)
    assert len(fake.calls) == 2  # the second reply went out after the first one failed


ZONE = load(Path(__file__).parent.parent / "examples" / "example.test.zone")


def ask(name: str, qtype: int = Type.A, qclass: int = 1) -> Message:
    query = Message(Header(id=9, rd=True), [Question(name, qtype, qclass)]).to_bytes()
    reply = handle(query, ZONE)
    assert reply is not None and len(reply) <= 512
    return Message.parse(reply)


def test_a_name_in_the_zone_gets_an_authoritative_answer():
    reply = ask("www.example.test")
    assert reply.header.aa and reply.header.rcode == Rcode.NOERROR and reply.header.rd
    assert [r.type for r in reply.answers] == [Type.CNAME, Type.A]


def test_the_question_comes_back_in_the_case_it_was_asked():
    reply = ask("WwW.eXample.TEST")
    assert reply.questions[0].name == "WwW.eXample.TEST"
    assert reply.answers[0].name == "WwW.eXample.TEST"


def test_a_missing_name_is_nxdomain_with_the_soa():
    reply = ask("missing.example.test")
    assert reply.header.aa and reply.header.rcode == Rcode.NXDOMAIN
    assert [r.type for r in reply.authorities] == [Type.SOA]


def test_names_outside_the_zone_are_refused_without_aa():
    reply = ask("example.com")
    assert reply.header.rcode == Rcode.REFUSED and not reply.header.aa


def test_any_is_declined():
    assert ask("example.test", Type.ANY).header.rcode == Rcode.NOTIMP


def test_other_classes_are_refused():
    assert ask("example.test", Type.A, qclass=3).header.rcode == Rcode.REFUSED  # CHAOS


def test_a_reply_too_big_for_udp_is_truncated_not_cut():
    big = parse(
        "$TTL 60\n" + "".join(f'@ IN TXT "{i:03d}{"x" * 200}"\n' for i in range(5)), "big.test"
    )
    query = Message(Header(id=5), [Question("big.test", Type.TXT)]).to_bytes()
    reply = Message.parse(handle(query, big))
    assert reply.header.tc and reply.answers == [] and reply.questions[0].name == "big.test"


def test_each_query_gets_one_log_line(monkeypatch, caplog):
    fake = FlakySocket()
    monkeypatch.setattr("app.main.socket.socket", lambda *a: fake)
    with caplog.at_level("INFO", logger="dns"), pytest.raises(KeyboardInterrupt):
        serve("127.0.0.1", 2053, ZONE, tcp=False)
    lines = [r.getMessage() for r in caplog.records if r.getMessage().startswith("10.0.0.9")]
    assert lines == ["10.0.0.9 example.com A REFUSED"] * 2


def forward(name, upstream, client="127.0.0.1", rd=True, allow=LOOPBACK, zone=None):
    query = Message(Header(id=11, rd=rd), [Question(name)]).to_bytes()
    forwarder = Forwarder([upstream.address], timeout=0.3)
    return Message.parse(handle(query, zone, forwarder, client, allow))


def test_an_allowed_client_gets_a_forwarded_answer_in_its_own_case(upstreams):
    up = upstreams(answering(a("example.com")))
    reply = forward("ExAmPle.COM", up)
    assert reply.header.rcode == Rcode.NOERROR and reply.header.ra and not reply.header.aa
    assert reply.answers[0].name == "ExAmPle.COM"


def test_other_clients_are_refused_recursion_and_told_so(upstreams):
    up = upstreams(answering(a("example.com")))
    reply = forward("example.com", up, client="203.0.113.5")
    assert reply.header.rcode == Rcode.REFUSED and not reply.header.ra
    assert up.queries == []  # nothing was sent upstream on its behalf


def test_without_rd_nothing_is_forwarded(upstreams):
    up = upstreams(answering(a("example.com")))
    assert forward("example.com", up, rd=False).header.rcode == Rcode.REFUSED
    assert up.queries == []


def test_the_zone_is_answered_for_anyone_and_never_forwarded(upstreams):
    up = upstreams(answering(a("example.test", last=99)))
    reply = forward("www.example.test", up, client="203.0.113.5", zone=ZONE)
    assert reply.header.aa and reply.answers[-1].data == bytes([192, 0, 2, 10])
    assert up.queries == []


def test_a_dead_upstream_is_servfail(upstreams):
    up = upstreams(lambda query: None)
    assert forward("example.com", up).header.rcode == Rcode.SERVFAIL


def test_allowed_networks():
    assert allowed("127.0.0.1", LOOPBACK) and allowed("::1", LOOPBACK)
    assert not allowed("10.0.0.1", LOOPBACK) and not allowed("not-an-ip", LOOPBACK)
    lan = (ipaddress.ip_network("192.168.1.0/24"),)
    assert allowed("192.168.1.40", lan) and not allowed("192.168.2.1", lan)


def test_a_flood_is_shed_not_queued(monkeypatch, caplog):
    """One worker means four slots: the rest of a burst is dropped while they're busy."""
    release = threading.Event()
    handled = []

    def slow_handle(packet, *args):
        release.wait(0.5)
        handled.append(packet)
        return None

    fake = FlakySocket()
    fake.incoming = [(QUERY, ("10.0.0.9", 53))] * 10
    monkeypatch.setattr("app.main.socket.socket", lambda *a: fake)
    monkeypatch.setattr("app.main.handle", slow_handle)
    with caplog.at_level("WARNING", logger="dns"), pytest.raises(KeyboardInterrupt):
        serve("127.0.0.1", 2053, workers=1, tcp=False)
    assert len(handled) == 4
    assert sum("busy" in r.getMessage() for r in caplog.records) == 6


@pytest.mark.parametrize(
    "text, expected",
    [("1.1.1.1", ("1.1.1.1", 53)), ("9.9.9.9:5353", ("9.9.9.9", 5353))],
)
def test_upstreams_are_ipv4_with_an_optional_port(text, expected):
    assert upstream(text) == expected


@pytest.mark.parametrize("text", ["dns.google", "1.1.1.1:dns", "::1", ""])
def test_upstream_hostnames_and_junk_are_refused(text):
    with pytest.raises(argparse.ArgumentTypeError):
        upstream(text)


def test_a_name_below_a_zone_cut_gets_a_referral():
    child = parse("$TTL 60\nshop IN NS ns.shop\nns.shop IN A 192.0.2.80\n", "parent.test")
    query = Message(Header(id=21), [Question("www.shop.parent.test")]).to_bytes()
    reply = Message.parse(handle(query, child))
    assert reply.header.rcode == Rcode.NOERROR and not reply.header.aa and reply.answers == []
    assert [r.type for r in reply.authorities] == [Type.NS]
    assert [r.name for r in reply.additionals] == ["ns.shop.parent.test"]


def test_forward_and_recursive_cannot_be_combined(capsys):
    with pytest.raises(SystemExit):
        main(["--forward", "1.1.1.1", "--recursive"])
    assert "not allowed with" in capsys.readouterr().err


def test_a_truncated_reply_carries_only_the_question():
    reply = Message.parse(truncated_reply(QUERY))
    assert reply.header.tc and reply.header.qr and reply.header.id == 0x1234
    assert reply.questions == [Question("example.com")] and reply.answers == []
    assert truncated_reply(b"junk") is None
    assert truncated_reply(Message(Header(id=1, qr=True)).to_bytes()) is None


class RecordingSocket(FlakySocket):
    def sendto(self, data, address):
        self.calls.append(data)


def test_a_flooding_client_gets_one_answer_then_slips_and_drops(monkeypatch):
    fake = RecordingSocket()
    fake.incoming = [(QUERY, ("203.0.113.9", 53))] * 5
    monkeypatch.setattr("app.main.socket.socket", lambda *a: fake)
    limiter = RateLimiter(rate=0.001, burst=1, slip=2)
    with pytest.raises(KeyboardInterrupt):
        serve("127.0.0.1", 2053, ZONE, tcp=False, workers=1, limiter=limiter)
    replies = [Message.parse(data) for data in fake.calls]
    # 1 answer, then drop, slip, drop, slip: three packets out of five
    assert [r.header.tc for r in replies] == [False, True, True]
    assert replies[0].header.rcode == Rcode.REFUSED  # example.com isn't in the zone


def test_rate_limiting_is_summed_up_in_the_log_not_logged_per_packet(caplog):
    clock = iter([0.0, 1.0, 2.0, 11.0, 12.0]).__next__
    limited = Limited(clock)
    with caplog.at_level("WARNING", logger="dns"):
        for decision in (Decision.DROP, Decision.SLIP, Decision.DROP, Decision.DROP):
            limited.count(decision)
    lines = [r.getMessage() for r in caplog.records]
    # The summary comes with the first event 10s after the last one, then counting restarts.
    assert lines == ["rate limited in the last 11s: 2 dropped, 1 sent truncated"]


def test_the_summary_comes_even_when_the_flood_has_stopped(caplog):
    clock = iter([0.0, 1.0, 30.0]).__next__
    limited = Limited(clock)
    with caplog.at_level("WARNING", logger="dns"):
        limited.count(Decision.DROP)  # at 1s: too soon to report
        limited.report_if_due()  # at 30s, from a normal reply
    assert [r.getMessage() for r in caplog.records] == [
        "rate limited in the last 30s: 1 dropped, 0 sent truncated"
    ]


def test_resolver_is_another_name_for_forward(monkeypatch):
    started = {}
    monkeypatch.setattr("app.main.serve", lambda *args, **kwargs: started.update(args=args))
    main(["--resolver", "127.0.0.1:5354"])
    forwarder = started["args"][3]
    assert forwarder.upstreams == [("127.0.0.1", 5354)]


def test_a_client_asking_around_is_not_limited_like_a_flood(monkeypatch):
    fake = RecordingSocket()
    names = ["www.example.test", "mail.example.test", "example.test"] * 2
    fake.incoming = [
        (Message(Header(id=i), [Question(n)]).to_bytes(), ("203.0.113.9", 53))
        for i, n in enumerate(names)
    ]
    monkeypatch.setattr("app.main.socket.socket", lambda *a: fake)
    limiter = RateLimiter(rate=0.001, burst=1, slip=0, all_rate=0.003)
    with pytest.raises(KeyboardInterrupt):  # 16 slots, so none is shed as busy
        serve("127.0.0.1", 2053, ZONE, tcp=False, workers=4, limiter=limiter)
    replies = [Message.parse(data) for data in fake.calls]
    # each name once; asking again is over that name's limit, whichever thread came first
    assert sorted(r.header.id for r in replies) == [0, 1, 2]
    assert all(r.answers and not r.header.tc for r in replies)


def test_the_wider_rate_defaults_to_five_times_the_rate(monkeypatch):
    started = {}
    monkeypatch.setattr("app.main.serve", lambda *args, **kwargs: started.update(kwargs))
    main(["--rate", "10"])
    assert started["limiter"].all_rate == 50
    main(["--rate", "10", "--all-rate", "0"])
    assert started["limiter"].all_rate == 0
    main(["--rate", "0"])
    assert started["limiter"] is None


@pytest.mark.parametrize("flags", [["--burst", "0"], ["--all-rate", "-1"]])
def test_bad_rate_limit_flags_are_a_usage_error(flags, capsys):
    with pytest.raises(SystemExit):
        main(flags)
    assert "burst at least 1" in capsys.readouterr().err
