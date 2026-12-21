"""EDNS(0), RFC 6891: the OPT record in queries and replies, and the bigger UDP limit."""

import socket
import threading
from dataclasses import replace

import pytest

from app.forwarder import Forwarder
from app.main import serve
from app.message import (
    EDE,
    EDE_BLOCKED,
    EDNS_PAYLOAD,
    MAX_EDE_TEXT,
    Edns,
    FormatError,
    Header,
    Message,
    Question,
    Rcode,
    Record,
    Type,
    ede_option,
    edns_options,
    find_edns,
    opt_record,
)
from app.query import ask_untruncated
from app.server import TCP_LIMIT, UDP_LIMIT, handle, truncated_reply, udp_limit
from app.zone import parse
from tests.fakes import udp_round_trip

# Five TXT records of about 210 bytes: too big for 512, fits in 1232.
BIG = parse("$TTL 60\n" + "".join(f'@ IN TXT "{i:03d}{"x" * 200}"\n' for i in range(5)), "big.test")


def opt(payload: int = 4096, version: int = 0, do: bool = False, name: str = ".") -> Record:
    return Record(name, Type.OPT, payload, version << 16 | do << 15, b"")


def query(*additionals: Record, name: str = "big.test", qtype: int = Type.TXT, **sections):
    header = Header(id=7, rd=True)
    return Message(header, [Question(name, qtype)], additionals=list(additionals), **sections)


def reply_to(message: Message, limit: int = UDP_LIMIT, zone=BIG) -> tuple[Message, int]:
    data = handle(message.to_bytes(), zone, limit=limit)
    assert data is not None
    return Message.parse(data), len(data)


def our_opt(reply: Message) -> Record:
    (record,) = [r for r in reply.additionals if r.type == Type.OPT]
    return record


# --- reading and writing the OPT record --------------------------------------------------


def test_an_opt_record_gives_payload_and_version():
    message = Message.parse(query(opt(4096, version=0, do=True)).to_bytes())
    assert find_edns(message) == Edns(payload=4096, version=0)


def test_no_opt_record_means_no_edns():
    assert find_edns(query()) is None


@pytest.mark.parametrize(
    ("message", "problem"),
    [
        (query(opt(), opt()), "more than one OPT"),
        (query(opt(name="example.com")), "not owned by the root"),
        (query(answers=[opt()]), "outside the additional section"),
        (query(authorities=[opt()]), "outside the additional section"),
    ],
)
def test_a_misplaced_or_repeated_opt_record_is_a_format_error(message, problem):
    with pytest.raises(FormatError, match=problem):
        find_edns(message)


def test_our_opt_record_round_trips_and_carries_the_top_rcode_bits():
    record = Message.parse(Message(Header(id=1), additionals=[opt_record()]).to_bytes())
    assert record.additionals == [Record(".", Type.OPT, EDNS_PAYLOAD, 0, b"")]
    assert opt_record(Rcode.BADVERS).ttl >> 24 == 1  # 16 = 1 in the top 8 bits, 0 in the header


def test_an_extended_error_round_trips_in_our_opt_record():
    sent = opt_record(options=ede_option(EDE_BLOCKED, "evil.example is on the local list"))
    (record,) = Message.parse(Message(Header(id=1), additionals=[sent]).to_bytes()).additionals
    assert edns_options(record) == [(EDE, b"\x00\x0fevil.example is on the local list")]


def test_extended_error_text_is_capped_without_splitting_a_character():
    option = ede_option(EDE_BLOCKED, "\u00e9" * MAX_EDE_TEXT)  # two bytes each
    text = option[6:]
    assert len(text) <= MAX_EDE_TEXT
    assert text.decode("utf-8") == "\u00e9" * (MAX_EDE_TEXT // 2)


@pytest.mark.parametrize("data", [b"\x00\x0f\x00", b"\x00\x0f\x00\x05ab"])
def test_a_cut_off_edns_option_is_a_format_error(data):
    with pytest.raises(FormatError):
        edns_options(Record(".", Type.OPT, 1232, 0, data))


@pytest.mark.parametrize(
    ("payload", "limit"),
    [(4096, EDNS_PAYLOAD), (1232, 1232), (1000, 1000), (512, 512), (100, 512), (0, 512)],
)
def test_the_udp_limit_is_the_clients_size_between_512_and_our_cap(payload, limit):
    assert udp_limit(Edns(payload, 0)) == limit


def test_without_edns_the_udp_limit_stays_512():
    assert udp_limit(None) == UDP_LIMIT


# --- the server ---------------------------------------------------------------------------


def test_without_edns_a_big_reply_is_truncated_and_has_no_opt():
    reply, size = reply_to(query())
    assert reply.header.tc and reply.answers == [] and reply.additionals == []
    assert size <= UDP_LIMIT


def test_with_edns_the_same_reply_fits_and_carries_our_opt():
    reply, size = reply_to(query(opt(4096)))
    assert not reply.header.tc and len(reply.answers) == 5
    assert UDP_LIMIT < size <= EDNS_PAYLOAD
    assert our_opt(reply) == opt_record()


def test_a_client_that_takes_only_512_still_gets_tc_with_our_opt():
    reply, size = reply_to(query(opt(512)))
    assert reply.header.tc and reply.answers == [] and size <= UDP_LIMIT
    assert our_opt(reply) == opt_record()  # RFC 6891 7: OPT in truncated replies too


def test_even_a_huge_client_size_is_capped_at_1232():
    huge = parse(
        "$TTL 60\n" + "".join(f'@ IN TXT "{i:03d}{"x" * 200}"\n' for i in range(7)), "huge.test"
    )
    reply, size = reply_to(query(opt(65535), name="huge.test"), zone=huge)
    assert reply.header.tc and size <= EDNS_PAYLOAD


def test_over_tcp_the_limit_is_tcps_and_the_opt_still_comes_back():
    huge = parse(
        "$TTL 60\n" + "".join(f'@ IN TXT "{i:03d}{"x" * 200}"\n' for i in range(7)), "huge.test"
    )
    reply, size = reply_to(query(opt(512), name="huge.test"), limit=TCP_LIMIT, zone=huge)
    assert not reply.header.tc and len(reply.answers) == 7 and size > EDNS_PAYLOAD
    assert our_opt(reply) == opt_record()


def test_error_replies_to_an_edns_query_carry_our_opt():
    refused, _ = reply_to(query(opt(), name="elsewhere.example"))
    assert refused.header.rcode == Rcode.REFUSED and our_opt(refused) == opt_record()
    declined, _ = reply_to(query(opt(), qtype=Type.ANY))
    assert declined.header.rcode == Rcode.NOTIMP and our_opt(declined) == opt_record()


def test_an_unknown_edns_version_gets_badvers():
    reply, _ = reply_to(query(opt(version=1)))
    assert reply.header.rcode == 0  # the low 4 bits of 16
    assert our_opt(reply).ttl >> 24 == 1  # the top 8: together, BADVERS
    assert reply.answers == []


def test_a_repeated_opt_record_gets_formerr_without_an_opt():
    reply, _ = reply_to(query(opt(), opt()))
    assert reply.header.rcode == Rcode.FORMERR and reply.additionals == []


def test_the_clients_opt_record_is_never_echoed_back():
    reply, _ = reply_to(query(opt(4096, do=True)))
    assert [r for r in reply.additionals if r.type == Type.OPT] == [opt_record()]


def test_a_rate_limited_edns_client_gets_tc_with_our_opt():
    reply = Message.parse(truncated_reply(query(opt()).to_bytes()))
    assert reply.header.tc and our_opt(reply) == opt_record()
    plain = Message.parse(truncated_reply(query().to_bytes()))
    assert plain.header.tc and plain.additionals == []
    broken = Message.parse(truncated_reply(query(opt(), opt()).to_bytes()))
    assert broken.header.tc and broken.additionals == []


def test_a_real_udp_client_gets_the_bigger_reply():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    threading.Thread(
        target=serve, args=("127.0.0.1", port, BIG), kwargs={"tcp": False}, daemon=True
    ).start()
    data = udp_round_trip(query(opt(4096)).to_bytes(), port, 4096)
    reply = Message.parse(data)
    assert not reply.header.tc and len(reply.answers) == 5 and len(data) > UDP_LIMIT


# The client side: EDNS(0) on our own queries to upstreams.


def big_answer(edns_ok: bool = True, formerr_has_opt: bool = False):
    """An upstream with the BIG zone: whole over UDP only for an EDNS query (and over TCP),
    truncated otherwise. Without `edns_ok` it's an old server: FORMERR for any OPT."""

    def reply(q: Message, tcp: bool = False) -> Message:
        header = Header(id=q.header.id, qr=True)
        has_opt = find_edns(q) is not None
        if has_opt and not edns_ok:
            extra = [opt_record()] if formerr_has_opt else []
            return Message(replace(header, rcode=Rcode.FORMERR), q.questions, additionals=extra)
        answers = BIG.lookup("big.test", Type.TXT).answers
        if not (has_opt or tcp):
            return Message(replace(header, tc=True), q.questions)
        return Message(header, q.questions, answers, additionals=[opt_record()] if has_opt else [])

    return reply


def serve_big(upstreams, **kwargs):
    reply = big_answer(**kwargs)
    return upstreams(reply, tcp=lambda q: reply(q, tcp=True))


def test_our_queries_carry_an_opt_record_for_1232_bytes(upstreams):
    up = serve_big(upstreams)
    ask_untruncated("big.test", Type.TXT, *up.address, timeout=1)
    assert find_edns(up.queries[0]) == Edns(payload=EDNS_PAYLOAD, version=0)


def test_a_big_upstream_answer_comes_whole_over_udp_without_tcp(upstreams):
    up = serve_big(upstreams)
    reply = ask_untruncated("big.test", Type.TXT, *up.address, timeout=1)
    assert len(reply.answers) == 5 and not reply.header.tc
    assert up.tcp_queries == []  # before: truncated at 512, then a TCP round trip


def test_an_old_server_gets_asked_again_without_edns(upstreams):
    up = serve_big(upstreams, edns_ok=False)
    reply = ask_untruncated("big.test", Type.TXT, *up.address, timeout=1)
    assert len(reply.answers) == 5
    assert [find_edns(q) is not None for q in up.queries] == [True, False]
    # and the TCP retry for the truncated answer doesn't try EDNS again either
    assert [find_edns(q) for q in up.tcp_queries] == [None]


def test_formerr_from_a_server_that_speaks_edns_is_not_retried(upstreams):
    up = serve_big(upstreams, edns_ok=False, formerr_has_opt=True)
    reply = ask_untruncated("big.test", Type.TXT, *up.address, timeout=1)
    assert reply.header.rcode == Rcode.FORMERR and len(up.queries) == 1


def test_a_silent_server_is_not_asked_again_without_edns(upstreams):
    up = upstreams(lambda q: None)
    with pytest.raises(TimeoutError):
        ask_untruncated("big.test", Type.TXT, *up.address, timeout=0.3)
    assert len(up.queries) == 1  # Flag Day 2019: silence isn't "try without EDNS"


def test_the_forwarder_gets_the_big_answer_in_one_udp_round_trip(upstreams):
    up = serve_big(upstreams)
    answer = Forwarder([up.address], timeout=1).resolve(Question("big.test", Type.TXT))
    assert len(answer.answers) == 5 and len(up.queries) == 1 and up.tcp_queries == []
