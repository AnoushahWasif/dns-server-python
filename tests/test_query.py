import socket
import threading
import time
from pathlib import Path

import pytest

from app.main import serve
from app.message import (
    Header,
    Message,
    Question,
    Record,
    Type,
    decode_name,
    ede_option,
    encode_name,
    opt_record,
)
from app.query import _in_callers_case, ask, main, mixed_case, random_port_socket, record_text, show
from app.zone import load
from tests.fakes import FakeUpstream, a, free_port_for_udp_and_tcp

ZONE = load(Path(__file__).parent.parent / "examples" / "example.test.zone")


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


@pytest.fixture(scope="module")
def server_port():
    port = free_port_for_udp_and_tcp()  # serve() binds both
    threading.Thread(target=serve, args=("127.0.0.1", port, ZONE), daemon=True).start()
    for _ in range(50):  # wait until it's answering
        try:
            ask("example.test", Type.A, "127.0.0.1", port, timeout=0.1)
            return port
        except OSError:  # refused or timed out: not bound yet
            time.sleep(0.05)
    raise AssertionError("server never answered")


def test_asking_the_real_server_over_udp(server_port):
    reply = ask("docs.example.test", Type.A, "127.0.0.1", server_port)
    assert [record_text(r).split("\t")[-1] for r in reply.answers] == [
        "www.example.test.",
        "example.test.",
        "192.0.2.10",
    ]


def test_the_command_prints_like_dig(server_port, capsys):
    main(["example.test", "mx", "--port", str(server_port)])
    out = capsys.readouterr().out
    assert ";; status: NOERROR" in out and "flags: qr aa rd" in out
    assert "example.test.\t300\tIN\tMX\t10 mail.example.test." in out


def test_forged_and_unrelated_replies_are_ignored():
    """A fake server answers first with the wrong ID, then the wrong question, then garbage,
    then a query instead of a reply, and only then with the real reply."""
    port = free_port()
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", port))

    def fake():
        packet, client = server.recvfrom(512)
        query = Message.parse(packet)
        right = Header(id=query.header.id, qr=True)
        for bad in (
            Message(Header(id=query.header.id ^ 1, qr=True), query.questions),
            Message(right, [Question("evil.test")]),
            None,
            Message(Header(id=query.header.id), query.questions),
        ):
            server.sendto(bad.to_bytes() if bad else b"\xff" * 5, client)
        a = Record(query.questions[0].name, Type.A, 1, 60, bytes([192, 0, 2, 1]))
        server.sendto(Message(right, query.questions, [a]).to_bytes(), client)

    thread = threading.Thread(target=fake)
    thread.start()
    reply = ask("Real.Test", Type.A, "127.0.0.1", port)
    thread.join()
    server.close()
    assert reply.answers[0].data == bytes([192, 0, 2, 1])


def test_nothing_listening_fails_fast_instead_of_spinning():
    port = free_port()  # closed again: nothing listens there
    started = time.monotonic()
    with pytest.raises(OSError):  # refused at once on Windows, a timeout elsewhere
        ask("example.test", Type.A, "127.0.0.1", port, timeout=1.0)
    assert time.monotonic() - started < 1.5


def test_no_reply_is_a_timeout():
    port = free_port()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as silent:
        silent.bind(("127.0.0.1", port))
        with pytest.raises(TimeoutError):
            ask("example.test", Type.A, "127.0.0.1", port, timeout=0.3)


@pytest.mark.parametrize(
    "rtype, data, text",
    [
        (Type.AAAA, bytes.fromhex("20010db8" + "0" * 22 + "10"), "2001:db8::10"),
        (Type.TXT, b"\x02hi\x05there", '"hi" "there"'),
        (99, b"\x01\x02", "\\# 2 0102"),
    ],
)
def test_record_text(rtype, data, text):
    assert record_text(Record("x.test", rtype, 1, 5, data)).endswith("\t" + text)


def test_show_lists_the_authority_section_for_nxdomain():
    found = ZONE.lookup("missing.example.test", Type.A)
    text = show(Message(Header(id=1, qr=True, aa=True, rcode=3), [], [], found.authorities))
    assert ";; status: NXDOMAIN" in text
    assert "SOA\tns1.example.test. hostmaster.example.test. 2026120101" in text


def test_a_null_mx_points_at_the_root_once():
    null_mx = Record("example.com", Type.MX, 1, 300, b"\x00\x00\x00")
    assert record_text(null_mx).endswith("\tMX\t0 .")
    root = Record(".", Type.NS, 1, 300, b"\x01a\x0croot-servers\x03net\x00")
    assert record_text(root).startswith(".\t300\tIN\tNS\ta.root-servers.net.")


def test_mixed_case_only_changes_letter_case():
    name = "www.example-1.com"
    variants = {mixed_case(name) for _ in range(50)}
    assert all(v.lower() == name for v in variants) and len(variants) > 10


def test_source_ports_are_random_and_unprivileged():
    ports = set()
    for _ in range(20):
        with random_port_socket() as sock:
            ports.add(sock.getsockname()[1])
    assert len(ports) > 15 and min(ports) >= 1024


def test_a_0x20_reply_must_echo_the_case_exactly(upstreams):
    echo = upstreams(
        lambda q: Message(Header(id=q.header.id, qr=True), q.questions, [a(q.questions[0].name)])
    )
    reply = ask("www.example.com", Type.A, *echo.address, timeout=1, randomise_case=True)
    sent = echo.queries[0].questions[0].name
    assert sent.lower() == "www.example.com"
    assert reply.questions[0].name == "www.example.com"  # back in the caller's spelling
    assert reply.answers[0].name == "www.example.com"


def test_a_server_that_lowercases_the_question_is_not_believed(upstreams):
    lower = upstreams(
        lambda q: Message(
            Header(id=q.header.id, qr=True),
            [Question(q.questions[0].name.lower(), q.questions[0].type)],
        )
    )
    name = "abcdefghijklmnop.test"  # 16 letters: all-lowercase by chance is 1 in 65,536
    with pytest.raises(TimeoutError):
        ask(name, Type.A, *lower.address, timeout=0.3, randomise_case=True)


def test_mixed_case_copied_from_our_question_is_undone_everywhere():
    sent = "wWw.GiThUb.CoM"
    reply = Message(
        Header(id=1, qr=True),
        [Question(sent)],
        [
            Record(sent, Type.CNAME, 1, 60, encode_name("GiThUb.CoM")),  # pointer into the question
            Record("GiThUb.CoM", Type.A, 1, 60, bytes([192, 0, 2, 1])),
        ],
        [Record("GITHUB.COM", Type.NS, 1, 60, encode_name("ns.cdn.example"))],  # the server's own
    )
    fixed = _in_callers_case(reply, sent, "www.github.com")
    assert fixed.questions[0].name == "www.github.com"
    assert [r.name for r in fixed.answers] == ["www.github.com", "github.com"]
    assert decode_name(fixed.answers[0].data, 0)[0] == "github.com"
    # Only exact copies of what we sent are ours to undo; the server's own spelling stays.
    assert fixed.authorities[0].name == "GITHUB.COM"
    assert decode_name(fixed.authorities[0].data, 0)[0] == "ns.cdn.example"


def test_a_server_on_ipv6_is_asked_from_a_random_ipv6_port():
    try:
        server = FakeUpstream(
            lambda q: Message(Header(id=q.header.id, qr=True), q.questions, [a("v6.test")]),
            "::1",
        )
    except OSError:
        pytest.skip("no IPv6 loopback here")
    try:
        reply = ask("v6.test", Type.A, "::1", server.address[1], timeout=2)
        assert reply.answers[0].data == bytes([192, 0, 2, 1])
        assert len(server.queries) == 1
    finally:
        server.close()
    with random_port_socket(socket.AF_INET6) as sock:
        assert sock.family == socket.AF_INET6 and sock.getsockname()[1] >= 1024


def nxdomain_with(options: bytes) -> Message:
    header = Header(id=1, qr=True, rcode=3)
    return Message(header, [], [], [], [opt_record(options=options)])


def test_show_names_an_extended_error_and_hides_the_opt_record():
    text = show(nxdomain_with(ede_option(15, "evil.example is on the threats list")))
    assert ";; EXTENDED ERROR 15 (Blocked): evil.example is on the threats list" in text
    assert "ADDITIONAL" not in text


def test_show_handles_unknown_codes_and_no_text():
    text = show(nxdomain_with(ede_option(15) + ede_option(999)))
    assert ";; EXTENDED ERROR 15 (Blocked)\n;; EXTENDED ERROR 999 (Unknown)" in text


@pytest.mark.parametrize(
    ("options", "said"),
    [(b"\x00\x0f\x00\x09ab", "(options cut off)"), (b"\x00\x0f\x00\x01a", "(too short)")],
)
def test_show_says_when_an_extended_error_is_broken(options, said):
    assert f";; EXTENDED ERROR {said}" in show(nxdomain_with(options))
