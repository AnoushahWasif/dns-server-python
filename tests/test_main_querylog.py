"""The query log wired into serve() and main(): what gets a row and what doesn't."""

import os
import signal
import sqlite3
import subprocess
import sys

import pytest

from app.main import main, record, serve, stop
from app.message import Header, Message, Question, Rcode, Type, opt_record
from app.policy import Policy
from app.querylog import QueryLog, hash_client
from app.ratelimit import RateLimiter
from app.server import handle
from tests.fakes import free_port_for_udp_and_tcp, udp_round_trip
from tests.test_server import ZONE, FlakySocket, RecordingSocket


def query(name, edns=False):
    extra = [opt_record()] if edns else []
    return Message(Header(id=1, rd=True), [Question(name)], [], [], extra).to_bytes()


def rows(path):
    with sqlite3.connect(path) as db:
        return db.execute(
            "SELECT client, name, qtype, rcode, blocked, transport FROM queries ORDER BY id"
        ).fetchall()


def run(monkeypatch, fake, querylog, **kwargs):
    monkeypatch.setattr("app.main.socket.socket", lambda *a: fake)
    with pytest.raises(KeyboardInterrupt):
        serve("127.0.0.1", 2053, ZONE, tcp=False, querylog=querylog, **kwargs)
    querylog.close()


def test_each_answered_query_gets_a_row(monkeypatch, tmp_path):
    fake = RecordingSocket()
    fake.incoming = [(query("www.example.test"), ("10.0.0.9", 53))]
    path = tmp_path / "q.db"
    run(monkeypatch, fake, QueryLog(path))
    assert rows(path) == [("10.0.0.9", "www.example.test", Type.A, Rcode.NOERROR, None, "udp")]


def test_a_block_is_logged_with_its_reason(monkeypatch, tmp_path):
    fake = RecordingSocket()
    fake.incoming = [(query("www.example.test", edns=True), ("10.0.0.9", 53))]
    path = tmp_path / "q.db"
    policy = Policy({"threats": frozenset({"www.example.test"})}, frozenset())
    run(monkeypatch, fake, QueryLog(path), policy=policy)
    (row,) = rows(path)
    assert row[3:5] == (Rcode.NXDOMAIN, "www.example.test is on the threats list")


def test_a_block_for_a_client_without_edns_is_logged_with_its_reason(monkeypatch, tmp_path):
    """The client never sees the reason (no OPT record to carry it), but the log does."""
    fake = RecordingSocket()
    fake.incoming = [(query("www.example.test"), ("10.0.0.9", 53))]
    path = tmp_path / "q.db"
    policy = Policy({"threats": frozenset({"www.example.test"})}, frozenset())
    run(monkeypatch, fake, QueryLog(path), policy=policy)
    assert rows(path)[0][3:5] == (Rcode.NXDOMAIN, "www.example.test is on the threats list")


def test_a_device_left_out_of_the_log_is_still_answered_and_blocked(monkeypatch, tmp_path, caplog):
    fake = RecordingSocket()
    fake.incoming = [
        (query("www.example.test"), ("10.0.0.9", 53)),
        (query("ns1.example.test"), ("10.0.0.9", 53)),
        (query("ns1.example.test"), ("10.0.0.8", 53)),
    ]
    path = tmp_path / "q.db"
    policy = Policy({"threats": frozenset({"www.example.test"})}, frozenset())
    with caplog.at_level("DEBUG"):
        run(monkeypatch, fake, QueryLog(path, skip=["10.0.0.9"]), policy=policy)
    codes = sorted(Message.parse(reply).header.rcode for reply in fake.calls)
    assert codes == [Rcode.NOERROR, Rcode.NOERROR, Rcode.NXDOMAIN]
    assert [row[0] for row in rows(path)] == ["10.0.0.8"]
    assert "example.test" not in caplog.text  # not on the console instead


def test_a_reply_that_couldnt_be_sent_is_still_logged(monkeypatch, tmp_path):
    fake = FlakySocket()  # its first send fails
    path = tmp_path / "q.db"
    run(monkeypatch, fake, QueryLog(path))
    assert len(rows(path)) == 2


def test_rate_limited_packets_are_counted_not_logged(monkeypatch, tmp_path):
    fake = RecordingSocket()
    fake.incoming = [(query("www.example.test"), ("203.0.113.9", 53))] * 5
    path = tmp_path / "q.db"
    limiter = RateLimiter(rate=0.001, burst=1, slip=2)
    run(monkeypatch, fake, QueryLog(path), workers=2, limiter=limiter)
    assert len(rows(path)) == 1


def test_tcp_replies_are_logged_as_tcp(tmp_path):
    path = tmp_path / "q.db"
    querylog = QueryLog(path)
    record(handle(query("www.example.test"), ZONE), "10.0.0.9", "tcp", querylog)
    querylog.close()
    assert rows(path)[0][5] == "tcp"


def test_a_lookup_goes_to_the_log_or_the_console_never_both(tmp_path, caplog):
    reply = handle(query("www.example.test"), ZONE)
    querylog = QueryLog(tmp_path / "q.db")
    with caplog.at_level("DEBUG"):
        record(reply, "10.0.0.9", "udp", querylog)
        querylog.close()
        assert "10.0.0.9" not in caplog.text and "www.example.test" not in caplog.text
        record(reply, "10.0.0.9", "udp", None)
    assert "10.0.0.9 www.example.test" in caplog.text


def test_an_unreadable_reply_is_skipped(tmp_path, caplog):
    path = tmp_path / "q.db"
    querylog = QueryLog(path)
    with caplog.at_level("INFO", logger="dns"):
        record(b"\x00\x01", "10.0.0.9", "udp", querylog)
    querylog.close()
    assert rows(path) == [] and "unreadable reply" in caplog.text


@pytest.fixture
def started(monkeypatch):
    seen = {}

    def fake_serve(*args, **kwargs):
        seen.update(kwargs)
        raise KeyboardInterrupt  # how serve() ends when someone presses Ctrl+C

    monkeypatch.setattr("app.main.serve", fake_serve)
    return seen


def test_query_log_flag_opens_the_log_and_closes_it_on_the_way_out(started, tmp_path):
    path = tmp_path / "q.db"
    with pytest.raises(KeyboardInterrupt):
        main(["--query-log", str(path), "--retention-days", "7"])
    querylog = started["querylog"]
    assert querylog.retention == 7 * 86_400 and querylog.key is None
    assert not querylog._thread.is_alive()  # closed by main


def test_hash_clients_keeps_a_key_next_to_the_log(started, tmp_path):
    path = tmp_path / "q.db"
    with pytest.raises(KeyboardInterrupt):
        main(["--query-log", str(path), "--hash-clients"])
    key = started["querylog"].key
    assert (tmp_path / "q.key").exists() and len(key) == 32
    assert hash_client(key, "10.0.0.9") != "10.0.0.9"


def test_no_log_is_passed_on_and_counted_without_naming_the_device(started, tmp_path, caplog):
    path = tmp_path / "q.db"
    flags = ["--no-log", "10.0.0.9", "--no-log", "10.0.0.8", "--no-log", "10.0.0.8"]
    with caplog.at_level("INFO"), pytest.raises(KeyboardInterrupt):
        main(["--query-log", str(path), *flags])
    assert started["querylog"].skip == {"10.0.0.9", "10.0.0.8"}
    assert "leaving out 2 by address" in caplog.text and "10.0.0." not in caplog.text


def test_no_query_log_by_default(started):
    with pytest.raises(KeyboardInterrupt):
        main([])
    assert started["querylog"] is None


@pytest.mark.parametrize(
    ("flags", "said"),
    [
        (["--hash-clients"], "only make sense with --query-log"),
        (["--retention-days", "7"], "only make sense with --query-log"),
        (["--query-log", "q.db", "--retention-days", "0"], "at least 1"),
        (["--no-log", "10.0.0.9"], "only makes sense with --query-log"),
        (["--query-log", "q.db", "--no-log", "10.0.0.0/24"], "isn't a single IPv4 address"),
        (["--query-log", "q.db", "--no-log", "tv.local"], "isn't a single IPv4 address"),
    ],
)
def test_query_log_flag_mistakes_are_usage_errors(flags, said, capsys):
    with pytest.raises(SystemExit):
        main(flags)
    assert said in capsys.readouterr().err


def test_a_log_that_cant_be_opened_stops_the_start(tmp_path):
    path = tmp_path / "q.db"
    path.write_bytes(b"not a database, " * 20)
    if os.name != "nt":
        path.chmod(0o600)
    with pytest.raises(SystemExit, match="can't open the query log"):
        main(["--query-log", str(path)])


def test_sigterm_ends_the_server_like_ctrl_c(started, tmp_path, monkeypatch):
    handlers = {}
    monkeypatch.setattr("app.main.signal.signal", lambda sig, fn: handlers.update({sig: fn}))
    with pytest.raises(KeyboardInterrupt):
        main(["--query-log", str(tmp_path / "q.db")])
    assert handlers[signal.SIGTERM] is stop
    with pytest.raises(KeyboardInterrupt):
        stop(signal.SIGTERM, None)


@pytest.mark.skipif(os.name == "nt", reason="Windows has no SIGTERM to send")
def test_a_real_server_stopped_with_sigterm_keeps_its_log_and_exits_cleanly(tmp_path):
    path, port = tmp_path / "q.db", free_port_for_udp_and_tcp()
    zone = os.path.join(os.path.dirname(__file__), "..", "examples", "example.test.zone")
    command = [sys.executable, "-m", "app.main", "--zone", zone, "--port", str(port)]
    log_flag = ["--query-log", str(path)]
    # our own interpreter with fixed arguments
    server = subprocess.Popen([*command, *log_flag], stderr=subprocess.PIPE)  # noqa: S603
    try:
        udp_round_trip(query("www.example.test"), port)  # waits for the server to start
        server.send_signal(signal.SIGTERM)
        assert server.wait(10) == 0
    finally:
        server.kill()
    assert rows(path)[0][1] == "www.example.test"
    assert b"Traceback" not in server.stderr.read()
