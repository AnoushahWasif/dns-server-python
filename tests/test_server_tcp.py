import os
import socket
import subprocess
import sys
import threading
import time

import pytest

from app.main import serve, serve_tcp
from app.message import Header, Message, Question, Type
from app.query import ask
from app.server import TCP_LIMIT, handle
from app.tcp import frame, read_message
from app.zone import parse
from tests.fakes import free_port_for_udp_and_tcp

BIG = parse("$TTL 60\n" + "".join(f'@ IN TXT "{i:03d}{"x" * 200}"\n' for i in range(5)), "big.test")


def listener() -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(8)
    return sock


def start(respond=None, **kwargs) -> tuple[socket.socket, int]:
    sock = listener()
    respond = respond or (lambda packet, client: handle(packet, BIG, limit=TCP_LIMIT))
    threading.Thread(target=serve_tcp, args=(sock, respond), kwargs=kwargs, daemon=True).start()
    return sock, sock.getsockname()[1]


def query(name="big.test", qtype=Type.TXT, id_=1) -> bytes:
    return Message(Header(id=id_), [Question(name, qtype)]).to_bytes()


def test_a_reply_too_big_for_udp_comes_whole_over_tcp():
    sock, port = start()
    with socket.create_connection(("127.0.0.1", port), timeout=2) as conn:
        conn.sendall(frame(query()))
        reply = Message.parse(read_message(conn, 2))
    sock.close()
    assert not reply.header.tc and len(reply.answers) == 5


def test_several_queries_share_one_connection():
    sock, port = start()
    with socket.create_connection(("127.0.0.1", port), timeout=2) as conn:
        conn.sendall(frame(query(id_=1)) + frame(query(id_=2)))
        ids = [Message.parse(read_message(conn, 2)).header.id for _ in range(2)]
    sock.close()
    assert ids == [1, 2]


def test_an_idle_connection_is_closed():
    sock, port = start(idle=0.3)
    with socket.create_connection(("127.0.0.1", port), timeout=2) as conn:
        time.sleep(0.6)
        assert conn.recv(1) == b""  # the server hung up
    sock.close()


def test_connections_past_the_cap_are_closed_straight_away():
    sock, port = start(max_connections=1, idle=2)
    first = socket.create_connection(("127.0.0.1", port), timeout=2)
    time.sleep(0.1)  # let the server take the first one
    with socket.create_connection(("127.0.0.1", port), timeout=2) as second:
        assert second.recv(1) == b""
    first.sendall(frame(query()))  # the first one still works
    assert Message.parse(read_message(first, 2)).header.id == 1
    first.close()
    sock.close()


def test_a_closed_slot_is_given_back():
    sock, port = start(max_connections=1, idle=2)
    for id_ in (1, 2, 3):  # one at a time, each after the last has closed
        with socket.create_connection(("127.0.0.1", port), timeout=2) as conn:
            conn.sendall(frame(query(id_=id_)))
            assert Message.parse(read_message(conn, 2)).header.id == id_
        time.sleep(0.05)
    sock.close()


def test_garbage_over_tcp_gets_formerr_and_the_connection_survives():
    sock, port = start()
    with socket.create_connection(("127.0.0.1", port), timeout=2) as conn:
        conn.sendall(frame(b"\x00\x07garbage"))
        assert Message.parse(read_message(conn, 2)).header.rcode == 1
        conn.sendall(frame(query(id_=9)))
        assert Message.parse(read_message(conn, 2)).header.id == 9
    sock.close()


@pytest.fixture(scope="module")
def full_server():
    port = free_port_for_udp_and_tcp()
    threading.Thread(target=serve, args=("127.0.0.1", port, BIG), daemon=True).start()
    for _ in range(50):
        try:
            ask("big.test", Type.TXT, "127.0.0.1", port, timeout=0.1, tcp=True)
            return port
        except OSError:
            time.sleep(0.05)
    raise AssertionError("server never came up")


def test_the_same_question_truncated_over_udp_and_whole_over_tcp(full_server):
    udp = ask("big.test", Type.TXT, "127.0.0.1", full_server)
    tcp = ask("big.test", Type.TXT, "127.0.0.1", full_server, tcp=True)
    assert udp.header.tc and udp.answers == []
    assert not tcp.header.tc and len(tcp.answers) == 5


def test_idle_connections_take_no_threads():
    sock, port = start(max_connections=300, idle=5)
    time.sleep(0.1)
    # compared as sets: a thread from an earlier test ending meanwhile isn't a failure
    before = set(threading.enumerate())
    conns = [socket.create_connection(("127.0.0.1", port), timeout=2) for _ in range(200)]
    time.sleep(0.2)
    started = [t.name for t in set(threading.enumerate()) - before]
    assert started == []  # the old loop needed 200 more
    conns[-1].sendall(frame(query(id_=7)))
    assert Message.parse(read_message(conns[-1], 2)).header.id == 7
    for conn in conns:
        conn.close()
    sock.close()


def test_a_slow_answer_does_not_hold_up_other_connections():
    release = threading.Event()

    def respond(packet, client):
        if Message.parse(packet).header.id == 1:
            release.wait(2)  # an upstream taking its time
        return handle(packet, BIG, limit=TCP_LIMIT)

    sock, port = start(respond)
    with (
        socket.create_connection(("127.0.0.1", port), timeout=2) as slow,
        socket.create_connection(("127.0.0.1", port), timeout=2) as quick,
    ):
        slow.sendall(frame(query(id_=1)))
        quick.sendall(frame(query(id_=2)))
        assert Message.parse(read_message(quick, 1)).header.id == 2
        release.set()
        assert Message.parse(read_message(slow, 2)).header.id == 1
    sock.close()


def test_a_client_that_closes_its_side_still_gets_every_reply():
    sock, port = start()
    with socket.create_connection(("127.0.0.1", port), timeout=2) as conn:
        conn.sendall(frame(query(id_=1)) + frame(query(id_=2)) + frame(query(id_=3)))
        conn.shutdown(socket.SHUT_WR)
        ids = [Message.parse(read_message(conn, 2)).header.id for _ in range(3)]
        assert read_message(conn, 2) is None  # then the server hangs up
    sock.close()
    assert ids == [1, 2, 3]


def test_a_message_dribbled_in_byte_by_byte_still_counts_against_idle():
    sock, port = start(idle=0.4)
    data = frame(query())
    started = time.monotonic()
    with socket.create_connection(("127.0.0.1", port), timeout=2) as conn, pytest.raises(OSError):
        for byte in data:  # a byte every 0.1s: each recv is quick, the message isn't
            conn.sendall(bytes([byte]))
            time.sleep(0.1)
        read_message(conn, 2)
    sock.close()
    assert time.monotonic() - started < 2


def test_a_message_split_over_several_sends_is_put_back_together():
    sock, port = start()
    data = frame(query(id_=5))
    with socket.create_connection(("127.0.0.1", port), timeout=2) as conn:
        for part in (data[:1], data[1:3], data[3:10], data[10:]):
            conn.sendall(part)
            time.sleep(0.02)
        assert Message.parse(read_message(conn, 2)).header.id == 5
    sock.close()


def test_a_crash_answering_closes_that_connection_and_nothing_else():
    def respond(packet, client):
        if Message.parse(packet).header.id == 666:
            raise RuntimeError("bug")
        return handle(packet, BIG, limit=TCP_LIMIT)

    sock, port = start(respond)
    with socket.create_connection(("127.0.0.1", port), timeout=2) as bad:
        bad.sendall(frame(query(id_=666)))
        assert read_message(bad, 2) is None
    with socket.create_connection(("127.0.0.1", port), timeout=2) as good:
        good.sendall(frame(query(id_=2)))
        assert Message.parse(read_message(good, 2)).header.id == 2
    sock.close()


def test_nothing_to_say_hangs_up():
    sock, port = start(lambda packet, client: None)
    with socket.create_connection(("127.0.0.1", port), timeout=2) as conn:
        conn.sendall(frame(query()))
        assert read_message(conn, 2) is None
    sock.close()


def test_closing_the_listener_stops_the_loop():
    sock = listener()
    thread = threading.Thread(target=serve_tcp, args=(sock, lambda p, c: None), daemon=True)
    thread.start()
    time.sleep(0.1)
    sock.close()
    thread.join(3)
    assert not thread.is_alive()


def start_server(port):
    zone = os.path.join(os.path.dirname(__file__), "..", "examples", "example.test.zone")
    command = [sys.executable, "-m", "app.main", "--zone", zone, "--port", str(port)]
    # our own interpreter with fixed arguments
    server = subprocess.Popen(command, stderr=subprocess.PIPE)  # noqa: S603
    for _ in range(100):
        try:
            ask("example.test", Type.A, "127.0.0.1", port, timeout=0.2, tcp=True)
            return server
        except OSError:
            if server.poll() is not None:
                break
            time.sleep(0.05)
    server.kill()
    raise AssertionError(server.communicate()[1].decode())


@pytest.mark.skipif(os.name == "nt", reason="Windows lets a closed server's port go at once")
def test_a_restart_with_a_client_connected_gets_the_port_back():
    port = free_port_for_udp_and_tcp()
    first = start_server(port)
    with socket.create_connection(("127.0.0.1", port), timeout=2) as client:
        client.sendall(frame(query()))
        assert read_message(client, 2)
        first.terminate()
        first.communicate(timeout=10)
    second = start_server(port)
    second.terminate()
    second.communicate(timeout=10)
