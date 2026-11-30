import socket
import threading
import time

import pytest

from app.main import serve, serve_tcp
from app.message import Header, Message, Question, Type
from app.query import ask
from app.server import TCP_LIMIT, handle
from app.tcp import frame, read_message
from app.zone import parse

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


def free_port_for_udp_and_tcp() -> int:
    """A port free for both: the UDP probe's port may be taken for TCP."""
    for _ in range(20):
        with (
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp,
            socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp,
        ):
            udp.bind(("127.0.0.1", 0))
            port = udp.getsockname()[1]
            try:
                tcp.bind(("127.0.0.1", port))
            except OSError:
                continue
        return port
    raise RuntimeError("no port free for both")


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
