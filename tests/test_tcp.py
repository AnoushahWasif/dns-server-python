import socket
import threading
import time

import pytest

from app.message import FormatError
from app.tcp import frame, read_message


@pytest.fixture
def pair():
    a, b = socket.socketpair()
    yield a, b
    a.close()
    b.close()


def test_messages_come_back_one_at_a_time(pair):
    a, b = pair
    a.sendall(frame(b"first") + frame(b"second message"))
    assert read_message(b, 1) == b"first"
    assert read_message(b, 1) == b"second message"


def test_a_message_split_across_sends_is_put_back_together(pair):
    a, b = pair

    def dribble():
        for byte in frame(b"slowly"):
            a.sendall(bytes([byte]))
            time.sleep(0.01)

    threading.Thread(target=dribble).start()
    assert read_message(b, 2) == b"slowly"


def test_a_clean_close_between_messages_is_none(pair):
    a, b = pair
    a.close()
    assert read_message(b, 1) is None


def test_a_close_part_way_through_is_an_error(pair):
    a, b = pair
    a.sendall(frame(b"complete")[:5])
    a.close()
    with pytest.raises(ConnectionError):
        read_message(b, 1)


def test_a_slow_drip_runs_out_of_time_even_though_each_byte_arrives(pair):
    a, b = pair
    stop = threading.Event()

    def drip():
        for byte in frame(b"x" * 50):
            if stop.is_set():
                return
            a.sendall(bytes([byte]))
            time.sleep(0.05)

    threading.Thread(target=drip, daemon=True).start()
    with pytest.raises(TimeoutError):
        read_message(b, 0.5)  # each recv is quick, the whole message isn't
    stop.set()


def test_nothing_at_all_is_a_timeout(pair):
    with pytest.raises(TimeoutError):
        read_message(pair[1], 0.1)


def test_messages_over_65535_bytes_cannot_be_framed():
    with pytest.raises(FormatError):
        frame(bytes(65536))
    assert len(frame(bytes(65535))) == 65537
