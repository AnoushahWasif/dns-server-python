import socket
import threading

import pytest

from app.main import serve
from app.message import Header, Message, Question, Rcode
from app.server import handle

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
        serve("127.0.0.1", 2053)
    assert len(fake.calls) == 2  # the second reply went out after the first one failed
