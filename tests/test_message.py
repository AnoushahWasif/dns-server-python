import contextlib
import random
import struct

import pytest

from app.message import (
    FormatError,
    Header,
    Message,
    NameCompressor,
    Question,
    Record,
    Type,
    decode_name,
    encode_name,
)

# A real query for example.com A, as dig sends it (with recursion desired).
QUERY = bytes.fromhex("abcd01000001000000000000076578616d706c6503636f6d0000010001")


def test_parses_a_real_query():
    message = Message.parse(QUERY)
    assert message.header.id == 0xABCD and message.header.rd and not message.header.qr
    assert message.questions == [Question("example.com", Type.A)]


def test_a_message_round_trips():
    message = Message(
        Header(id=7, qr=True, aa=True, rd=True, rcode=3),
        [Question("codecrafters.io")],
        [Record("codecrafters.io", Type.A, 1, 60, bytes([8, 8, 8, 8]))],
    )
    again = Message.parse(message.to_bytes())
    assert again.questions == message.questions and again.answers == message.answers
    assert (again.header.qr, again.header.aa, again.header.rcode, again.header.ancount) == (
        True,
        True,
        3,
        1,
    )


def test_header_counts_come_from_the_lists_not_the_header():
    built = Message(Header(id=1, qdcount=9, ancount=9), [Question("a.b")]).to_bytes()
    assert Header.parse(built).qdcount == 1 and Header.parse(built).ancount == 0


def test_every_header_flag_survives_a_round_trip():
    header = Header(1, True, 15, True, True, True, True, 7, 15, 1, 2, 3, 4)
    assert Header.parse(header.to_bytes()) == header


def test_names_encode_like_the_rfc():
    assert encode_name("google.com") == b"\x06google\x03com\x00"
    assert encode_name("google.com.") == encode_name("google.com")
    assert encode_name(".") == b"\x00"


@pytest.mark.parametrize(
    "name",
    ["a" * 64 + ".com", "a..com", "bücher.de", ".".join(["a" * 63] * 4)],
    ids=["label-over-63", "empty-label", "non-ascii", "name-over-255"],
)
def test_bad_names_are_refused_when_building(name):
    with pytest.raises(FormatError):
        encode_name(name)


def test_the_longest_legal_name_is_accepted():
    name = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 61])  # 255 bytes on the wire
    assert len(encode_name(name)) == 255
    assert decode_name(encode_name(name), 0) == (name, 255)


def test_compression_pointer_is_followed():
    # example.com at offset 0, then www + pointer to 0
    data = b"\x07example\x03com\x00" + b"\x03www\xc0\x00"
    assert decode_name(data, 13) == ("www.example.com", 19)


def test_nested_pointers_are_followed():
    data = b"\x03com\x00" + b"\x07example\xc0\x00" + b"\x03www\xc0\x05"
    assert decode_name(data, 15) == ("www.example.com", 21)


@pytest.mark.parametrize(
    "data, offset",
    [
        (b"\xc0\x00", 0),  # points at itself
        (b"\x01a\xc0\x00", 0),  # back to the start of its own name: a loop
        (b"\x00\xc0\x04\x00\x00", 1),  # points forwards
        (b"\x01a\x01b\xc0\x02", 0),  # backwards from the pointer, but inside its own run
        (b"\x03www\xc0", 0),  # pointer cut off
        (b"\x05abc", 0),  # label runs off the end
        (b"\x03abc", 0),  # no final zero
        (b"\x41abc\x00", 0),  # reserved label type 01
        (b"\x81abc\x00", 0),  # reserved label type 10
        (b"\x03a.b\x00", 0),  # a dot inside a label would read back as two labels
        (b"\x03\xff\xfe\xfd\x00", 0),  # not ASCII
        (b"", 0),
    ],
)
def test_malformed_names_are_format_errors(data, offset):
    with pytest.raises(FormatError):
        decode_name(data, offset)


def test_a_pointer_chain_cannot_build_an_overlong_name():
    # 5 copies of a 63-byte label chained by pointers: over 255 bytes once expanded.
    label = b"\x3f" + b"x" * 63
    data = label + b"\x00"
    previous = 0
    for _ in range(4):
        start = len(data)
        data += label + struct.pack("!H", 0xC000 | previous)
        previous = start
    with pytest.raises(FormatError, match="longer than 255"):
        decode_name(data, len(data) - 66)


@pytest.mark.parametrize("cut", range(len(QUERY)))
def test_every_truncation_of_a_query_is_a_format_error(cut):
    with pytest.raises(FormatError):
        Message.parse(QUERY[:cut])


def test_counts_bigger_than_the_packet_are_format_errors():
    lying = bytearray(QUERY)
    lying[4:6] = b"\xff\xff"  # 65535 questions
    with pytest.raises(FormatError):
        Message.parse(bytes(lying))


def test_rdata_running_past_the_end_is_a_format_error():
    record = Record("a.b", Type.A, 1, 60, b"\x01\x02\x03\x04").to_bytes()
    with pytest.raises(FormatError):
        Record.parse(record[:-1], 0)


def test_random_bytes_never_escape_as_anything_but_format_error():
    rng = random.Random(0)
    for _ in range(20_000):
        data = rng.randbytes(rng.randrange(0, 80))
        with contextlib.suppress(FormatError):
            Message.parse(data)


def test_random_mutations_of_a_real_reply_never_crash():
    reply = Message(
        Header(id=1, qr=True),
        [Question("www.example.com")],
        [Record("www.example.com", Type.A, 1, 300, b"\x5d\xb8\xd8\x22")],
    ).to_bytes()
    rng = random.Random(1)
    for _ in range(20_000):
        data = bytearray(reply)
        for _ in range(rng.randrange(1, 4)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        with contextlib.suppress(FormatError):
            Message.parse(bytes(data))


@pytest.mark.parametrize(
    "fields",
    [{"opcode": 16}, {"rcode": 16}, {"z": 8}, {"id": 65536}, {"ancount": -1}],
)
def test_header_fields_that_dont_fit_are_refused(fields):
    with pytest.raises(FormatError):
        Header(**{"id": 1, **fields}).to_bytes()


@pytest.mark.parametrize("ttl", [-1, 2**31, 2**32])
def test_ttls_out_of_range_are_refused(ttl):
    with pytest.raises(FormatError):
        Record("a.b", Type.A, 1, ttl, b"").to_bytes()


def test_repeated_names_are_compressed_and_read_back_the_same():
    message = Message(
        Header(id=1, qr=True),
        [Question("www.example.com")],
        [
            Record("www.example.com", Type.A, 1, 60, b""),
            Record("mail.example.com", Type.A, 1, 60, b""),
        ],
    )
    built = message.to_bytes()
    plain = len(Header(1).to_bytes()) + sum(
        len(p.to_bytes()) for p in (*message.questions, *message.answers)
    )
    # The first answer's name becomes a 2-byte pointer, the second keeps only "mail".
    assert len(built) == plain - (17 - 2) - (18 - 7)
    again = Message.parse(built)
    assert again.questions == message.questions and again.answers == message.answers


def test_compression_keeps_the_case_as_asked():
    message = Message(
        Header(id=1, qr=True),
        [Question("wWw.ExAmple.cOm")],
        [Record("www.example.com", Type.A, 1, 60, b"")],
    )
    again = Message.parse(message.to_bytes())
    assert again.questions[0].name == "wWw.ExAmple.cOm"
    assert again.answers[0].name == "www.example.com"


def test_names_past_the_pointer_range_are_written_in_full():
    names = NameCompressor()
    names.encode("far.example", 0x4000)
    assert names.encode("far.example", 0x5000) == encode_name("far.example")


def real_reply(rtype: int, rdata: bytes) -> bytes:
    """A reply shaped like real servers send: the question's name at offset 12, the answer's
    owner a pointer to it, and RDATA free to point into the question too."""
    header = Header(id=1, qr=True, qdcount=1, ancount=1).to_bytes()
    question = encode_name("www.example.com") + struct.pack("!2H", rtype, 1)
    answer = b"\xc0\x0c" + struct.pack("!2HIH", rtype, 1, 300, len(rdata)) + rdata
    return header + question + answer


EXAMPLE_COM = b"\xc0\x10"  # offset 16: "example.com" inside the question's "www.example.com"


def test_compressed_names_inside_rdata_are_written_out():
    (cname,) = Message.parse(real_reply(Type.CNAME, b"\x03cdn" + EXAMPLE_COM)).answers
    assert cname.data == encode_name("cdn.example.com")
    (mx,) = Message.parse(real_reply(Type.MX, b"\x00\x0a\x04mail" + EXAMPLE_COM)).answers
    assert mx.data == b"\x00\x0a" + encode_name("mail.example.com")
    soa_rdata = b"\x03ns1" + EXAMPLE_COM + b"\x05admin" + EXAMPLE_COM + bytes(range(20))
    (soa,) = Message.parse(real_reply(Type.SOA, soa_rdata)).answers
    assert soa.data == encode_name("ns1.example.com") + encode_name("admin.example.com") + bytes(
        range(20)
    )


def test_unknown_types_keep_their_rdata_untouched():
    (record,) = Message.parse(real_reply(99, b"\xc0\x10")).answers
    assert record.data == b"\xc0\x10"  # RFC 3597: never decompress what you don't know


@pytest.mark.parametrize(
    "rtype, rdata",
    [
        (Type.CNAME, b"\x03cdn" + EXAMPLE_COM + b"\x00"),  # a byte left over
        (Type.MX, b"\x00"),  # preference cut short
        (Type.SOA, b"\x03ns1" + EXAMPLE_COM + EXAMPLE_COM + bytes(19)),  # timers short
    ],
)
def test_rdata_that_doesnt_match_its_length_is_a_format_error(rtype, rdata):
    with pytest.raises(FormatError):
        Message.parse(real_reply(rtype, rdata))


def test_a_name_in_rdata_cannot_borrow_the_next_records_bytes():
    packet = real_reply(Type.CNAME, b"\x03cdn")  # says 4 bytes, the name has no end in them
    packet += b"\x00" + bytes(10)  # something that would complete it if read past the length
    with pytest.raises(FormatError):
        Message.parse(packet)
