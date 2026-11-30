import re
from pathlib import Path

import pytest

from app.message import Rcode, Type, decode_name
from app.zone import ZoneError, load, parse

EXAMPLE = load(Path(__file__).parent.parent / "examples" / "example.test.zone")


def names(records):
    return [r.name for r in records]


def test_the_example_zone_loads():
    assert EXAMPLE.origin == "example.test"
    assert EXAMPLE.soa is not None
    assert EXAMPLE.lookup("example.test", Type.A).answers[0].data == bytes([192, 0, 2, 10])


def test_a_blank_owner_takes_the_name_above_and_ttl_is_per_line():
    (aaaa,) = EXAMPLE.lookup("mail.example.test", Type.AAAA).answers
    (a,) = EXAMPLE.lookup("mail.example.test", Type.A).answers
    assert aaaa.ttl == 300 and a.ttl == 60


def test_lookups_ignore_case_but_answer_in_the_case_asked():
    answer = EXAMPLE.lookup("MaIl.ExAmple.TEST", Type.A)
    assert answer.rcode == Rcode.NOERROR and names(answer.answers) == ["MaIl.ExAmple.TEST"]


def test_a_cname_chain_is_followed_inside_the_zone():
    answer = EXAMPLE.lookup("docs.example.test", Type.A)
    assert [r.type for r in answer.answers] == [Type.CNAME, Type.CNAME, Type.A]
    assert names(answer.answers) == ["docs.example.test", "www.example.test", "example.test"]


def test_a_cname_out_of_the_zone_stops_there():
    answer = EXAMPLE.lookup("status.example.test", Type.A)
    assert answer.rcode == Rcode.NOERROR and [r.type for r in answer.answers] == [Type.CNAME]
    assert decode_name(answer.answers[0].data, 0)[0] == "status.example.net"


def test_asking_for_the_cname_itself_returns_it():
    answer = EXAMPLE.lookup("www.example.test", Type.CNAME)
    assert [r.type for r in answer.answers] == [Type.CNAME]


def test_nxdomain_and_nodata_are_different():
    missing = EXAMPLE.lookup("nope.example.test", Type.A)
    no_txt = EXAMPLE.lookup("mail.example.test", Type.TXT)
    assert missing.rcode == Rcode.NXDOMAIN and no_txt.rcode == Rcode.NOERROR
    assert not missing.answers and not no_txt.answers
    assert [r.type for r in missing.authorities] == [Type.SOA]  # for negative caching


def test_the_negative_answer_ttl_is_the_soa_minimum_when_smaller():
    (soa,) = EXAMPLE.lookup("nope.example.test", Type.A).authorities
    assert soa.ttl == 60  # SOA TTL 300, MINIMUM 60
    zone = parse("$TTL 30\n@ IN SOA ns h 1 2 3 4 600\n", "short.test")
    assert zone.lookup("x.short.test", Type.A).authorities[0].ttl == 30


def test_an_empty_non_terminal_is_nodata_not_nxdomain():
    assert EXAMPLE.lookup("deep.path.example.test", Type.A).rcode == Rcode.NOERROR
    assert EXAMPLE.lookup("path.example.test", Type.A).rcode == Rcode.NOERROR
    assert EXAMPLE.lookup("other.path.example.test", Type.A).rcode == Rcode.NXDOMAIN


def test_a_cname_loop_is_servfail():
    zone = parse("$TTL 60\na IN CNAME b\nb IN CNAME a\n", "loop.test")
    assert zone.lookup("a.loop.test", Type.A).rcode == Rcode.SERVFAIL


def test_a_long_chain_is_cut_off():
    lines = "\n".join(f"n{i} IN CNAME n{i + 1}" for i in range(20))
    zone = parse("$TTL 60\n" + lines + "\nn20 IN A 192.0.2.1\n", "chain.test")
    assert zone.lookup("n0.chain.test", Type.A).rcode == Rcode.SERVFAIL
    assert zone.lookup("n15.chain.test", Type.A).rcode == Rcode.NOERROR


def test_containment_is_by_label_not_by_text():
    assert EXAMPLE.contains("x.example.test") and EXAMPLE.contains("EXAMPLE.test")
    assert not EXAMPLE.contains("badexample.test")


def test_txt_strings_with_spaces_and_semicolons():
    zone = parse('$TTL 60\n@ IN TXT "a b; c" "two"\n', "txt.test")
    (record,) = zone.lookup("txt.test", Type.TXT).answers
    assert record.data == b"\x06a b; c\x03two"


@pytest.mark.parametrize(
    "text, problem",
    [
        ("@ IN A 192.0.2.1\n", "no TTL"),
        ("$TTL 60\n@ IN A 192.0.2.300\n", "line 2"),
        ("$TTL 60\n@ IN A 192.0.2.1 192.0.2.2\n", "takes 1"),
        ("$TTL 60\n@ IN AAAA 192.0.2.1\n", "line 2"),
        ("$TTL 60\n@ IN MX 70000 mail\n", "line 2"),
        ("$TTL 60\n@ IN SRV 1 2 3 x\n", "unsupported type"),
        ("$TTL 60\n@ CH A 192.0.2.1\n", "class IN"),
        ("$TTL 60\n@ IN SOA ns host ( 1 2 3 4 5 )\n", "( )"),
        ("$TTL 60\n$INCLUDE other.zone\n", "$INCLUDE"),
        ("$TTL 60\n* IN A 192.0.2.1\n", "wildcards"),
        ("$TTL 60\n  IN A 192.0.2.1\n", "no owner"),
        ("$TTL 60\nx.other.test. IN A 192.0.2.1\n", "outside the zone"),
        ("$TTL 60\nw IN CNAME a\nw IN A 192.0.2.1\n", "must be alone"),
        ("$TTL 60\nw IN CNAME a\nw IN CNAME b\n", "more than one CNAME"),
        ("$TTL 60\nsub IN SOA ns h 1 2 3 4 5\n", "only SOA"),
        ('$TTL 60\n@ IN TXT "' + "x" * 256 + '"\n', "255 bytes"),
        ('$TTL 60\n@ IN TXT "open\n', "line 2"),
        ("$TTL 60\n" + "a" * 64 + " IN A 192.0.2.1\n", "line 2"),
        ("$TTL 4294967296\n@ IN A 192.0.2.1\n", "line 2"),
        ("; only a comment\n", "no records"),
        ("$TTL 60\n@ IN\n", "no type"),
    ],
)
def test_bad_zone_files_fail_with_a_reason(text, problem):
    with pytest.raises(ZoneError, match=re.escape(problem)):
        parse(text, "z.test")


def test_records_are_not_duplicated():
    zone = parse("$TTL 60\n@ IN A 192.0.2.1\n@ IN A 192.0.2.1\n", "dup.test")
    assert len(zone.lookup("dup.test", Type.A).answers) == 1


DELEGATING = parse(
    "$TTL 60\n"
    "@ IN NS ns1\n"
    "ns1 IN A 192.0.2.53\n"
    "shop IN NS ns.shop\n"
    "shop IN NS ns.elsewhere.test.\n"
    "ns.shop IN A 192.0.2.80\n"
    "www IN A 192.0.2.1\n",
    "parent.test",
)


def test_names_below_a_cut_are_delegated_with_glue():
    ns, glue = DELEGATING.delegation("www.shop.parent.test")
    assert {r.name for r in ns} == {"shop.parent.test"} and len(ns) == 2
    assert [(r.name, r.data) for r in glue] == [("ns.shop.parent.test", bytes([192, 0, 2, 80]))]
    assert DELEGATING.delegation("shop.parent.test") is not None


def test_the_apex_and_names_beside_the_cut_are_not_delegated():
    assert DELEGATING.delegation("parent.test") is None
    assert DELEGATING.delegation("www.parent.test") is None
