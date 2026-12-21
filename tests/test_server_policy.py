"""handle() with a policy: what a block looks like on the wire, and what doesn't change."""

import pytest

from app.message import (
    EDE,
    Header,
    Message,
    Question,
    Rcode,
    Type,
    edns_options,
    opt_record,
)
from app.policy import Policy
from app.server import TCP_LIMIT, handle
from app.zone import Answer, parse
from tests.fakes import a, cname

ZONE = parse(
    "$TTL 60\n@ IN SOA ns admin 1 60 60 60 60\n"
    "www IN A 192.0.2.1\nads IN A 192.0.2.2\nshop IN CNAME ads\n",
    "home.test",
)
POLICY = Policy(
    {"local": frozenset({"ads.home.test", "evil.example"})}, frozenset({"ok.evil.example"})
)


class Recorder:
    """A forwarder that answers every name and remembers what it was asked. With `via`, the
    answer is a CNAME to that name first."""

    def __init__(self, via=None):
        self.asked = []
        self.via = via

    def resolve(self, question):
        self.asked.append(question.name)
        if self.via:
            return Answer(Rcode.NOERROR, [cname(question.name, self.via), a(self.via)])
        return Answer(Rcode.NOERROR, [a(question.name)])


def ask(name, qtype=Type.A, edns=True, rd=True, client="127.0.0.1", forwarder=None, **kw):
    extra = [opt_record()] if edns else []
    packet = Message(Header(id=7, rd=rd), [Question(name, qtype)], [], [], extra).to_bytes()
    reply = handle(packet, ZONE, forwarder, client, policy=POLICY, **kw)
    assert reply is not None
    return Message.parse(reply)


def extended_errors(reply):
    opts = [r for r in reply.additionals if r.type == Type.OPT]
    return [data for code, data in edns_options(opts[0]) if code == EDE] if opts else []


def test_a_blocked_zone_name_gets_nxdomain_not_its_record():
    reply = ask("ads.home.test")
    assert reply.header.rcode == Rcode.NXDOMAIN
    assert (reply.answers, reply.authorities) == ([], [])
    assert not reply.header.aa  # not our zone speaking, our policy


def test_the_block_says_why_in_an_extended_dns_error():
    reply = ask("ads.home.test")
    assert extended_errors(reply) == [b"\x00\x0fads.home.test is on the local list"]


def test_a_client_without_edns_gets_plain_nxdomain():
    reply = ask("ads.home.test", edns=False)
    assert reply.header.rcode == Rcode.NXDOMAIN
    assert reply.additionals == []


def test_a_blocked_name_is_never_forwarded():
    forwarder = Recorder()
    reply = ask("cdn.evil.example", forwarder=forwarder)
    assert reply.header.rcode == Rcode.NXDOMAIN and reply.header.ra
    assert forwarder.asked == []
    assert extended_errors(reply) == [b"\x00\x0fevil.example is on the local list"]


def test_an_allowed_name_under_a_blocked_one_is_forwarded():
    forwarder = Recorder()
    reply = ask("ok.evil.example", forwarder=forwarder)
    assert reply.header.rcode == Rcode.NOERROR and reply.answers
    assert forwarder.asked == ["ok.evil.example"]


def test_names_not_on_a_list_are_answered_as_before():
    reply = ask("www.home.test")
    assert reply.header.rcode == Rcode.NOERROR and reply.header.aa
    assert [r.data for r in reply.answers] == [bytes([192, 0, 2, 1])]
    assert extended_errors(reply) == []


def test_the_reply_keeps_the_clients_spelling_and_id():
    reply = ask("ADS.Home.Test")
    assert reply.questions == [Question("ADS.Home.Test")] and reply.header.id == 7


def test_a_client_that_may_not_recurse_still_gets_refused_for_outside_names():
    forwarder = Recorder()
    reply = ask("evil.example", client="203.0.113.9", forwarder=forwarder)
    assert reply.header.rcode == Rcode.REFUSED  # not NXDOMAIN: the lists stay private


def test_a_query_without_rd_is_still_refused_for_outside_names():
    reply = ask("evil.example", rd=False, forwarder=Recorder())
    assert reply.header.rcode == Rcode.REFUSED


def test_zone_names_are_blocked_for_any_client():
    assert ask("ads.home.test", client="203.0.113.9").header.rcode == Rcode.NXDOMAIN


def test_any_is_still_declined_before_the_policy():
    assert ask("ads.home.test", Type.ANY).header.rcode == Rcode.NOTIMP


@pytest.mark.parametrize("qtype", [Type.AAAA, Type.TXT, Type.MX])
def test_every_type_is_blocked(qtype):
    assert ask("evil.example", qtype, forwarder=Recorder()).header.rcode == Rcode.NXDOMAIN


def test_a_block_over_tcp_looks_the_same():
    reply = ask("ads.home.test", limit=TCP_LIMIT)
    assert reply.header.rcode == Rcode.NXDOMAIN and extended_errors(reply)


def test_a_long_blocked_name_still_fits_a_512_byte_reply():
    name = ".".join(["a" * 60] * 3) + ".evil.example"  # about 200 characters
    reply = ask(name, forwarder=Recorder())
    assert reply.header.rcode == Rcode.NXDOMAIN and not reply.header.tc


def test_no_policy_means_no_blocks():
    packet = Message(Header(id=7), [Question("ads.home.test")]).to_bytes()
    assert Message.parse(handle(packet, ZONE)).answers


def test_a_cname_to_a_blocked_name_is_blocked():
    reply = ask("shop.innocent.example", forwarder=Recorder(via="t.evil.example"))
    assert reply.header.rcode == Rcode.NXDOMAIN and reply.answers == []
    assert extended_errors(reply) == [b"\x00\x0fevil.example is on the local list"]


def test_a_cname_inside_the_zone_to_a_blocked_name_is_blocked():
    assert ask("shop.home.test").header.rcode == Rcode.NXDOMAIN


def test_a_cname_to_an_allowed_name_under_a_block_goes_through():
    reply = ask("shop.innocent.example", forwarder=Recorder(via="ok.evil.example"))
    assert reply.header.rcode == Rcode.NOERROR and len(reply.answers) == 2


def test_an_allowed_name_is_answered_even_if_its_cname_is_blocked():
    rules = Policy({"local": frozenset({"evil.example"})}, frozenset({"shop.innocent.example"}))
    query = Message(Header(id=7, rd=True), [Question("shop.innocent.example")]).to_bytes()
    reply = Message.parse(handle(query, None, Recorder(via="t.evil.example"), policy=rules))
    assert reply.header.rcode == Rcode.NOERROR and reply.answers
