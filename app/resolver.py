"""Recursive resolving: start at the root servers and follow referrals down to the answer.

Nameservers are reached over IPv4 or IPv6; IPv4 is tried first, so a host without IPv6
only falls back to it when nothing else is left.

Every step distrusts what it's told. A referral has to lead strictly closer to the name,
glue is only believed for nameservers inside the zone of the server that sent it, an answer
only for names inside that server's zone, and one question gets a fixed budget of upstream
queries however the zones it touches are set up.
"""

import ipaddress
import random
import threading
from concurrent.futures import Future
from dataclasses import dataclass

from app.cache import Cache
from app.forwarder import covering_soa, on_the_chain
from app.message import Question, Rcode, Record, Type, decode_name
from app.query import ask_untruncated
from app.zone import MAX_CHAIN, Answer, within

# IANA's root hints (https://www.internic.net/domain/named.root), IPv4 only.
ROOT_SERVERS = (
    "198.41.0.4",  # a.root-servers.net
    "170.247.170.2",  # b
    "192.33.4.12",  # c
    "199.7.91.13",  # d
    "192.203.230.10",  # e
    "192.5.5.241",  # f
    "192.112.36.4",  # g
    "198.97.190.53",  # h
    "192.36.148.17",  # i
    "192.58.128.30",  # j
    "193.0.14.129",  # k
    "199.7.83.42",  # l
    "202.12.27.33",  # m
)

MAX_QUERIES = 60  # upstream queries for one client question, nested lookups included
MAX_REFERRALS = 16  # deeper than any real delegation chain
MAX_NESTING = 4  # nameserver names looked up inside a lookup inside a lookup...

_shuffle = random.SystemRandom().shuffle


class OutOfBudget(Exception):
    pass


@dataclass
class _Budget:
    left: int = MAX_QUERIES

    def spend(self) -> None:
        if self.left <= 0:
            raise OutOfBudget
        self.left -= 1


class Resolver:
    def __init__(
        self,
        roots: tuple[str, ...] = ROOT_SERVERS,
        port: int = 53,
        cache: Cache | None = None,
        timeout: float = 1.5,
        randomise_case: bool = True,
    ):
        self.roots = roots
        self.port = port
        self.cache = cache if cache is not None else Cache()  # answers, served to clients
        # Delegations and glue: only for finding nameservers, never served to clients. A
        # parent's glue for ns1.example.com is less trustworthy than example.com's own answer
        # (RFC 2181 5.4.1), so a client asking for it gets the real lookup.
        self.delegations = Cache()
        self.timeout = timeout
        self.randomise_case = randomise_case
        self._inflight: dict[tuple[str, int], Future] = {}
        self._lock = threading.Lock()

    def resolve(self, question: Question) -> Answer:
        """The answer to one client question. Clients asking the same thing at the same time
        share one lookup: fewer upstream queries, and fewer chances for a spoofed reply to
        win a race against one of them."""
        cached = self.cache.get(question.name, question.type)
        if cached is not None:
            return cached
        key = (question.name.lower(), question.type)
        with self._lock:
            waiting = self._inflight.get(key)
            if waiting is None:
                mine = self._inflight[key] = Future()
        if waiting is not None:
            return waiting.result()
        try:
            answer = self._resolve(question.name, question.type, _Budget(), 0)
        except OutOfBudget:
            answer = Answer(Rcode.SERVFAIL)
        except Exception as error:  # the waiters get the same failure, not a hang
            mine.set_exception(error)
            raise
        finally:
            with self._lock:
                del self._inflight[key]
        self.cache.put(question.name, question.type, answer)
        mine.set_result(answer)
        return answer

    def _resolve(self, name: str, qtype: int, budget: _Budget, nesting: int) -> Answer:
        """Follow CNAMEs across zones: each link is looked up from its own closest zone."""
        chain: list[Record] = []
        for _ in range(MAX_CHAIN + 1):
            found = self._lookup(name, qtype, budget, nesting)
            links = on_the_chain(Question(name, qtype), found.answers)
            chain += links
            if found.rcode != Rcode.NOERROR or not links:
                return Answer(found.rcode, chain, found.authorities)
            if links[-1].type == qtype or qtype == Type.CNAME:
                return Answer(Rcode.NOERROR, chain)
            name = decode_name(links[-1].data, 0)[0]  # a CNAME into some other zone
        return Answer(Rcode.SERVFAIL)

    def _lookup(self, name: str, qtype: int, budget: _Budget, nesting: int) -> Answer:
        """One name, from the closest known zone down through referrals."""
        zone, servers = self._closest(name)
        for _ in range(MAX_REFERRALS):
            reply = self._ask_one_of(servers, name, qtype, budget)
            if reply is None:
                return Answer(Rcode.SERVFAIL)
            if reply.header.rcode == Rcode.NXDOMAIN:
                return Answer(Rcode.NXDOMAIN, [], covering_soa(name, reply.authorities))
            # Only what this server has authority over: an answer for a name outside its
            # zone is an attempt to poison, not information.
            answers = [r for r in reply.answers if within(r.name, zone)]
            if answers:
                return Answer(Rcode.NOERROR, answers)
            referral = [r for r in reply.authorities if r.type == Type.NS]
            if not referral:
                return Answer(Rcode.NOERROR, [], covering_soa(name, reply.authorities))
            child = referral[0].name
            if not (within(name, child) and within(child, zone)) or child.lower() == zone.lower():
                return Answer(Rcode.SERVFAIL)  # sideways or upwards: a lame or hostile referral
            servers = self._follow(zone, child, referral, reply.additionals, budget, nesting)
            if not servers:
                return Answer(Rcode.SERVFAIL)
            zone = child
        return Answer(Rcode.SERVFAIL)

    def _follow(
        self,
        parent: str,
        child: str,
        referral: list[Record],
        additionals: list[Record],
        budget: _Budget,
        nesting: int,
    ) -> list[str]:
        """The addresses of the child zone's nameservers. Glue is believed only for names
        inside the parent zone, the one the referring server is authoritative for; anything
        else in the additional section is ignored. Both are cached for later questions."""
        ns_records = [r for r in referral if r.name.lower() == child.lower()]
        ns_names = {decode_name(r.data, 0)[0].lower() for r in ns_records}
        glue = [
            r
            for r in additionals
            if _is_address(r) and r.name.lower() in ns_names and within(r.name, parent)
        ]
        self.delegations.put(child, Type.NS, Answer(Rcode.NOERROR, ns_records))
        for name, rtype in {(r.name.lower(), r.type) for r in glue}:
            records = [r for r in glue if r.name.lower() == name and r.type == rtype]
            self.delegations.put(name, rtype, Answer(Rcode.NOERROR, records))
        addresses = [_ip(r) for r in glue]
        if addresses or nesting >= MAX_NESTING:
            return addresses
        # no usable glue: look the nameservers up, IPv4 first, IPv6 if a name has none
        for ns_name in sorted(ns_names):
            for rtype in (Type.A, Type.AAAA):
                found = self._resolve(ns_name, rtype, budget, nesting + 1)
                self.delegations.put(ns_name, rtype, found)
                addresses += [_ip(r) for r in found.answers if _is_address(r) and r.type == rtype]
                if addresses:
                    return addresses
        return addresses

    def _closest(self, name: str) -> tuple[str, list[str]]:
        """The deepest zone above `name` whose nameservers' addresses are cached."""
        labels = name.rstrip(".").split(".")
        for i in range(len(labels)):
            zone = ".".join(labels[i:])
            delegation = self.delegations.get(zone, Type.NS)
            if delegation is None:
                continue
            addresses = []
            for record in delegation.answers:
                for rtype in (Type.A, Type.AAAA):
                    glue = self.delegations.get(decode_name(record.data, 0)[0], rtype)
                    addresses += [_ip(r) for r in glue.answers if _is_address(r)] if glue else []
            if addresses:
                return zone, addresses
        return ".", list(self.roots)

    def _ask_one_of(self, servers: list[str], name: str, qtype: int, budget: _Budget):
        """The first usable reply from these servers, tried in random order (so an attacker
        can't predict which one to impersonate), IPv4 before IPv6, or None."""
        v4 = [s for s in dict.fromkeys(servers) if ":" not in s]
        v6 = [s for s in dict.fromkeys(servers) if ":" in s]
        _shuffle(v4)
        _shuffle(v6)
        order = v4 + v6
        for server in order:
            budget.spend()
            try:
                reply = ask_untruncated(
                    name,
                    qtype,
                    server,
                    self.port,
                    self.timeout,
                    recursion=False,
                    randomise_case=self.randomise_case,
                )
            except OSError:
                continue
            if reply.header.tc or reply.header.rcode not in (Rcode.NOERROR, Rcode.NXDOMAIN):
                continue
            return reply
        return None


def _is_address(record: Record) -> bool:
    sizes = {Type.A: 4, Type.AAAA: 16}
    return sizes.get(record.type) == len(record.data)


def _ip(record: Record) -> str:
    return str(ipaddress.ip_address(record.data))
