"""Answer names outside our zone by asking an upstream resolver, and remember the answers."""

from app.cache import Cache
from app.message import Class, Question, Rcode, Record, Type, decode_name
from app.query import ask_untruncated
from app.zone import MAX_CHAIN, Answer, within


def on_the_chain(question: Question, records: list[Record]) -> list[Record]:
    """Only the records that answer this question: the CNAMEs from the name asked, then the
    records of the asked type at the end of that chain. Anything else an upstream put in its
    answer (an extra record for another name) is the classic way to poison a cache, so it's
    dropped, never cached."""
    kept: list[Record] = []
    name = question.name.lower()
    for _ in range(MAX_CHAIN + 1):
        here = [r for r in records if r.name.lower() == name and r.cls == Class.IN]
        wanted = [r for r in here if r.type == question.type]
        if wanted:
            return kept + wanted
        cnames = [r for r in here if r.type == Type.CNAME]
        if not cnames or question.type == Type.CNAME:
            break
        kept.append(cnames[0])
        name = decode_name(cnames[0].data, 0)[0].lower()
    return kept


def covering_soa(name: str, records: list[Record]) -> list[Record]:
    """An SOA for a zone the name is actually in, for negative caching; nothing else."""
    return [r for r in records if r.type == Type.SOA and within(name, r.name)][:1]


class Forwarder:
    def __init__(
        self,
        upstreams: list[tuple[str, int]],
        cache: Cache | None = None,
        timeout: float = 2.0,
    ):
        if not upstreams:
            raise ValueError("at least one upstream is needed")
        self.upstreams = upstreams
        self.cache = cache if cache is not None else Cache()
        self.timeout = timeout

    def resolve(self, question: Question) -> Answer:
        cached = self.cache.get(question.name, question.type)
        if cached is not None:
            return cached
        for host, port in self.upstreams:
            try:
                reply = ask_untruncated(question.name, question.type, host, port, self.timeout)
            except OSError:
                continue  # silent or unreachable: the next upstream
            if reply.header.tc or reply.header.rcode not in (Rcode.NOERROR, Rcode.NXDOMAIN):
                continue  # still truncated, SERVFAIL, REFUSED: the next upstream
            answers = on_the_chain(question, reply.answers)
            final = decode_name(answers[-1].data, 0)[0] if _ends_in_cname(answers) else None
            negative = covering_soa(final or question.name, reply.authorities)
            answer = Answer(Rcode(reply.header.rcode), answers, negative)
            self.cache.put(question.name, question.type, answer)
            return answer
        return Answer(Rcode.SERVFAIL)


def _ends_in_cname(records: list[Record]) -> bool:
    return bool(records) and records[-1].type == Type.CNAME
