# Architecture

## Context

A DNS server written from the bytes up, with only the Python standard library. It started as
the CodeCrafters "Build your own DNS server" starter and grows past it: parsing and building
packets by hand (RFC 1035), answering from a small zone, forwarding to an upstream resolver,
and resolving recursively from the root servers with a cache.

The point is to understand the protocol well enough to see where its well-known attacks come
from (cache poisoning, amplification, malformed-packet crashes) and to defend against them in
code that can be read in an afternoon.

## Components

| Module | Job |
|---|---|
| `app/message.py` | The wire format: header, question, resource record, names with compression. Parse and build. Every malformed input becomes a `FormatError`. |
| `app/zone.py` | A zone read from a master file, and authoritative lookups in it. |
| `app/server.py` | One query packet in, one reply packet out (or nothing). |
| `app/main.py` | The UDP loop on port 2053, and the query log. |
| `app/query.py` | A small dig-like client; the resolver will reuse its `ask`. |
| later: `app/resolver.py` | Forwarding and recursive resolving, with the cache. |

## Data flow

```mermaid
flowchart LR
    C[client] -- UDP query --> S[server: app/main.py]
    S -- parse --> M[app/message.py]
    M -- FormatError --> F[FORMERR reply]
    M -- question --> R{answer from}
    R -- zone --> A[reply]
    R -- forward / recurse --> U[upstream or root servers]
    U -- reply, checked: id, question, bailiwick --> A
    A -- build --> C
```

## Decisions

1. **Standard library only.** No dnspython. Writing the parser is the project; a dependency
   would also be one more thing to keep patched.
2. **Parsing fails closed and loudly.** Every read checks the length first. Any problem
   (truncated packet, label over 63 bytes, name over 255, compression pointer loop or forward
   pointer) raises `FormatError`, which the server turns into a FORMERR reply. An `IndexError`
   escaping the parser counts as a bug and has a test.
3. **Every compression pointer must land before the run of labels it sits in.** "Point
   backwards" alone isn't enough: a pointer at byte 18 back to byte 15 reads forward to 18
   again and loops. Landing before where the current run started means each jump goes
   strictly lower, so the walk always ends, and real packets still pass because compression
   only ever refers to a name written earlier. No jump counter needed.
4. **The `app/` package and port 2053 stay** from the starter, so the CodeCrafters tester can
   still run it.
5. **Names inside RDATA are expanded when a record is parsed** (CNAME, NS, PTR, MX, SOA).
   Real servers compress them against the whole packet, so raw RDATA would be unreadable once
   the record leaves it. Types not on that list are kept byte for byte (RFC 3597).
6. **Compression keys on the exact case.** Resolvers randomise the case of their queries
   (0x20 encoding) and may check it comes back, so a name is only pointed at a same-case copy.
7. **A reply too long for UDP is sent as the question alone with TC set**, never as a partial
   answer that a resolver might cache as if it were complete.
8. **ANY gets NOTIMP** (RFC 8482 lets servers decline it). A tiny query with a huge reply is
   the textbook amplification attack.
9. **The zone file format is a strict subset of RFC 1035's**: what isn't supported
   (parentheses, `$INCLUDE`, wildcards, other classes) fails with the line number instead of
   being half-read. A CNAME must be alone at its name, and the only SOA is at the origin.
10. **Empty non-terminals answer NODATA, not NXDOMAIN.** With only `a.deep.path` in the zone,
    `deep.path` still exists. Answering NXDOMAIN there would tell resolvers that use
    aggressive negative caching (RFC 8020) that everything below it is gone too.
11. **A negative answer's SOA carries min(SOA TTL, MINIMUM) as its TTL** (RFC 2308), which is
    how long resolvers may remember "no such name".

## Threat model (STRIDE)

| Threat | Where | Response |
|---|---|---|
| **Spoofing:** cache poisoning with forged replies | resolver | Random 16-bit query ID from `secrets`, a fresh source port per upstream query, the reply's question must match ours, records outside the queried zone (out of bailiwick) are dropped. |
| **Tampering:** crafted packets that crash or hang the parser | `message.py` | Length checks on every read, compression limits (decision 3), fuzz-style tests with random bytes. |
| **Repudiation** | server | One log line per query: client, name, type, answer code. No query bodies kept. |
| **Information disclosure:** the server answering anyone's recursive queries (an open resolver) | server | Binds to 127.0.0.1 by default; recursion only for allowed client networks. |
| **Denial of service:** reflection and amplification (small spoofed query, big reply to the victim) | server | UDP replies capped at 512 bytes with the TC bit set beyond that, ANY queries refused (RFC 8482), per-client rate limit. |
| **Elevation of privilege** | process | Unprivileged port 2053 by default, so it never needs root. |

## Limitations

- No DNSSEC validation. A poisoned reply that passes the checks above is believed.
- No EDNS(0), so UDP replies stay at the classic 512-byte limit.
- No wildcards, and no TCP yet: a truncated reply tells the client to retry over TCP, which
  this server can't take until a later day.
