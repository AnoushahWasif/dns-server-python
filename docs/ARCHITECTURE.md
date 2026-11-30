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
| `app/main.py` | The UDP server on port 2053. |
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
