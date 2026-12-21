# Architecture

## Context

A DNS server written from the bytes up, with only the Python standard library. It started as
the CodeCrafters "Build your own DNS server" starter and grows past it: parsing and building
packets by hand (RFC 1035), answering from a small zone, forwarding to an upstream resolver,
and resolving recursively from the root servers with a cache.

The point is to understand the protocol well enough to see where its well-known attacks come
from (cache poisoning, amplification, malformed-packet crashes) and to defend against them in
code that can be read in an afternoon.

Next: turning it into a DNS security sensor for small networks. The proposed design is in
[SENSOR.md](SENSOR.md).

## Components

| Module | Job |
|---|---|
| `app/message.py` | The wire format: header, question, resource record, names with compression. Parse and build. Every malformed input becomes a `FormatError`. |
| `app/zone.py` | A zone read from a master file, and authoritative lookups in it. |
| `app/server.py` | One query packet in, one reply packet out (or nothing). |
| `app/main.py` | UDP and TCP on port 2053, and the query log. |
| `app/tcp.py` | DNS over TCP framing (RFC 7766), and the selector loop that serves TCP clients. |
| `app/ratelimit.py` | Response rate limiting for UDP, per client network and response. |
| `app/query.py` | A small dig-like client; the forwarder uses its `ask`. |
| `app/cache.py` | Answers kept for their TTL, negative answers for the SOA minimum, LRU-capped. |
| `app/forwarder.py` | Names outside the zone, asked of upstream resolvers; only the question's chain is kept. |
| `app/resolver.py` | Recursive resolving from the root servers: referrals, glue, CNAMEs across zones. |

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
4. **It still starts the way CodeCrafters expects**: `app/main.py`, port 2053, nothing to
   install (`.codecrafters/run.sh` is plain `python3`), and `--resolver ip:port` for the
   forwarding stage. Passing every stage isn't the goal: early stages expect canned answers
   for any name, which this server refuses to make up.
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

12. **From an upstream reply, only the question's own chain is kept**: the CNAMEs from the
    name asked and the records of the asked type at the end. Extra records for other names
    are how classic cache poisoning works ("while you're here, bank.test is at 6.6.6.6"), so
    they are dropped before the cache sees them. The SOA is kept only if it covers the name.
13. **Recursion is for allowed networks only** (`--allow`, loopback by default). Everyone
    gets authoritative answers for the zone; nobody else gets forwarding, and RA tells each
    client the truth about which it is.
14. **The cache caps TTLs at a day, entries at 10,000 (LRU), and never caches SERVFAIL or a
    negative answer without an SOA** (RFC 2308). A cached answer expires at its smallest TTL
    and every record's TTL counts down together.
15. **Queries run on a bounded worker pool; past `workers * 4` waiting, packets are dropped.**
    A slow upstream can't stall everyone, and a flood costs the flooder, not our memory.
16. **Upstreams are IP addresses, never hostnames**: looking up the upstream's own name would
    need the DNS this server provides.

17. **Every upstream query carries three secrets an off-path forger has to guess**: the 16-bit
    ID and the source port (both from `secrets`, the port not left to the OS), and the name's
    0x20 mixed case, about one bit per letter. The reply must echo all three exactly. The
    mixing is undone afterwards only where the reply copied our exact spelling, which real
    servers do through compression pointers into the question (CNAME targets, SOA owners).
18. **Bailiwick.** Glue is believed only for nameservers inside the zone of the server that
    sent it, and an answer only for names inside the zone of the server asked. A `.test`
    server can't plant an address for a name under `.alt`, and `example.test` can't answer for
    `other.test` (both tested with hostile fake servers).
19. **Referrals must go strictly down**: closer to the name and inside the referring zone.
    Sideways or upward referrals are SERVFAIL, so two servers can't bounce us between them.
20. **Each client question has a budget**: 60 upstream queries in all, 16 referrals per
    name, nameserver lookups nested at most 4 deep. A hostile zone can make us do bounded
    work, never unbounded work.
21. **Identical questions in flight share one lookup.** Fewer upstream queries, and an
    attacker can't trigger 50 parallel queries for one name to multiply their chances of
    winning a race with a forged reply (the birthday attack).
22. **An authoritative zone hands names below a cut to the child with a referral**, as real
    servers do, not NXDOMAIN.

23. **TCP is served alongside UDP, with three limits**: at most 64 open connections (new ones
    past that are closed at once), 10 seconds idle between messages, and a deadline for each
    whole message rather than for each read, so a client dribbling a byte every few seconds
    (slowloris) still gets cut off. Decision 30 replaces the thread per connection.
24. **A truncated upstream reply is fetched again from the same server over TCP**, in both
    the forwarder and the resolver. Over TCP the server's own replies are never truncated.

25. **Glue lives in its own cache** and is used only to find nameservers. A client asking for
    a nameserver's address gets that zone's own answer, never the parent's glue, which ranks
    lower (RFC 2181 5.4.1).
26. **UDP replies are rate limited per client network** (/24, /56), since a spoofed flood
    rotates source addresses: 20 a second with bursts of 40 by default. Over the limit, every
    second reply "slips" out as an empty truncated reply (a real client retries over TCP,
    which can't be spoofed) and the rest are dropped. A burst of 200 queries from one client
    got 41 answers, 78 truncated replies and 81 drops. TCP isn't rate limited. Decision 29
    narrows the buckets to one per network and response.
27. **Rate limiting is summed up in the log every 10 seconds**, never a line per dropped
    packet: under a flood, per-packet logging would be a second flood, onto the disk.
28. **EDNS(0) raises the UDP limit to what the client says it takes, capped at 1232 bytes**
    (the DNS flag day 2020 value, which stays under common path MTUs so replies aren't
    fragmented) and never below 512. Every reply to an EDNS query carries our own OPT record,
    truncated and error replies included (RFC 6891 7). A version other than 0 gets BADVERS; two
    OPT records, or one outside the additional section or not owned by the root, get FORMERR.
    The cost: a 37-byte EDNS query can now draw a 1232-byte reply (about 33x, against about
    20x for 512 bytes from a 26-byte query). Rate limiting (decision 26) still caps the volume
    per client network, and ANY is still declined.
29. **The rate limit is keyed on the response too**, as BIND's RRL does: an answer counts
    against its name and type, every NXDOMAIN from a zone against that zone (so random names
    can't each get a fresh bucket), every error against one shared bucket. One client asking
    for many names, or a NAT full of them, is no longer limited as hard as a flood of one
    name. A wider cap, 5x the rate by default (`--all-rate`), still holds all responses to a
    network together, so rotating through real names can't multiply the volume without end.
    The check moves after the reply is built, since the key comes from the reply: a flood now
    costs a zone lookup per packet, and recursion for clients in `--allow`. Measured on 200
    queries from one network: one name or random names 40 sent / 80 slipped / 80 dropped; 4
    real names in turn 160 / 20 / 20.
30. **TCP is served by one thread with a selector, not a thread per connection.** Only
    complete queries go to a pool of 8 workers, since answering can mean waiting on an
    upstream; a slow answer holds up its own connection and nobody else's. Each connection
    has one query out at a time and gets its replies in order, and isn't read from while a
    query is out, so a client can't queue up unbounded work. The idle limit now covers both
    sending the next message and reading the last reply, so a client that stops reading is
    cut off too. Idle connections cost memory, not threads, so the cap went from 64 to 500:
    measured on Windows, 450 idle connections ran on 3 threads in all, and a query on the
    450th was answered in 3 ms. Not above about 510, because Windows' `select()` takes at
    most 512 sockets.
31. **The resolver reaches nameservers over IPv6 too, but tries IPv4 first.** AAAA glue is
    kept next to A glue, with the same bailiwick check and a size check (16 bytes), and a
    nameserver with no glue is looked up by A, then by AAAA if it has none. Queries over IPv6
    get the same random ID, random source port and 0x20 case. Within each family the order
    stays random; IPv4 goes first so a host without IPv6 only spends queries on IPv6 when
    nothing else is left. On this laptop, which has no IPv6 route, such a query fails in about
    0.1 ms ("network unreachable") and costs one query from the budget of 60.
32. **Our own queries to upstreams and nameservers carry EDNS(0) too**, offering 1232 bytes,
    so a big answer comes in one UDP packet instead of truncated and then again over TCP.
    Measured against 1.1.1.1 for google.com TXT (about 1 KB): median of 5, 104 ms before
    (UDP then TCP) and 30 ms after. A server that answers FORMERR or NOTIMP without an OPT
    of its own doesn't speak EDNS and is asked once more without it, TCP retry included. A
    server that doesn't answer isn't: since DNS Flag Day 2019, silence is not read as "try
    without EDNS", which would double the wait on every dead server.

## Threat model (STRIDE)

| Threat | Where | Response |
|---|---|---|
| **Spoofing:** cache poisoning with forged replies | forwarder | Done: random 16-bit query ID from `secrets`, a fresh socket (so a fresh OS-chosen source port) per upstream query, connected so other addresses are dropped, the reply's question must match ours exactly, and only records on the question's chain are kept (decision 12). Recursion adds a source port from `secrets`, 0x20 mixed case, bailiwick checks on glue and answers, and coalescing of identical questions (decisions 17, 18, 21). |
| **Tampering:** crafted packets that crash or hang the parser | `message.py` | Length checks on every read, compression limits (decision 3), fuzz-style tests with random bytes. |
| **Repudiation** | server | One log line per query: client, name, type, answer code. No query bodies kept. |
| **Information disclosure:** the server answering anyone's recursive queries (an open resolver) | server | Binds to 127.0.0.1 by default; recursion only for `--allow` networks (decision 13). |
| **Denial of service:** reflection and amplification (small spoofed query, big reply to the victim) | server | UDP replies capped at 512 bytes, or 1232 for EDNS clients (decision 28), with the TC bit set beyond that, ANY declined (RFC 8482), bounded worker pool that sheds load (decision 15), TCP connections capped and idle ones closed without holding a thread (decisions 23, 30), response rate limiting per network and response, with slip and a per-network cap (decisions 26, 29). |
| **Elevation of privilege** | process | Unprivileged port 2053 by default, so it never needs root. |

## Limitations

- No DNSSEC validation. A poisoned reply that passes the checks above is believed.
- IPv6 nameservers are only tested on `::1`; no live lookup has gone through one. The root
  hints are IPv4 only.
- EDNS options are ignored, from clients and from upstreams.
- No wildcards.
- The rate limit is checked after the reply is built, so a spoofed flood still costs a
  lookup per packet, and recursion if its source is inside an `--allow` network.
