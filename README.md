# dns-server-python

A DNS server written from the raw bytes up, with only the Python standard library. It parses
and builds packets by hand (RFC 1035) answers authoritatively from a zone file, and resolves
everything else either by forwarding to an upstream resolver or recursively from the root
servers, through a TTL cache.

It started as the [CodeCrafters "Build your own DNS server"](https://app.codecrafters.io/courses/dns-server/overview)
starter (the first commit is the untouched template) and goes past it, with the attacks on DNS
in mind: malformed packets, compression loops, cache poisoning and amplification.

## Status

| Part | State |
|---|---|
| Wire format: header, question, record, compressed names | done, fuzz-tested |
| UDP server: FORMERR, NOTIMP, REFUSED, silence for replies | done |
| Authoritative answers from a zone file: CNAME chains, NXDOMAIN vs NODATA, negative TTLs | done |
| Name compression when building, truncation (TC) over 512 bytes | done |
| A small dig-like client | done |
| Forwarding to upstream resolvers, TTL cache, poisoned extras dropped | done |
| Recursive resolving from the root: bailiwick, 0x20, random ports, coalescing, limits, IPv6 nameservers | done |
| TCP (RFC 7766) on one selector loop, with connection limits; truncated upstream replies refetched over TCP | done |
| Response rate limiting per client network and response (like BIND's RRL), with slip | done |
| EDNS(0): bigger UDP replies (up to 1232 bytes), the OPT record, BADVERS | done |

## Quick start

Needs [uv](https://docs.astral.sh/uv/).

```sh
uv sync
uv run python -m app.main --zone examples/example.test.zone   # 127.0.0.1:2053/udp
uv run python -m app.query docs.example.test                  # in another terminal
uv run pytest                                                 # 273 tests
```

```
;; status: NOERROR, id: 13083, flags: qr aa rd
;; ANSWER
docs.example.test.  300  IN  CNAME  www.example.test.
www.example.test.   300  IN  CNAME  example.test.
example.test.       300  IN  A      192.0.2.10
```

Add `--forward 1.1.1.1` and names outside the zone are forwarded (for loopback clients only,
unless `--allow` says otherwise):

```
$ uv run python -m app.query www.github.com
;; status: NOERROR, id: 57890, flags: qr rd ra
;; ANSWER
www.github.com.  371  IN  CNAME  github.com.
github.com.      60   IN  A      135.235.149.144
```

Asked again, it comes from the cache, every TTL counting down to the smallest one's expiry.

Or `--recursive` to ask nobody's resolver and walk down from the root servers itself:

```
$ uv run python -m app.query www.bbc.co.uk
;; status: NOERROR, id: 7795, flags: qr rd ra
;; ANSWER
www.bbc.co.uk.                28800  IN  CNAME  www.bbc.co.uk.pri.bbc.co.uk.
www.bbc.co.uk.pri.bbc.co.uk.  300    IN  CNAME  bbc.map.fastly.net.
bbc.map.fastly.net.           60     IN  A      151.101.140.81
```

## What a forged reply has to get past

The resolver's upstream queries are where cache poisoning happens, so each one carries
secrets an attacker who can't see the traffic has to guess, and each reply is checked:

| Check | What it stops |
|---|---|
| 16-bit query ID from `secrets` | blind guessing of the ID alone |
| Source port picked from `secrets` per query | the Kaminsky attack's fixed port |
| 0x20: the name sent in random mixed case, echoed exactly | adds about a bit per letter |
| Connected socket | replies from any other address |
| Bailiwick: glue and answers only for names in the responding server's zone | the classic "additional record" poisoning |
| Only the question's own CNAME chain is cached | extra records riding along in a real reply |
| Identical questions share one lookup | parallel queries that multiply a forger's odds |
| Referrals must go down; 60 queries per question | hostile zones sending us in circles |
| Glue kept apart from answers (RFC 2181) | a parent's glue served as if it were the zone's own answer |

And on the other side, so the server can't be used against someone else: ANY is declined,
UDP replies stop at 512 bytes (1232 for a client that sends EDNS(0)), and replies are rate
limited per client network and response. A burst of 200 queries for one name got 40
answers, 80 empty truncated replies (a real client retries over TCP) and 80 drops. Random
made-up names don't get round it, since every NXDOMAIN from a zone shares one bucket: the
same 40/80/80. Asking for 4 real names 50 times each got 160 answers, which is the price of
not limiting a busy network as hard as a flood; a wider cap of 100 replies a second per
network still holds.

Each row has a test with a hostile fake server, on a small internet of fake root, TLD and
zone servers running on 127.0.0.2 to 127.0.0.7.

An answer too big for UDP comes back truncated, and whole over TCP:

```
$ uv run python -m app.query google.com TXT
;; status: NOERROR, id: 14636, flags: qr tc rd ra
$ uv run python -m app.query google.com TXT --tcp
;; status: NOERROR, id: 11777, flags: qr rd ra
;; ANSWER
google.com.  299  IN  TXT  "google-site-verification=wD8N7i1JTNTkezJ49swvWW48f8_9xveREV4oB-0Hf5o"
...
```

`dig @127.0.0.1 -p 2053 docs.example.test` works too. Windows' `nslookup` ignores `-port`
and never reaches the server, which is why the client exists.

The example zone uses `.test` (reserved for testing) and documentation addresses, so nothing
in it points at a real host.

## What the parser refuses

Every one of these is a `FormatError`, which the server answers with FORMERR. None of them can
crash it or hang it:

- packets cut off anywhere (every truncation of a real query is tested)
- question or record counts bigger than the packet
- labels over 63 bytes, names over 255 bytes, including names that only get too long once
  compression pointers are followed
- compression pointers that point forwards, at themselves, or back into their own name: the
  ways to make a parser loop forever
- reserved label types, and labels that aren't plain ASCII
- names inside CNAME, NS, MX and SOA data that run past the record's length
- 40,000 random and mutated packets per test run

## Structure

```
app/message.py    the wire format: parse and build
app/zone.py       zone files and authoritative lookups
app/server.py     one query in, one reply out
app/main.py       UDP and TCP listeners and the query log
app/tcp.py        TCP framing, and the selector loop that serves connections
app/ratelimit.py  response rate limiting per client network and response
app/query.py      the dig-like client
app/cache.py      TTL cache with negative caching
app/forwarder.py  asks upstream resolvers, keeps only the question's chain
app/resolver.py   recursive resolving from the root
examples/         an example zone
docs/ARCHITECTURE.md   decisions and the STRIDE threat model
tests/
```

## Limitations

- No DNSSEC validation, in forwarding or recursion.
- IPv6 nameservers are tested on `::1` only: this laptop has no IPv6 route, so there's been no
  live lookup through one. The root hints are IPv4 only, and `--forward` takes IPv4 upstreams.
- No DNSSEC, no wildcards, no zone transfers.
- EDNS(0) is only on the client side of the server: queries to upstreams and to other
  nameservers don't send an OPT record, so a big upstream answer still comes over TCP.
  EDNS options (cookies, padding, client subnet) are ignored.
- At most 500 TCP connections at once. On Windows the selector is `select()`, which takes
  at most 512 sockets; on Linux the cap could go much higher.
- Zone files are a strict subset of the RFC 1035 format (no parentheses, `$INCLUDE`).
- Loopback only by default. Don't expose it to the internet: an open DNS server can be used
  to amplify attacks on other people.

## License

MIT. The starter template is from CodeCrafters.
