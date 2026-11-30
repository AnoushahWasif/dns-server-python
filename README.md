# dns-server-python

A DNS server written from the raw bytes up, with only the Python standard library. It parses
and builds packets by hand (RFC 1035) answers authoritatively from a zone file, and forwards
everything else to upstream resolvers through a TTL cache. Recursive resolving from the root
servers is next.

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
| Recursive resolving from the root | next |
| TCP, rate limiting | planned |

## Quick start

Needs [uv](https://docs.astral.sh/uv/).

```sh
uv sync
uv run python -m app.main --zone examples/example.test.zone   # 127.0.0.1:2053/udp
uv run python -m app.query docs.example.test                  # in another terminal
uv run pytest                                                 # 170 tests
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
app/main.py       the UDP loop and the query log
app/query.py      the dig-like client
app/cache.py      TTL cache with negative caching
app/forwarder.py  asks upstream resolvers, keeps only the question's chain
examples/         an example zone
docs/ARCHITECTURE.md   decisions and the STRIDE threat model
tests/
```

## Limitations

- Only UDP for now. A truncated upstream reply is skipped, since there's no TCP to retry on.
- Forwarding trusts the upstream for the records it keeps: no DNSSEC validation.
- No DNSSEC, no EDNS(0), no wildcards, no zone transfers.
- Zone files are a strict subset of the RFC 1035 format (no parentheses, `$INCLUDE`).
- Loopback only by default. Don't expose it to the internet: an open DNS server can be used
  to amplify attacks on other people.

## License

MIT. The starter template is from CodeCrafters.
