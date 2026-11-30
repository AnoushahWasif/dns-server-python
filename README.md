# dns-server-python

A DNS server written from the raw bytes up, with only the Python standard library. It parses
and builds packets by hand (RFC 1035), and is being built out to answer from a zone, forward
to an upstream resolver, and resolve recursively from the root servers.

It started as the [CodeCrafters "Build your own DNS server"](https://app.codecrafters.io/courses/dns-server/overview)
starter (the first commit is the untouched template) and goes past it, with the attacks on DNS
in mind: malformed packets, compression loops, cache poisoning and amplification.

## Status

| Part | State |
|---|---|
| Wire format: header, question, record, compressed names | done, fuzz-tested |
| UDP server: FORMERR, NOTIMP, REFUSED, silence for replies | done |
| Answers from a zone file | next |
| Forwarding to an upstream resolver | planned |
| Recursive resolving from the root, TTL cache | planned |
| TCP, truncation, rate limiting | planned |

## Quick start

Needs [uv](https://docs.astral.sh/uv/).

```sh
uv sync
uv run python -m app.main            # listens on 127.0.0.1:2053/udp
dig @127.0.0.1 -p 2053 example.com   # in another terminal
uv run pytest                        # 67 tests
```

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
- 40,000 random and mutated packets per test run

## Structure

```
app/message.py    the wire format: parse and build
app/server.py     one query in, one reply out
app/main.py       the UDP loop
docs/ARCHITECTURE.md   decisions and the STRIDE threat model
tests/
```

## Limitations

- Only UDP for now, and no answers yet: everything valid gets REFUSED.
- No DNSSEC and no EDNS(0).
- Loopback only by default. Don't expose it to the internet: an open DNS server can be used
  to amplify attacks on other people.

## License

MIT. The starter template is from CodeCrafters.
