# dns-server-python

A DNS server for a home or small office that watches for trouble. It blocks names on threat
feeds, flags devices that look infected (malware-generated names, data smuggled out in DNS
lookups), and says why in plain words. It runs on the Python standard library alone, down to
parsing the packets.

![The admin page: lookups per hour, and two findings with their reasons and verdict buttons](docs/images/admin.png)

*A generated day, not a real network. The flags come from the real detector run over it.*

Try it without touching your network (about half a minute to generate):

```sh
uv sync
uv run python -m scripts.demo_log demo
uv run python -m app.admin --set-password
uv run python -m app.admin --db demo/queries.db     # http://127.0.0.1:8053/
```

Underneath is a full DNS server: it answers from a zone file, and resolves everything else by
forwarding or recursively from the root servers, through a TTL cache. It started as the
[CodeCrafters "Build your own DNS server"](https://app.codecrafters.io/courses/dns-server/overview)
starter (the first commit is the untouched template) and goes past it, with the attacks on DNS
in mind: malformed packets, compression loops, cache poisoning and amplification.

It hasn't run on a real network yet. The [pilot](docs/PILOT.md) is next, and its false-alarm
numbers will go here.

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
| EDNS(0): bigger UDP replies (up to 1232 bytes), the OPT record, BADVERS, and on upstream queries | done |
| Blocklists and an allowlist, with the reason in an Extended DNS Error; CNAME targets checked too | done |
| Query log in SQLite: never slows an answer, 30-day retention, optional hashed clients | done |
| Threat feeds: checked before use, last good copy kept, refreshed in the background | done |
| A model that spots malware-generated (DGA) domain names, scored in pure Python | done |
| Rules that spot DNS tunnels (data hidden in names), checked on generated traffic | done |
| `--detect`: both run over the query log every minute, findings flagged with reasons | done |
| A config file (`--config`), and no rate limiting for the home network's own devices | done |
| Admin page: flags, blocks, search, CSV export, "allow this domain" | done |
| Docker image (non-root, read-only, health check), built and scanned in CI | done |
| Home-network pilot ([runbook](docs/PILOT.md)) | next |

## Quick start

Needs [uv](https://docs.astral.sh/uv/).

```sh
uv sync
uv run python -m app.main --zone examples/example.test.zone   # 127.0.0.1:2053/udp
uv run python -m app.query docs.example.test                  # in another terminal
uv run pytest                                                 # 769 tests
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

For a long-running sensor, put the settings in a file
([examples/sensor.toml](examples/sensor.toml)) and run `python -m app.main --config sensor.toml`.
Keys are the flag names with underscores (`query_log` for `--query-log`), checked by the same
code as the flags. A mistake stops the start and says where:

```
$ uv run python -m app.main --config sensor.toml
python -m app.main: error: sensor.toml line 3, query-log: unknown setting; did you mean query_log?
```

Flags and the file can be mixed, but the same setting in both is refused rather than one
silently winning.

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

The owner's own devices aren't limited: a client on an `--allow` network with a LAN address
(10/8, 172.16/12, 192.168/16, loopback, link-local, IPv6 fc00::/7) skips the limiter, since a
router doesn't let those sources in from the internet, and the limiter's /24 buckets would
otherwise lump a whole household together. An allowed public range, even `0.0.0.0/0`, stays
limited. `--limit-allowed` limits everyone.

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

### Blocking

`--blocklist` takes a file of domains, one per line, and blocks each one and every name under
it. `--allowlist` names domains that are never blocked, whatever a blocklist says. A block is
NXDOMAIN, and a client that speaks EDNS also gets an Extended DNS Error (RFC 8914) saying why:

```
$ uv run python -m app.main --forward 1.1.1.1 --blocklist examples/threats.txt --allowlist examples/allowlist.txt
$ uv run python -m app.query example.com
;; status: NXDOMAIN, id: 19664, flags: qr rd ra
;; EXTENDED ERROR 15 (Blocked): example.com is on the threats list
$ uv run python -m app.query www.example.com     # allowlisted
;; status: NOERROR, id: 22954, flags: qr rd ra
```

The list is named after its file. A name that only points at a blocked domain through a CNAME
is blocked too (trackers and malware hosts hide that way), unless the name asked is allowlisted.
The query log shows each block and its reason.

There's no "this site is blocked" page: nearly every site is HTTPS, so the browser would show a
certificate error for it. The check doesn't grow with the list. Answering from the zone on this
laptop (running slow at the time), it went from 7,086 to 6,533 queries a second with 200,000
names listed, and from 7,327 to 6,822 with a million (94 MiB of memory): about 7% fewer. A
forwarded query takes milliseconds, so there the check is lost in the noise. Blocked names get
faster, since they skip the lookup. `python -m scripts.bench_policy` measures it.

### Threat feeds

`--feed` adds a public list of malicious domains, downloaded in the background every 6 hours
(`--feed-every`) and kept on disk (`--feed-dir`), so a restart blocks from the first query, even
offline. Edited block and allow files are picked up within 10 seconds, no restart.

| Feed | What | Licence | Size on 23 Dec 2026 |
|---|---|---|---|
| `urlhaus-filter` | [malware-filter](https://gitlab.com/malware-filter/urlhaus-filter)'s copy of abuse.ch [URLhaus](https://urlhaus.abuse.ch/): malware download hosts | CC0 and MIT (URLhaus: CC0) | 2,867 domains (and 18,446 IP addresses, skipped) |
| `cert-pl` | [CERT Polska's warning list](https://cert.pl/en/warning-list/): phishing and scams | "may be used by any user for any purpose, including commercial" | 130,925 domains |
| `name=https://...` | any list, one domain per line or hosts format | yours to check | |

```
$ uv run python -m app.main --forward 1.1.1.1 --feed urlhaus-filter --feed cert-pl
feed urlhaus-filter: 2,867 names (+2,867, -0), 18,446 IP addresses skipped
feed cert-pl: 130,925 names (+130,925, -0)
blocking 133789 names, allowing 0
127.0.0.1 alan01.com A NXDOMAIN blocked: alan01.com is on the cert-pl list
```

A feed is a way in: whoever controls it decides what your network can't reach. So an update is
used only if it passes these checks, and otherwise the last good copy stays and the log says why:

- it was fetched over HTTPS (redirects too), under 50 MB, within 30 seconds;
- it doesn't block, or block a parent of, anything on [a hand-picked list](app/never_block.txt)
  of names that must keep working: connectivity checks, OS updates, certificate checks, sign-in
  pages, shared platforms like `amazonaws.com` (names *under* them may be listed: malware lives
  in S3 buckets too), shared suffixes like `co.uk`, and big sites;
- it doesn't list a whole top-level domain;
- it hasn't shrunk or grown by more than half since the last good copy;
- at most 10% of its lines aren't domain names (more means the format changed).

IP addresses are skipped: nobody looks one up, so DNS can't block it. That's 87% of the
URLhaus list. The stored copy is checked against a SHA-256 written next to it, so a copy edited
behind the server's back isn't used. 133,789 names take 16 MiB; rebuilding the rules after an
update takes 0.09 s, off the answer path.

### Query log

`--query-log queries.db` writes every reply sent to SQLite: time, client, name, type, result,
the block reason if there was one, and UDP or TCP. It's what detection will read.

```
$ uv run python -m app.main --forward 1.1.1.1 --blocklist examples/threats.txt --query-log queries.db --hash-clients
$ sqlite3 queries.db "SELECT client, name, rcode, blocked, transport FROM queries"
4046cf0a7ebfe2a1|example.com|3|example.com is on the threats list|udp
4046cf0a7ebfe2a1|www.wikipedia.org|0||udp
4046cf0a7ebfe2a1|example.com|3|example.com is on the threats list|tcp
```

- **It never slows an answer.** The row goes on a bounded queue after the reply is sent, and a
  writer thread inserts batches. If the queue is full (a flood, a stuck disk), the row is
  dropped and counted, and a warning says how many every 10 seconds. With three servers side by
  side on this laptop, median latency was the same with no log, with a log, and with a log
  whose writer was stuck and dropping everything (285 to 304 µs); p99 was 1 to 11% higher with
  the log. The writer manages 130,000 to 190,000 rows a second, far more than this server
  answers, so in practice rows are only lost when the disk stops. A failed write (a full disk)
  is counted too, and DNS carries on.
- **It forgets.** Rows older than `--retention-days` (30 by default) are deleted at start and
  every hour, and so are flags nobody has seen for that long. A DNS log is everyone's browsing
  history.
- The same file has a `flags` table for what detection finds: one row per kind, rule, device
  and domain, with the reason in words and the numbers as JSON. A log made by an older version
  gets the table added on start, rows kept.
- **It's the only copy.** With `--query-log`, lookups aren't printed on the console, because
  Docker and journald keep what's printed: unhashed, and past the retention period. Findings
  are still printed, with the device as the log has it, and so is the address of a client
  whose connection failed, without a name.
- **`--hash-clients`** stores a keyed hash (HMAC-SHA256, 64 bits) of each address instead of the
  address. The key is made on first use and kept next to the database (`queries.key`), so a
  device keeps the same hash across restarts. Hashes can still be linked to each other; that's
  what lets detection group by device.
- **`--no-log 192.168.1.40`** leaves a device out, for someone who doesn't want to be logged.
  It's still answered and blocked, but its lookups are never written, so detection can't see
  it. What the log already holds on it is deleted at the next start. It goes by address, so
  the device needs a fixed one. One address each, not a range: a typo in a range could stop
  the whole log without anyone noticing.
- Deleted rows are overwritten with zeros in the file. SQLite would otherwise leave the names
  readable there until the space was reused.
- The database and key are created readable by their owner only, and the server won't start if
  others can read them (on Linux and macOS; Windows has no mode bits to check).
- Rate-limited and dropped packets are counted, not logged. SIGTERM stops the server the way
  Ctrl+C does, so queued rows are written.

`python -m scripts.bench_querylog` measures it.

### DGA model

Some malware makes up a fresh list of domains every day (a domain generation algorithm, DGA) and
its owner registers one, so no blocklist has the name yet. [notebooks/dga.ipynb](notebooks/dga.ipynb)
trains a model on how names look: length, entropy, digits, vowels, runs, and how likely each letter
pair is in normal names. It is tested only on malware families it never saw in training, with the
threshold set so 1 in 1,000 normal names is flagged.

| | Caught (unseen families) | False alarms, top 100k names | False alarms, ranks 500k to 1M |
|---|---|---|---|
| Gradient-boosted trees (ships) | 45.9% | 0.1% (set) | 0.49% |
| Logistic regression | 33.3% | 0.1% (set) | not measured |

- Per family it's mostly all or nothing: 11 of 41 families are caught 90% or more, 7 not at all.
  Five of those seven build names from words or pronounceable syllables (suppobox, nymaim2,
  banjori, pitou, ngioweb), which character statistics can't separate from real names.
- So a DGA score is a flag for someone to look at, never a block.
- The model ships as JSON (150 small trees), never as a pickle, and is checked on load: a bad
  file turns detection off instead of running anything. The server's scores match scikit-learn's
  to within 1e-15. Scoring needs no numpy.
- Internationalised names (`xn--...`) aren't scored: as letters they look random.

Data: normal names from the [Majestic Million](https://majestic.com/reports/majestic-million)
(CC BY 3.0), DGA names from the example lists in
[baderj/domain_generation_algorithms](https://github.com/baderj/domain_generation_algorithms)
(only the lists are read; nothing from it is committed or run). Registered domains come from a
dated copy of the [Public Suffix List](https://publicsuffix.org/) (MPL-2.0),
updated with `python -m scripts.update_psl`. To retrain: `uv sync --group notebook`, then run
the notebook (about 7 minutes here).

### Detection

`--detect` (with `--query-log`) runs a detector beside the server: every minute over the last
10 minutes of the log, and every hour over the last day. It never touches the answer path,
and a run that fails is logged and the next one goes ahead. What it finds goes into the log's
`flags` table and the server's output, once per finding:

```
$ uv run python -m app.main --zone examples/example.test.zone --query-log q.db --detect
... detection on: tunnelling rules and the DGA model, every minute
  (40 TXT lookups of 60-hex names under example.test, then a minute later:)
... flag: 127.0.0.1: 40 different names of 52+ characters under example.test in 10 minutes (limit 20). Data hidden in names looks like this.
... flag: 127.0.0.1: 40 different names under example.test asked for TXT records in 10 minutes (limit 30). These carry data back.
$ sqlite3 q.db "SELECT client, domain, rule, times FROM flags"
127.0.0.1|example.test|long_names/10m|1
127.0.0.1|example.test|data_records/10m|1
```

From the DGA model it raises two kinds of flag:
- **A burst:** one device asking for 3 or more made-up looking names that don't exist within
  10 minutes. Malware hunting for the one name its owner registered does exactly this.
- **A single made-up looking name that exists**, marked as worth a look: the model's false
  alarms (short or run-together real names) land here, since real sites resolve.

Blocked lookups, local names (`.local`, `.lan`, `home.arpa`) and reverse lookups aren't scored.
A name under a private suffix from the Public Suffix List (`d7mkfjxxsidmm4.cloudfront.net`,
`someone.github.io`) only counts towards a burst. The hosting company picked that label, often
at random, so it can't raise a single-name flag. Running three generated days through the
detector showed why: 1,404 single-name flags, every one a CloudFront name, and none after
the change. Bursts still score these names, because some DGA families use dynamic DNS
(mewsei on `no-ip.org`, symmi and corebot on `ddns.net`) and ask mostly for names that don't
exist.
If the model file doesn't pass its checks, DGA detection is off with a warning and the
tunnelling rules still run.

### Admin page

A separate process, on loopback by default, reading the query log read-only:

```sh
uv run python -m app.admin --set-password          # once; stored as a scrypt hash
uv run python -m app.admin --db queries.db --allowlist my-allowlist.txt
# then open http://127.0.0.1:8053/
```

It shows lookups per hour, the last week's findings with their reasons, the last day's
blocks, a search over 30 days, and CSV exports. If nothing has been logged for an hour it says
so, since the sensor may be down or devices may be going around it. Each block has an **Allow** button. It adds the domain to the
allowlist file the DNS server was started with, which the server reloads within 10 seconds,
and appends who, from where and when to `admin-audit.jsonl`.

A tunnel usually sets off several rules, so flags on the same device and domain are shown as
one finding, with **Real** and **False alarm** buttons (and **Undo**) that mark all of them. If
another rule fires after the verdict, the finding comes back for review. The choice goes to
`verdicts.jsonl` next to the log, one JSON line each with the last one winning, so the log
itself stays read-only. A verdict names the flag by kind, rule, device and domain, so it still
applies if the flag is purged and found again. The pilot's false-alarm numbers come from
these. Retention doesn't touch this file: it keeps the device (hashed, with
`hash_clients`) and domain of each marked flag until you delete it.

What protects it:
- **Password:** one account, with the password stored as a scrypt hash (0.4 s a try on this
  laptop). Five wrong tries lock sign-in for 15 minutes, and while it's locked passwords
  aren't even checked.
- **Sessions:** kept on the server. The cookie is HttpOnly and SameSite=Strict, and Secure
  with `--secure-cookie` behind HTTPS.
- **Forms:** every POST needs the session's CSRF token.
- **DNS rebinding:** the Host header must name this server, so a web page that points its own
  name at 127.0.0.1 gets a 400.
- **What the browser may do:** a CSP of `default-src 'none'`, no framing, every value
  HTML-escaped. A domain called `<script>...` shows up as text.
- **Exports:** CSV cells that start like a formula (`= + - @`) get a leading apostrophe.
- **Allow:** refuses public suffixes (`com`, `co.uk`). It writes the allowlist by temp file
  and rename, so the DNS server never reads half a file.
- **The log:** opened with `mode=ro`, so a bug in the admin page can't change it. Request
  logs leave out query strings, since a search term is someone's browsing.

### Tunnelling rules

A tunnel hides data in query names, so it shows up as many different names under one domain,
often long and encoded, often asking for TXT or NULL records that carry data back.
[app/detect/tunnel.py](app/detect/tunnel.py) counts those per device and domain, over 10
minutes for a tunnel in use and over a day for a slow leak, and each flag says which number
crossed which limit:

> 601 different names of 52+ characters under tunnel.example in 10 minutes (limit 20). Data
> hidden in names looks like this.

On generated traffic (`python -m scripts.tunnel_check`, a few seconds):

| Generated stream | Caught |
|---|---|
| iodine-style (base32, NULL records), 20 or 1 query a second | in the first minute |
| dnscat2-style (hex, TXT/CNAME/MX), 5 a second; 1 every 10 s | first minute; after 3 minutes |
| dns2tcp-style (base32, TXT), 10 a second | in the first minute |
| Slow leak, 30 hex characters in an A lookup every 10 or 30 s | over the day |
| Slow leak, one a minute | **missed** (1,424 names, under the day limit of 2,000) |
| Beacon asking for TXT orders every 1 or 5 minutes | over the day |
| A normal day: 8 devices, 48,362 lookups, with video, ad frames, Apple push, CloudFront | nothing flagged by these rules (the DGA model's CloudFront false alarms are covered above) |

The tunnels are written from how each tool encodes data; no tool was run. The normal day is
built from patterns real services use, so "nothing flagged" says the limits aren't silly,
not what a real network will do; the pilot measures that. Making it caught one problem: ad
frames use 32-character hex names, so the first limit for a "long" name (40) flagged them,
and it's now 52. Antivirus and mail-blocklist services that ask questions over DNS by design
are skipped ([never_flag.txt](app/detect/never_flag.txt)); without that, one device's
antivirus is flagged as a tunnel.

### Pilot report

```sh
uv run python -m app.report --db queries.db --days 28 > pilot.md
```

It reads the log (read-only) and the verdicts file and writes markdown. You get a summary
(lookups, devices, share blocked, findings split into real, false alarm and not reviewed,
false alarms a day), then a table per UTC day, flags by rule, and blocks by list. A day with no
lookups still gets a row, so a gap where the sensor was down shows up. The pilot's numbers in
this README will come from this, not from counting by hand. As on the admin page, a tunnel
that sets off five rules is one finding, so a false alarm isn't counted five times.

### Docker

`docker-compose.yml` runs the sensor and the admin page from one image, with the config in
[examples/docker/sensor.toml](examples/docker/sensor.toml) (forwarding, both feeds, the log
with hashed clients, detection):

```sh
cp .env.example .env     # and put this machine's LAN address in it
mkdir data && touch data/allowlist.txt && sudo chown -R 10001 data
docker compose run --rm admin --set-password --password-file /data/admin.json
docker compose up -d
```

- The image is `python:3.14-slim`, pinned by digest, plus the `app/` folder. Nothing is
  installed, and pip is removed: it vendors an old setuptools that Trivy flags, and the
  server never needs it.
- It runs as uid 10001, not root. Both services are read-only with every capability dropped,
  and only `/data` is writable.
- The health check opens a TCP connection to port 53 rather than sending a query, so it doesn't
  add a row to the log every 30 seconds.
- DNS is published on the LAN address only. Ubuntu's own resolver already holds port 53 on
  loopback, so publishing on every address fails there.
- The admin page is published on the host's loopback only (`127.0.0.1:8053`).
- `docker-compose.host.yml` puts the sensor on the host's network, for when Docker shows
  every device as one address.
- CI builds the image and starts it read-only with no capabilities. It waits for the health
  check, checks the uid, and asks a question over UDP and TCP. Then Trivy scans the image
  (HIGH and CRITICAL fail the build) and the Dockerfile. Both compose setups are started too,
  with a lookup, a sign-in and a report through each (`tests/compose.sh`).

I haven't run it on a machine of my own yet, only on CI's Ubuntu hosts. The pilot is where it
runs for real.

## Structure

```
app/message.py    the wire format: parse and build
app/zone.py       zone files and authoritative lookups
app/server.py     one query in, one reply out
app/main.py       UDP and TCP listeners and the query log
app/config.py     the TOML config file, turned into checked flags
app/admin/        the admin page: sign-in, read-only data, allow, chart, web
app/verdicts.py   real / false-alarm marks on flags
app/report.py     the pilot report
Dockerfile, docker-compose.yml   the image and the two services
app/tcp.py        TCP framing, and the selector loop that serves connections
app/ratelimit.py  response rate limiting per client network and response
app/policy.py     block and allow lists
app/querylog.py   the query log: bounded queue, SQLite writer, retention, hashing
app/feeds.py      download, check and store threat feeds
app/updater.py    refreshes feeds and reloads edited lists in the background
app/never_block.txt  names no feed may block
app/detect/       public suffixes, DGA features and the model loader; dga_model.json
app/query.py      the dig-like client
app/cache.py      TTL cache with negative caching
app/forwarder.py  asks upstream resolvers, keeps only the question's chain
app/resolver.py   recursive resolving from the root
examples/         an example zone, block and allow lists
scripts/          benchmarks, the public suffix list updater, generated traffic, the demo day
docs/ARCHITECTURE.md   decisions and the STRIDE threat model
docs/SENSOR.md    the plan for turning it into a DNS security sensor
docs/PILOT.md     how the home-network pilot is run
notebooks/        training and testing the DGA model
tests/
```

## Limitations

- No DNSSEC validation, in forwarding or recursion.
- IPv6 nameservers are tested on `::1` only: this laptop has no IPv6 route, so there's been no
  live lookup through one. The root hints are IPv4 only, and `--forward` takes IPv4 upstreams.
- No DNSSEC, no wildcards, no zone transfers.
- EDNS options (cookies, padding, client subnet) are ignored, both ways.
- At most 500 TCP connections at once. On Windows the selector is `select()`, which takes
  at most 512 sockets; on Linux the cap could go much higher.
- Zone files are a strict subset of the RFC 1035 format (no parentheses, `$INCLUDE`).
- On the very first start, nothing from a feed is blocked until it has downloaded (2 to 11
  seconds here). After that, the stored copy covers restarts.
- abuse.ch's own URLhaus exports need a free Auth-Key since October 2026, so the CC0 copy from
  malware-filter is used; it's about 12 hours behind.
- Feeds lag behind new domains by hours to days. That's what detection is for.
- A tunnel slower than about one query every 45 seconds, or spread over several domains,
  stays under the limits. So does one that uses a domain on the never-flag list.
- The DGA model's training data is uneven: 60 to 1,000 names a family from one generator
  each, and 24 families had too few names to use. A single DGA name that resolves is flagged
  with low confidence; how many of those a real network sees a day is for the pilot.
- The admin page is plain HTTP. Off loopback, put HTTPS in front (and use `--secure-cookie`),
  or the password crosses the network in the clear. It warns when started on another address.
- One admin account. Anyone who can reach the sign-in page can lock it for 15 minutes.
- Detection needs the query log, so `--detect` keeps a log of every lookup (30 days by default).
- Blocks are checked on the name asked and on CNAME targets, not on the addresses in the
  answer, so a blocked host reached through a plain A record under another name gets through.
- Loopback only by default. Don't expose it to the internet: an open DNS server can be used
  to amplify attacks on other people.

## License

MIT. The starter template is from CodeCrafters.
