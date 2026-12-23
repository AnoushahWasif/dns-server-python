"""Generated DNS traffic for checking the tunnelling rules.

The tunnels are written from how each tool puts data into names (no tunnelling tool is run),
and the normal day is built from patterns real services use. All of it is generated, not
measured: the real false-alarm number comes from the pilot on a home network (phase 7).

Each row is (time, client, name, qtype), time in seconds from the start of the day.
"""

import base64
import random
from collections.abc import Iterator

Row = tuple[float, str, str, int]
A, NULL, CNAME, MX, TXT, AAAA, HTTPS = 1, 10, 5, 15, 16, 28, 65
MAX_NAME = 253


def as_labels(text: str) -> str:
    return ".".join(text[i : i + 63] for i in range(0, len(text), 63))


def name_with(data: str, domain: str) -> str:
    """Data split into labels in front of the domain, cut to fit a DNS name."""
    room = MAX_NAME - len(domain) - 1
    room -= room // 64  # the dots between labels
    return f"{as_labels(data[:room])}.{domain}"


def base32(data: bytes) -> str:
    return base64.b32encode(data).decode().rstrip("=").lower()


def steady(rate: float, seconds: float, start: float, rng: random.Random) -> Iterator[float]:
    """Times of `rate` queries a second for `seconds`, slightly irregular."""
    t = start
    while t < start + seconds:
        yield t
        t += rng.expovariate(rate)


def iodine(rng, client="10.0.0.50", domain="t.tunnel.example", rate=20.0, seconds=600, start=0.0):
    """iodine: a command character, then base32 data up to the name limit; NULL records."""
    for t in steady(rate, seconds, start, rng):
        yield t, client, name_with(rng.choice("pyz") + base32(rng.randbytes(140)), domain), NULL


def dnscat2(rng, client="10.0.0.51", domain="c2.example", rate=5.0, seconds=600, start=0.0):
    """dnscat2: hex-encoded packets in the name, asked as TXT, CNAME or MX."""
    for t in steady(rate, seconds, start, rng):
        data = rng.randbytes(rng.randint(20, 110)).hex()
        yield t, client, name_with(data, domain), rng.choice((TXT, CNAME, MX))


def dns2tcp(rng, client="10.0.0.52", domain="d.relay.example", rate=10.0, seconds=600, start=0.0):
    """dns2tcp: base64-style data (base32 here, since DNS ignores case), TXT records."""
    for t in steady(rate, seconds, start, rng):
        yield t, client, name_with(base32(rng.randbytes(rng.randint(30, 120))), domain), TXT


def slow_leak(rng, client="10.0.0.53", domain="cdn-sync.example", every=30.0, seconds=86_400):
    """Exfiltration kept quiet: 15 bytes as 30 hex characters in a plain A lookup, every
    `every` seconds. Short names and a normal type, so only the count gives it away."""
    for t in steady(1 / every, seconds, 0.0, rng):
        yield t, client, f"{rng.randbytes(15).hex()}.{domain}", A


def beacon(rng, client="10.0.0.54", domain="update-check.example", every=60.0, seconds=86_400):
    """Malware asking its server for orders: a TXT lookup with a fresh nonce each time."""
    for t in steady(1 / every, seconds, 0.0, rng):
        yield t, client, f"{rng.randbytes(4).hex()}.{domain}", TXT


# A normal day. Plain names: a few fixed subdomains each.
SITES = {
    "google.com": ["www", "mail", "accounts", "apis", "play", "clients4", "update"],
    "gstatic.com": ["www", "fonts", "ssl", "encrypted-tbn0", "connectivitycheck"],
    "googleapis.com": ["www", "fonts", "storage", "android", "firebaseinstallations"],
    "youtube.com": ["www", "m", "i", "music"],
    "ytimg.com": ["i", "s", "yt3"],
    "facebook.com": ["www", "graph", "edge-mqtt", "static.xx"],
    "instagram.com": ["www", "i", "graph"],
    "whatsapp.net": ["mmg", "media-lhr8-1.cdn", "g", "pps"],
    "microsoft.com": ["www", "login", "go", "settings-win.data", "v10.events.data"],
    "windowsupdate.com": ["download", "ctldl", "au"],
    "office.com": ["www", "outlook", "substrate", "res.cdn"],
    "apple.com": ["www", "gs", "configuration", "mesu", "gsp-ssl.ls", "time"],
    "icloud.com": ["www", "p32-contacts", "gateway", "setup"],
    "netflix.com": ["www", "api-global", "ichnaea", "assets"],
    "nflxvideo.net": ["ipv4-c001-lhr001-ix.1.oca", "ipv4-c002-lhr001-ix.1.oca"],
    "spotify.com": ["api", "apresolve", "spclient.wg", "open"],
    "amazon.com": ["www", "images-na.ssl-images", "fls-na", "unagi"],
    "wikipedia.org": ["en", "www", "upload", "meta"],
    "bbc.co.uk": ["www", "static", "ichef", "emp"],
    "github.com": ["www", "api", "collector", "avatars"],
    "cloudflare.com": ["www", "cdnjs", "one.one.one"],
    "zoom.us": ["us02web", "zoom", "log"],
    "reddit.com": ["www", "old", "i", "v"],
    "roblox.com": ["www", "apis", "ecsv2", "thumbnails"],
}


def normal_day(rng, devices=8, hours=16.0, lookups=6000, sophos=True) -> Iterator[Row]:
    """`devices` devices, each making about `lookups` lookups over `hours`, mostly to
    common sites, plus the busy patterns that make many different names legitimately:
    video servers, ad frames, Apple push, CloudFront, and (with `sophos`) an antivirus
    asking about file hashes over DNS."""
    seconds = hours * 3600
    sites = list(SITES)
    weights = [1 / (i + 1) for i in range(len(sites))]  # a few sites get most lookups
    for d in range(devices):
        client = f"192.168.1.{10 + d}"
        for t in steady(lookups / seconds, seconds, 0.0, rng):
            roll = rng.random()
            if roll < 0.04:  # video: rr1---sn-xxxxxxxx.googlevideo.com, a new server now and then
                node = base32(rng.randbytes(5))[:8]
                name = f"rr{rng.randint(1, 5)}---sn-{node}.googlevideo.com"
            elif roll < 0.07:  # each ad slot gets a fresh 32-hex subdomain
                name = f"{rng.randbytes(16).hex()}.safeframe.googlesyndication.com"
            elif roll < 0.08:
                name = f"{rng.randint(1, 50)}-courier.push.apple.com"
            elif roll < 0.09:
                name = f"d{base32(rng.randbytes(8))[:13]}.cloudfront.net"
            elif roll < 0.10:
                name = f"e{rng.randint(1000, 99999)}.dscb.akamaiedge.net"
            else:
                site = rng.choices(sites, weights)[0]
                name = f"{rng.choice(SITES[site])}.{site}"
            yield t, client, name, rng.choice((A, A, AAAA, HTTPS))
        if sophos and d == 0:  # the device with antivirus: a long hash lookup per new file
            for t in steady(400 / seconds, seconds, 0.0, rng):
                digest = rng.randbytes(32).hex()
                yield t, client, f"{digest[:40]}.{digest[40:]}.3.sophosxl.net", A
