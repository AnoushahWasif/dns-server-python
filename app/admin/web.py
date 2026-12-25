"""The admin pages: recent flags and blocks, search, CSV export and "allow this domain"
(docs/SENSOR.md, S10). Standard library only, like the server, and loopback by default.

Every value shown is HTML-escaped, every POST needs the session's CSRF token, and the
Host header must name this server, so a web page that rebinds its own name to 127.0.0.1
can't reach it.
"""

import html
import http.cookies
import logging
import math
import time
import urllib.parse
from dataclasses import dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from app.admin import chart
from app.admin.auth import Gate
from app.admin.data import TIMES, AllowError, Store, allow, check_allowable, record, to_csv
from app.verdicts import CHOICES, CLEAR, FALSE_ALARM, REAL, VerdictError, key_of
from app.verdicts import load as load_verdicts
from app.verdicts import save as save_verdict

log = logging.getLogger("dns")

MAX_BODY = 4096
COOKIE = "session"
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'self'; form-action 'self'; "
    "frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}
QUIET = 3600  # seconds without a lookup before the page says something may be wrong
STYLE = """
:root { color-scheme: light dark; --page: #f7f7f5; --card: #fff; --ink: #191919;
  --soft: #666; --line: #e7e7e7; --bar: #257de0; --warn: #fff4d6; --bad: #fdecec; }
@media (prefers-color-scheme: dark) { :root { --page: #111; --card: #191919; --ink: #efefef;
  --soft: #9c9c9c; --line: #303030; --bar: #338ced; --warn: #3a3013; --bad: #431f1f; } }
* { box-sizing: border-box; }
body { font: 15px/1.45 system-ui, sans-serif; margin: 0 auto; max-width: 72rem;
  padding: 1rem 1rem 3rem; background: var(--page); color: var(--ink); }
h1 { font-size: 1.4rem; margin: 1rem 0; } h2 { font-size: 1.05rem; margin: 0 0 .5rem; }
a { color: inherit; } nav { display: flex; gap: 1rem; align-items: center; }
nav form { margin-left: auto; }
section, .tile, .note, .error, .warn { background: var(--card); border: 1px solid var(--line);
  border-radius: 8px; padding: .9rem 1rem; margin: 0 0 1rem; }
section { overflow-x: auto; }
.warn { background: var(--warn); } .error { background: var(--bad); }
.tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(10rem, 1fr)); gap: 1rem;
  margin: 0 0 1rem; }
.tiles .tile { margin: 0; }
.tile b { display: block; font-size: 1.7rem; font-weight: 600; line-height: 1.2; }
.tile span, .soft, footer { color: var(--soft); font-size: 13px; }
table { border-collapse: collapse; width: 100%; font-size: 14px; }
th, td { text-align: left; padding: .5rem .5rem; border-bottom: 1px solid var(--line);
  vertical-align: top; }
tr:last-child td { border-bottom: 0; } th { color: var(--soft); font-weight: 600; }
td.keep { white-space: nowrap; }
td.name { min-width: 10rem; overflow-wrap: anywhere; } /* names go up to 253 characters */
td ul { margin: 0; padding-left: 1.1rem; }
td form { margin: 0 .3rem 0 0; display: inline-block; }
button, input { font: inherit; color: inherit; background: var(--card);
  border: 1px solid var(--soft); border-radius: 6px; padding: .25rem .6rem; }
button { cursor: pointer; } button:hover { border-color: var(--ink); }
input[type=text], input[type=password] { width: 16rem; max-width: 100%; }
.verdict { font-weight: 600; margin-right: .5rem; }
.chart { display: block; width: 100%; min-width: 40rem; }
.chart text { font-size: 12px; fill: var(--soft); }
.chart .peak { fill: var(--ink); text-anchor: middle; }
.chart .grid { stroke: var(--line); } .chart .bar { fill: var(--bar); }
.chart .hit { fill: transparent; } .chart .hour:hover .hit { fill: var(--line); }
@media (max-width: 40rem) {
  .findings thead { display: none; }
  .findings tr { display: block; padding: .6rem 0; border-bottom: 1px solid var(--line); }
  .findings td { display: block; border: 0; padding: .15rem 0; } }
details { margin-top: .5rem; } summary { cursor: pointer; color: var(--soft); font-size: 13px; }
""".strip()


@dataclass
class App:
    gate: Gate
    store: Store
    allowlist: Path | None
    audit: Path
    hosts: frozenset[str]  # what the Host header may say
    secure_cookie: bool = False
    verdicts: Path | None = None  # where Real / False alarm go; None hides the buttons
    # a message for the next page a session sees, kept here rather than in the URL, so a
    # link can't make the admin page show someone else's text
    notes: dict[str, str] = field(default_factory=dict)


KEEP = ' class="keep"'  # a cell that mustn't wrap
NAME = ' class="name"'  # one that may wrap anywhere


def e(value: object) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def when(seconds: float | None) -> str:
    return time.strftime("%d %b %H:%M", time.localtime(seconds)) if seconds else ""


def page(title: str, body: str, csrf: str | None = None) -> str:
    nav = ""
    if csrf is not None:
        nav = (
            '<nav><a href="/">Findings and blocks</a><a href="/search">Search</a>'
            '<form method="post" action="/logout">'
            f'<input type="hidden" name="csrf" value="{e(csrf)}">'
            "<button>Sign out</button></form></nav>"
        )
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f'<title>{e(title)}</title><link rel="stylesheet" href="/style.css"></head>'
        f"<body>{nav}<h1>{e(title)}</h1>{body}"
        f"<footer>Times are {e(time.strftime('%Z'))}.</footer></body></html>"
    )


def table(rows: list[dict], columns: list[tuple[str, str]], extra=None) -> str:
    if not rows:
        return "<p>Nothing yet.</p>"
    head = "".join(f"<th>{e(label)}</th>" for _, label in columns) + ("<th></th>" if extra else "")
    body = ""
    for row in rows:
        cells = "".join(
            f"<td{cell_class(key)}>{cell(key, row.get(key))}</td>" for key, _ in columns
        )
        body += f"<tr>{cells}{f'<td>{extra(row)}</td>' if extra else ''}</tr>"
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def cell_class(key: str) -> str:
    if key in TIMES or key == "client":
        return KEEP
    return NAME if key in ("name", "blocked") else ""


def cell(key: str, value: object) -> str:
    if key in TIMES:
        return e(when(value))  # type: ignore[arg-type]
    if isinstance(value, int):
        return f"{value:,}"
    return e(value)


class Handler(BaseHTTPRequestHandler):
    app: App
    timeout = 10  # a client that sends nothing doesn't hold a thread for long
    server_version = "dns-admin"
    sys_version = ""

    def log_message(self, format: str, *args: object) -> None:
        # no query strings: a search term is someone's browsing
        log.info(
            "admin: %s %s %s",
            self.command,
            urllib.parse.urlsplit(self.path).path,
            args[1] if len(args) > 1 else "",
        )

    # --- plumbing

    def send(
        self, status: int, body: str, kind: str = "text/html; charset=utf-8", extra=()
    ) -> None:
        data = body.encode()
        self.send_response(status)
        for name, value in [*HEADERS.items(), ("Content-Type", kind), *extra]:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def redirect(self, to: str, extra=()) -> None:
        self.send(HTTPStatus.SEE_OTHER, "", extra=[("Location", to), *extra])

    def token(self) -> str | None:
        cookies = http.cookies.SimpleCookie()
        try:
            cookies.load(self.headers.get("Cookie", ""))
        except http.cookies.CookieError:
            return None
        morsel = cookies.get(COOKIE)
        return morsel.value if morsel else None

    def host_ok(self) -> bool:
        if self.headers.get("Host", "").lower() in self.app.hosts:
            return True
        self.send(HTTPStatus.BAD_REQUEST, "Unknown host.", "text/plain; charset=utf-8")
        return False

    def form(self) -> dict[str, str] | None:
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            length = -1
        if not 0 <= length <= MAX_BODY:
            self.send(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Too big.", "text/plain; charset=utf-8")
            return None
        body = self.rfile.read(length).decode("utf-8", "replace")
        return {k: v[0] for k, v in urllib.parse.parse_qs(body, keep_blank_values=True).items()}

    # --- routes

    def do_GET(self) -> None:
        if not self.host_ok():
            return
        url = urllib.parse.urlsplit(self.path)
        if url.path == "/style.css":
            self.send(HTTPStatus.OK, STYLE, "text/css; charset=utf-8")
            return
        if url.path == "/login":
            self.login_page()
            return
        session = self.app.gate.session(self.token())
        if session is None:
            self.redirect("/login")
            return
        query = urllib.parse.parse_qs(url.query)
        if url.path == "/":
            self.home(session.csrf, self.app.notes.pop(self.token() or "", ""))
        elif url.path == "/search":
            self.search(session.csrf, query.get("q", [""])[0][:253])
        elif url.path == "/export/flags.csv":
            columns = [
                "first_seen",
                "last_seen",
                "client",
                "domain",
                "kind",
                "rule",
                "reason",
                "times",
            ]
            self.csv("flags.csv", to_csv(self.app.store.flags(days=30, limit=100_000), columns))
        elif url.path == "/export/blocks.csv":
            columns = ["name", "blocked", "times", "clients", "last"]
            self.csv(
                "blocks.csv", to_csv(self.app.store.blocks(hours=24 * 30, limit=100_000), columns)
            )
        else:
            self.send(HTTPStatus.NOT_FOUND, page("Not found", "<p>No such page.</p>", session.csrf))

    do_HEAD = do_GET

    def do_POST(self) -> None:
        if not self.host_ok():
            return
        path = urllib.parse.urlsplit(self.path).path
        fields = self.form()
        if fields is None:
            return
        if path == "/login":
            self.sign_in(fields.get("password", ""))
            return
        token = self.token()
        if not self.app.gate.csrf_ok(token, fields.get("csrf")):
            self.send(HTTPStatus.FORBIDDEN, page("Not allowed", "<p>Sign in again.</p>"))
            return
        if path == "/logout":
            self.app.gate.sign_out(token)
            self.redirect("/login", [("Set-Cookie", self.cookie("", 0))])
        elif path == "/allow":
            self.allow(fields.get("domain", ""))
        elif path == "/verdict":
            self.verdict(fields)
        else:
            self.send(HTTPStatus.NOT_FOUND, page("Not found", "<p>No such page.</p>"))

    # --- pages

    def cookie(self, value: str, max_age: int) -> str:
        secure = "; Secure" if self.app.secure_cookie else ""
        return f"{COOKIE}={value}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}{secure}"

    def login_page(self, problem: str = "", status: int = HTTPStatus.OK) -> None:
        note = f'<p class="error">{e(problem)}</p>' if problem else ""
        form = (
            '<form method="post" action="/login"><p><label>Password '
            '<input type="password" name="password" autocomplete="current-password" autofocus>'
            "</label> <button>Sign in</button></p></form>"
        )
        self.send(status, page("DNS sensor: sign in", note + form))

    def sign_in(self, password: str) -> None:
        if self.app.gate.locked():
            minutes = math.ceil(self.app.gate.locked() / 60)
            self.login_page(
                f"Too many wrong tries. Try again in {minutes} minutes.",
                HTTPStatus.TOO_MANY_REQUESTS,
            )
            return
        token = self.app.gate.sign_in(password)
        if token is None:
            log.warning("admin: failed sign-in from %s", self.client_address[0])
            self.login_page("Wrong password.", HTTPStatus.UNAUTHORIZED)
            return
        log.info("admin: signed in from %s", self.client_address[0])
        self.redirect("/", [("Set-Cookie", self.cookie(token, 8 * 3600))])

    def allow_button(self, csrf: str):
        if self.app.allowlist is None:
            return None

        def button(row: dict) -> str:
            name = row.get("name") or row.get("domain")
            return (
                '<form method="post" action="/allow">'
                f'<input type="hidden" name="csrf" value="{e(csrf)}">'
                f'<input type="hidden" name="domain" value="{e(name)}">'
                "<button>Allow</button></form>"
            )

        return button

    def finding_row(self, finding: dict, csrf: str, verdicts: dict) -> str:
        reasons = "".join(
            f'<li>{e(f["reason"])} <span class="soft">Seen in {f["times"]:,} '
            f"{'check' if f['times'] == 1 else 'checks'}.</span></li>"
            for f in finding["flags"]
        )
        return (
            f"<tr><td{KEEP}>{e(when(finding['last_seen']))}</td><td{KEEP}>{e(finding['client'])}</td>"
            f"<td{NAME}>{e(finding['domain'])}</td><td><ul>{reasons}</ul></td>"
            f"<td{KEEP}>{self.verdict_cell(finding, csrf, verdicts)}</td></tr>"
        )

    def verdict_cell(self, finding: dict, csrf: str, verdicts: dict) -> str:
        given = [verdicts.get(key_of({**finding, **flag})) for flag in finding["flags"]]
        settled = given[0] if len(set(given)) == 1 else None
        shown = f'<span class="verdict">{e(LABELS[settled])}</span>' if settled else ""
        if not settled and any(given):
            shown = '<span class="soft">More rules fired since the verdict</span><br>'
        if self.app.verdicts is None:
            return shown
        hidden = f'<input type="hidden" name="csrf" value="{e(csrf)}">' + "".join(
            f'<input type="hidden" name="{f}" value="{e(finding[f])}">' for f in FINDING
        )
        return shown + "".join(
            f'<form method="post" action="/verdict">{hidden}'
            f'<button name="verdict" value="{choice}">{e(BUTTONS[choice])}</button></form>'
            for choice in ([CLEAR] if settled else [REAL, FALSE_ALARM])
        )

    def overview(self, verdicts: dict) -> str:
        store = self.app.store
        hours = store.activity()
        lookups, blocked = (sum(h[k] for h in hours) for k in ("lookups", "blocked"))
        waiting = {
            tuple(flag[f] for f in FINDING)
            for flag in store.flag_keys()
            if key_of(flag) not in verdicts
        }
        last = store.last_lookup()
        quiet = ""
        if last is None:
            quiet = "Nothing has been logged yet."
        elif store.clock() - last > QUIET:
            quiet = f"The last lookup was logged at {when(last)}."
        if quiet:
            quiet = (
                f'<p class="warn"><b>{e(quiet)}</b> The DNS server may be down, or devices may '
                "be using another resolver.</p>"
            )
        share = f"{blocked / lookups:.1%} of lookups" if lookups else "no lookups"
        tiles = [
            (len(waiting), "Findings to review", "last 7 days"),
            (lookups, "Lookups", "last 24 hours"),
            (blocked, "Blocked", share),
            (store.devices(), "Devices", "last 24 hours"),
        ]
        shown = "".join(
            f'<div class="tile">{e(name)}<b>{n:,}</b><span>{e(under)}</span></div>'
            for n, name, under in tiles
        )
        rows = table(hours, [("start", "Hour"), ("lookups", "Lookups"), ("blocked", "Blocked")])
        return (
            f'{quiet}<div class="tiles">{shown}</div><section><h2>Lookups per hour</h2>'
            f"{chart.per_hour(hours)}<details><summary>Show as a table</summary>{rows}"
            "</details></section>"
        )

    def home(self, csrf: str, note: str) -> None:
        shown = f'<p class="note">{e(note)}</p>' if note else ""
        verdicts = load_verdicts(self.app.verdicts)
        findings, total = self.app.store.findings()
        rows = "".join(self.finding_row(f, csrf, verdicts) for f in findings)
        listed = "<p>Nothing yet.</p>"
        if findings:
            listed = (
                '<table class="findings"><thead><tr><th>Last seen</th><th>Device</th>'
                "<th>Domain</th><th>Why</th>"
                f"<th>Verdict</th></tr></thead><tbody>{rows}</tbody></table>"
            )
        if total > len(findings):
            listed += f"<p>The newest {len(findings)} of {total:,}. The CSV has them all.</p>"
        blocks = table(
            self.app.store.blocks(),
            [
                ("last", "Last"),
                ("name", "Name"),
                ("blocked", "Why"),
                ("times", "Times"),
                ("clients", "Devices"),
            ],
            self.allow_button(csrf),
        )
        body = (
            f"{shown}{self.overview(verdicts)}"
            f"<section><h2>Findings, last 7 days</h2>{listed}"
            '<p><a href="/export/flags.csv">Export 30 days as CSV</a></p></section>'
            f"<section><h2>Blocked, last 24 hours</h2>{blocks}"
            '<p><a href="/export/blocks.csv">Export 30 days as CSV</a></p></section>'
        )
        self.send(HTTPStatus.OK, page("DNS sensor", body, csrf))

    def search(self, csrf: str, text: str) -> None:
        form = (
            '<form method="get" action="/search"><p><input type="text" name="q" '
            f'value="{e(text)}" placeholder="part of a name"> <button>Search</button></p></form>'
        )
        results = ""
        if text:
            rows = self.app.store.search(text)
            results = table(
                rows,
                [
                    ("time", "Time"),
                    ("client", "Device"),
                    ("name", "Name"),
                    ("qtype", "Type"),
                    ("rcode", "Result"),
                    ("blocked", "Blocked because"),
                ],
            )
        self.send(HTTPStatus.OK, page("Search the last 30 days", form + results, csrf))

    def csv(self, name: str, text: str) -> None:
        self.send(
            HTTPStatus.OK,
            text,
            "text/csv; charset=utf-8",
            [("Content-Disposition", f'attachment; filename="{name}"')],
        )

    def allow(self, domain: str) -> None:
        if self.app.allowlist is None:
            self.send(HTTPStatus.NOT_FOUND, page("Not found", "<p>No allowlist was given.</p>"))
            return
        try:
            name = check_allowable(domain)
            added = allow(self.app.allowlist, name, self.app.audit, self.client_address[0])
        except AllowError as error:
            note = str(error)
        else:
            if added:
                note = f"Allowed {name}; the DNS server picks it up within 10 seconds."
                log.warning("admin: allowed %s from %s", name, self.client_address[0])
            else:
                note = f"{name} was already allowed."
        self.app.notes[self.token() or ""] = note
        self.redirect("/")

    def verdict(self, fields: dict[str, str]) -> None:
        if self.app.verdicts is None:
            self.send(HTTPStatus.NOT_FOUND, page("Not found", "<p>No verdicts file was given.</p>"))
            return
        finding = {f: fields.get(f, "") for f in FINDING}
        choice = fields.get("verdict", "")
        rules = self.app.store.rules(**finding) if choice in CHOICES else []
        if not rules:
            note = "That finding or choice wasn't recognised; nothing was recorded."
        else:
            by = self.client_address[0]
            try:
                for rule in rules:
                    save_verdict(self.app.verdicts, key_of({**finding, "rule": rule}), choice, by)
            except VerdictError as error:
                note = str(error)
            else:
                entry = {"time": time.time(), "who": "admin", "from": by, "verdict": choice}
                record(self.app.audit, {**entry, **finding, "rules": rules})
                note = f"{finding['domain']}: {NOTES[choice]}"
        self.app.notes[self.token() or ""] = note
        self.redirect("/")


FINDING = ("kind", "client", "domain")
LABELS = {REAL: "Real", FALSE_ALARM: "False alarm"}
BUTTONS = {REAL: "Real", FALSE_ALARM: "False alarm", CLEAR: "Undo"}
NOTES = {REAL: "marked real.", FALSE_ALARM: "marked a false alarm.", CLEAR: "back to not reviewed."}


def make_server(app: App, host: str, port: int) -> ThreadingHTTPServer:
    handler = type("BoundHandler", (Handler,), {"app": app})
    server = ThreadingHTTPServer((host, port), handler)
    server.daemon_threads = True
    return server
