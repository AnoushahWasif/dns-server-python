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

from app.admin.auth import Gate
from app.admin.data import AllowError, Store, allow, check_allowable, record, to_csv
from app.verdicts import CHOICES, CLEAR, FALSE_ALARM, KEY_FIELDS, REAL, VerdictError, key_of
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
STYLE = """
body { font: 15px/1.4 system-ui, sans-serif; margin: 2rem auto; max-width: 70rem;
       padding: 0 1rem; color: #1d1d1f; }
h1 { font-size: 1.4rem; } h2 { font-size: 1.1rem; margin-top: 2rem; }
table { border-collapse: collapse; width: 100%; font-size: 14px; }
th, td { text-align: left; padding: .35rem .5rem; border-bottom: 1px solid #e3e3e6;
         vertical-align: top; }
th { color: #555; font-weight: 600; }
.note { background: #eef4ff; padding: .5rem .75rem; border-radius: 4px; }
.error { background: #fdecec; padding: .5rem .75rem; border-radius: 4px; }
nav { display: flex; gap: 1rem; align-items: center; }
nav form { margin-left: auto; }
input[type=text], input[type=password] { padding: .3rem; width: 16rem; }
button { padding: .3rem .7rem; }
td form { margin: 0; display: inline; }
.real { color: #a1260d; font-weight: 600; } .false_alarm { color: #555; }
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


def e(value: object) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def when(seconds: float | None) -> str:
    return time.strftime("%d %b %H:%M", time.localtime(seconds)) if seconds else ""


def page(title: str, body: str, csrf: str | None = None) -> str:
    nav = ""
    if csrf is not None:
        nav = (
            '<nav><a href="/">Flags and blocks</a><a href="/search">Search</a>'
            '<form method="post" action="/logout">'
            f'<input type="hidden" name="csrf" value="{e(csrf)}">'
            "<button>Sign out</button></form></nav>"
        )
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        f'<title>{e(title)}</title><link rel="stylesheet" href="/style.css"></head>'
        f"<body>{nav}<h1>{e(title)}</h1>{body}</body></html>"
    )


def table(rows: list[dict], columns: list[tuple[str, str]], extra=None) -> str:
    if not rows:
        return "<p>Nothing yet.</p>"
    head = "".join(f"<th>{e(label)}</th>" for _, label in columns) + ("<th></th>" if extra else "")
    body = ""
    for row in rows:
        cells = "".join(f"<td>{cell(key, row.get(key))}</td>" for key, _ in columns)
        body += f"<tr>{cells}{f'<td>{extra(row)}</td>' if extra else ''}</tr>"
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def cell(key: str, value: object) -> str:
    if key in ("time", "last", "first_seen", "last_seen"):
        return e(when(value))  # type: ignore[arg-type]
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

    def verdict_buttons(self, csrf: str, verdicts: dict):
        if self.app.verdicts is None:
            return None

        def buttons(row: dict) -> str:
            current = verdicts.get(key_of(row))
            hidden = f'<input type="hidden" name="csrf" value="{e(csrf)}">' + "".join(
                f'<input type="hidden" name="{f}" value="{e(row.get(f))}">' for f in KEY_FIELDS
            )
            shown = f'<span class="{current}">{e(LABELS[current])}</span> ' if current else ""
            choices = [CLEAR] if current else [REAL, FALSE_ALARM]
            return shown + "".join(
                f'<form method="post" action="/verdict">{hidden}'
                f'<button name="verdict" value="{choice}">{e(BUTTONS[choice])}</button></form>'
                for choice in choices
            )

        return buttons

    def home(self, csrf: str, note: str) -> None:
        shown = f'<p class="note">{e(note)}</p>' if note else ""
        flags = self.app.store.flags()
        verdicts = load_verdicts(self.app.verdicts)
        blocks = self.app.store.blocks()
        body = (
            shown
            + "<h2>Flags, last 7 days</h2>"
            + table(
                flags,
                [
                    ("last_seen", "Last seen"),
                    ("client", "Device"),
                    ("domain", "Domain"),
                    ("reason", "Why"),
                    ("times", "Seen in checks"),
                ],
                self.verdict_buttons(csrf, verdicts),
            )
            + '<p><a href="/export/flags.csv">Export 30 days as CSV</a></p>'
            + "<h2>Blocked, last 24 hours</h2>"
            + table(
                blocks,
                [
                    ("last", "Last"),
                    ("name", "Name"),
                    ("blocked", "Why"),
                    ("times", "Times"),
                    ("clients", "Devices"),
                ],
                self.allow_button(csrf),
            )
            + '<p><a href="/export/blocks.csv">Export 30 days as CSV</a></p>'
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
        key = tuple(fields.get(f, "") for f in KEY_FIELDS)
        choice = fields.get("verdict", "")
        if choice not in CHOICES or not self.app.store.has_flag(*key):
            note = "That flag or choice wasn't recognised; nothing was recorded."
        else:
            try:
                save_verdict(self.app.verdicts, key, choice, self.client_address[0])  # type: ignore[arg-type]
            except VerdictError as error:
                note = str(error)
            else:
                record(
                    self.app.audit,
                    {
                        "time": time.time(),
                        "who": "admin",
                        "from": self.client_address[0],
                        "verdict": choice,
                        **dict(zip(KEY_FIELDS, key, strict=True)),
                    },
                )
                note = f"{key[3]}: {NOTES[choice]}"
        self.app.notes[self.token() or ""] = note
        self.redirect("/")


LABELS = {REAL: "Real", FALSE_ALARM: "False alarm"}
BUTTONS = {REAL: "Real", FALSE_ALARM: "False alarm", CLEAR: "Undo"}
NOTES = {REAL: "marked real.", FALSE_ALARM: "marked a false alarm.", CLEAR: "back to not reviewed."}


def make_server(app: App, host: str, port: int) -> ThreadingHTTPServer:
    handler = type("BoundHandler", (Handler,), {"app": app})
    server = ThreadingHTTPServer((host, port), handler)
    server.daemon_threads = True
    return server
