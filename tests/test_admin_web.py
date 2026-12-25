"""The admin pages over real HTTP, on a test server."""

import http.client
import re
import sqlite3
import threading
import time
import urllib.parse

import pytest

from app.admin import auth
from app.admin.data import Store
from app.admin.web import App, make_server
from app.querylog import Flag, QueryLog, save_flags
from app.verdicts import load as load_verdicts

PASSWORD = "correct horse battery"  # noqa: S105 - a test password
HOSTILE = "<script>alert(1)</script>.example"


@pytest.fixture(scope="module")
def record():
    return auth.hash_password(PASSWORD, n=2**10)


@pytest.fixture
def log(tmp_path):
    path = tmp_path / "queries.db"
    QueryLog(path).close()
    now = time.time()
    with sqlite3.connect(path) as db:
        db.executemany(
            "INSERT INTO queries (time, client, name, qtype, rcode, blocked, transport)"
            " VALUES (?, '10.0.0.2', ?, 1, 3, ?, 'udp')",
            [
                (now - 60, "ads.example", "ads.example is on the threats list"),
                (now - 30, HOSTILE, "on the list"),
            ],
        )
        save_flags(
            db,
            [
                Flag(
                    "10.0.0.2",
                    "tunnel.example",
                    "tunnel",
                    "many_names/10m",
                    "=1+1 then 300 names",
                    {},
                )
            ],
            now,
        )
    return path


@pytest.fixture
def server(tmp_path, log, record, request):
    options = getattr(request, "param", {})
    allowlist = tmp_path / "allowlist.txt"
    allowlist.write_text("", encoding="utf-8")
    app = App(
        auth.Gate(record),
        Store(log),
        None if options.get("no_allowlist") else allowlist,
        tmp_path / "audit.jsonl",
        frozenset(),
        options.get("secure", False),
        None if options.get("no_verdicts") else tmp_path / "verdicts.jsonl",
    )
    httpd = make_server(app, "127.0.0.1", 0)
    port = httpd.server_address[1]
    app.hosts = frozenset({f"127.0.0.1:{port}"})
    thread = threading.Thread(target=httpd.serve_forever, args=(0.05,), daemon=True)
    thread.start()
    yield Client(port), allowlist, app
    httpd.shutdown()
    httpd.server_close()


class Client:
    def __init__(self, port):
        self.port = port
        self.cookie = None

    def request(self, method, path, form=None, host=None, headers=None, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        sent = {"Host": host or f"127.0.0.1:{self.port}", **(headers or {})}
        if self.cookie:
            sent["Cookie"] = self.cookie
        if form is not None:
            body = urllib.parse.urlencode(form)
            sent["Content-Type"] = "application/x-www-form-urlencoded"
        conn.request(method, path, body=body, headers=sent)
        reply = conn.getresponse()
        text = reply.read().decode()
        conn.close()
        return reply, text

    def sign_in(self, password=PASSWORD):
        reply, text = self.request("POST", "/login", {"password": password})
        set_cookie = reply.getheader("Set-Cookie")
        if set_cookie:
            self.cookie = set_cookie.split(";", 1)[0]
        return reply, text

    def csrf(self):
        _, text = self.request("GET", "/")
        return re.search(r'name="csrf" value="([^"]+)"', text).group(1)


def test_pages_need_a_session(server):
    client, _, _ = server
    for path in ("/", "/search?q=x", "/export/flags.csv"):
        reply, _ = client.request("GET", path)
        assert reply.status == 303 and reply.getheader("Location") == "/login"


def test_every_page_has_the_security_headers(server):
    client, _, _ = server
    reply, _ = client.request("GET", "/login")
    assert reply.status == 200
    assert "default-src 'none'" in reply.getheader("Content-Security-Policy")
    assert reply.getheader("X-Frame-Options") == "DENY"
    assert reply.getheader("X-Content-Type-Options") == "nosniff"
    assert reply.getheader("Cache-Control") == "no-store"
    assert "Python" not in (reply.getheader("Server") or "")


@pytest.mark.parametrize("method", ["GET", "POST"])
def test_a_request_for_another_host_name_is_refused(server, method):
    """A web page that rebinds its own name to 127.0.0.1 sends its own name as Host."""
    client, _, _ = server
    form = {"password": PASSWORD} if method == "POST" else None
    reply, _ = client.request(method, "/login", form, host="evil.example")
    assert reply.status == 400


def test_signing_in_sets_a_strict_cookie(server):
    client, _, _ = server
    reply, _ = client.sign_in()
    assert reply.status == 303 and reply.getheader("Location") == "/"
    cookie = reply.getheader("Set-Cookie")
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie and "Secure" not in cookie


@pytest.mark.parametrize("server", [{"secure": True}], indirect=True)
def test_behind_https_the_cookie_is_secure(server):
    client, _, _ = server
    reply, _ = client.sign_in()
    assert "; Secure" in reply.getheader("Set-Cookie")


def test_a_wrong_password_says_so_and_sets_no_cookie(server):
    client, _, _ = server
    reply, text = client.sign_in("wrong password!")
    assert reply.status == 401 and "Wrong password." in text
    assert reply.getheader("Set-Cookie") is None


def test_five_wrong_tries_lock_the_page(server):
    client, _, _ = server
    for _ in range(auth.TRIES):
        client.sign_in("wrong password!")
    reply, text = client.sign_in()
    assert reply.status == 429 and "Too many wrong tries. Try again in 15 minutes." in text


def test_the_home_page_shows_flags_and_blocks_escaped(server):
    client, _, _ = server
    client.sign_in()
    reply, text = client.request("GET", "/")
    assert reply.status == 200
    assert "tunnel.example" in text and "ads.example" in text
    assert "<script>alert(1)</script>" not in text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;.example" in text


def test_a_forged_cookie_is_not_a_session(server):
    client, _, _ = server
    client.cookie = "session=made-up"
    assert client.request("GET", "/")[0].status == 303
    client.cookie = 'session="unterminated'
    assert client.request("GET", "/")[0].status == 303


def test_allow_needs_the_csrf_token(server):
    client, allowlist, _ = server
    client.sign_in()
    for form in ({"domain": "ads.example"}, {"domain": "ads.example", "csrf": "guess"}):
        reply, _ = client.request("POST", "/allow", form)
        assert reply.status == 403
    assert allowlist.read_text(encoding="utf-8") == ""


def test_allow_writes_the_allowlist_and_says_so_once(server):
    client, allowlist, _ = server
    client.sign_in()
    reply, _ = client.request("POST", "/allow", {"domain": "ads.example", "csrf": client.csrf()})
    assert reply.status == 303
    assert allowlist.read_text(encoding="utf-8").startswith(
        "ads.example  # allowed in the admin page"
    )
    _, text = client.request("GET", "/")
    assert "Allowed ads.example; the DNS server picks it up within 10 seconds." in text
    _, text = client.request("GET", "/")
    assert "Allowed ads.example" not in text  # shown once


def test_a_note_cant_be_put_in_the_url(server):
    client, _, _ = server
    client.sign_in()
    _, text = client.request("GET", "/?note=Your+password+expired%2C+go+to+evil.example")
    assert "evil.example" not in text


def test_allow_refuses_a_public_suffix(server):
    client, allowlist, _ = server
    client.sign_in()
    client.request("POST", "/allow", {"domain": "com", "csrf": client.csrf()})
    _, text = client.request("GET", "/")
    assert "com is a public suffix" in text and allowlist.read_text(encoding="utf-8") == ""


@pytest.mark.parametrize("server", [{"no_allowlist": True}], indirect=True)
def test_without_an_allowlist_there_is_no_allow_button(server):
    client, _, _ = server
    client.sign_in()
    _, text = client.request("GET", "/")
    assert 'action="/allow"' not in text
    reply, _ = client.request("POST", "/allow", {"domain": "ads.example", "csrf": client.csrf()})
    assert reply.status == 404


def test_csv_export_is_an_attachment_with_safe_cells(server):
    client, _, _ = server
    client.sign_in()
    reply, text = client.request("GET", "/export/flags.csv")
    assert reply.getheader("Content-Type").startswith("text/csv")
    assert reply.getheader("Content-Disposition") == 'attachment; filename="flags.csv"'
    assert "'=1+1 then 300 names" in text
    reply, text = client.request("GET", "/export/blocks.csv")
    assert text.startswith("name,blocked,times,clients,last")


def test_search_finds_names_and_escapes_the_term(server):
    client, _, _ = server
    client.sign_in()
    _, text = client.request("GET", "/search?q=ads")
    assert "ads.example" in text and "is on the threats list" in text
    _, text = client.request("GET", "/search?q=%22%3E%3Cb%3E")
    assert '"><b>' not in text and "&quot;&gt;&lt;b&gt;" in text


def test_sign_out_needs_csrf_and_ends_the_session(server):
    client, _, _ = server
    client.sign_in()
    assert client.request("POST", "/logout", {})[0].status == 403
    reply, _ = client.request("POST", "/logout", {"csrf": client.csrf()})
    assert reply.status == 303 and "Max-Age=0" in reply.getheader("Set-Cookie")
    assert client.request("GET", "/")[0].status == 303


@pytest.mark.parametrize(
    "headers",
    [{"Content-Length": "100000"}, {"Content-Length": "-1"}, {"Content-Length": "lots"}],
)
def test_bodies_must_say_their_length_and_be_small(server, headers):
    client, _, _ = server
    reply, _ = client.request("POST", "/login", headers=headers, body=b"")
    assert reply.status == 413


def test_unknown_pages_and_head(server):
    client, _, _ = server
    client.sign_in()
    assert client.request("GET", "/nope")[0].status == 404
    reply, text = client.request("HEAD", "/login")
    assert reply.status == 200 and text == ""


FINDING = {"kind": "tunnel", "client": "10.0.0.2", "domain": "tunnel.example"}
KEY = ("tunnel", "many_names/10m", "10.0.0.2", "tunnel.example")
SECOND = ("tunnel", "long_names/10m", "10.0.0.2", "tunnel.example")


def mark(http, verdict, changes=None):
    form = {**FINDING, **(changes or {}), "verdict": verdict, "csrf": http.csrf()}
    return http.request("POST", "/verdict", form)


def test_a_flag_can_be_marked_real_and_undone(server, tmp_path):
    client, _, app = server
    client.sign_in()
    _, text = client.request("GET", "/")
    assert 'value="real"' in text and 'value="false_alarm"' in text
    reply, _ = mark(client, "real")
    assert reply.status == 303
    assert load_verdicts(app.verdicts) == {KEY: "real"}
    _, text = client.request("GET", "/")
    assert "tunnel.example: marked real." in text
    assert '<span class="verdict">Real</span>' in text and 'value="clear"' in text
    assert 'value="false_alarm"' not in text  # undo first, then choose again
    mark(client, "clear")
    assert load_verdicts(app.verdicts) == {}
    _, text = client.request("GET", "/")
    assert "back to not reviewed" in text and 'value="false_alarm"' in text


def test_a_verdict_is_audited(server, tmp_path):
    client, _, app = server
    client.sign_in()
    mark(client, "false_alarm")
    entry = app.audit.read_text(encoding="utf-8")
    assert '"verdict": "false_alarm"' in entry and '"domain": "tunnel.example"' in entry


def test_a_verdict_needs_the_csrf_token(server):
    client, _, app = server
    client.sign_in()
    reply, _ = client.request("POST", "/verdict", {**FINDING, "verdict": "real", "csrf": "guess"})
    assert reply.status == 403
    assert not app.verdicts.exists()


@pytest.mark.parametrize(
    ("verdict", "changes"),
    [
        ("real", {"domain": "not-flagged.example"}),
        ("real", {"kind": "dga"}),
        ("real", {"client": ""}),
        ("yes", {}),
        ("", {}),
    ],
)
def test_only_real_flags_and_known_choices_are_recorded(server, verdict, changes):
    client, _, app = server
    client.sign_in()
    mark(client, verdict, changes)
    assert not app.verdicts.exists()
    _, text = client.request("GET", "/")
    assert "wasn&#x27;t recognised; nothing was recorded" in text


def test_flag_values_are_escaped_in_the_buttons(server, log):
    with sqlite3.connect(log) as db:
        save_flags(db, [Flag("10.0.0.3", 'a"b<i>.example', "dga", "name", "odd", {})], time.time())
    client, _, _ = server
    client.sign_in()
    _, text = client.request("GET", "/")
    assert 'value="a&quot;b&lt;i&gt;.example"' in text and "<i>" not in text


@pytest.mark.parametrize("server", [{"no_verdicts": True}], indirect=True)
def test_without_a_verdicts_file_there_are_no_buttons(server):
    client, _, _ = server
    client.sign_in()
    _, text = client.request("GET", "/")
    assert 'action="/verdict"' not in text
    reply, _ = mark(client, "real")
    assert reply.status == 404


def fire(log, rule, reason="more names"):
    with sqlite3.connect(log) as db:
        save_flags(
            db, [Flag("10.0.0.2", "tunnel.example", "tunnel", rule, reason, {})], time.time()
        )


def test_rules_on_one_domain_are_one_finding_with_one_verdict(server, log):
    fire(log, "long_names/10m", "long names here")
    client, _, app = server
    client.sign_in()
    _, text = client.request("GET", "/")
    assert text.count('<td class="name">tunnel.example</td>') == 1
    assert "300 names" in text and "long names here" in text
    assert '<div class="tile">Findings to review<b>1</b>' in text
    mark(client, "false_alarm")
    assert load_verdicts(app.verdicts) == {KEY: "false_alarm", SECOND: "false_alarm"}
    _, text = client.request("GET", "/")
    assert '<div class="tile">Findings to review<b>0</b>' in text


def test_a_rule_that_fires_after_the_verdict_asks_again(server, log):
    client, _, app = server
    client.sign_in()
    mark(client, "false_alarm")
    fire(log, "long_names/10m")
    _, text = client.request("GET", "/")
    assert "More rules fired since the verdict" in text and 'value="real"' in text
    assert '<div class="tile">Findings to review<b>1</b>' in text
    mark(client, "real")
    assert load_verdicts(app.verdicts) == {KEY: "real", SECOND: "real"}


def test_the_overview_counts_the_last_day(server):
    client, _, _ = server
    client.sign_in()
    _, text = client.request("GET", "/")
    assert "Lookups<b>2</b>" in text and "Blocked<b>2</b><span>100.0% of lookups" in text
    assert "Devices<b>1</b>" in text and 'class="warn"' not in text


@pytest.mark.parametrize(
    ("change", "said"),
    [
        ("DELETE FROM queries", "Nothing has been logged yet."),
        ("UPDATE queries SET time = time - 7200", "The last lookup was logged at"),
    ],
)
def test_a_quiet_log_gets_a_warning(server, log, change, said):
    with sqlite3.connect(log) as db:
        db.execute(change)
    client, _, _ = server
    client.sign_in()
    reply, text = client.request("GET", "/")
    assert reply.status == 200 and 'class="warn"' in text and said in text


def test_the_page_has_nothing_the_csp_would_refuse(server):
    client, _, _ = server
    client.sign_in()
    _, text = client.request("GET", "/")
    assert "<script" not in text and "<style" not in text and " style=" not in text
