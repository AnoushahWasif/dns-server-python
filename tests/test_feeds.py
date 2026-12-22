import http.server
import json
import threading
import time

import pytest

from app.feeds import (
    KNOWN_FEEDS,
    FeedError,
    FeedStore,
    check_feed,
    download,
    load_never_block,
    parse_feed,
    update,
)
from app.policy import DomainList

NEVER = frozenset({"github.com", "amazonaws.com", "co.uk"})
HTTP = ("http",)


def listed(*names, bad=()):
    return DomainList(frozenset(names), tuple(bad))


class Handler(http.server.BaseHTTPRequestHandler):
    routes: dict = {}

    def do_GET(self):
        action = self.routes[self.path]
        action(self)

    def log_message(self, *args):
        pass


@pytest.fixture
def web():
    """A local web server; tests add routes as functions of the request handler."""
    Handler.routes = {}
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = False  # so server_close() waits for them: no threads left behind
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    yield base, Handler.routes
    server.shutdown()
    server.server_close()


def body(data, length=None, status=200, headers=()):
    def send(handler):
        handler.send_response(status)
        handler.send_header("Content-Length", str(len(data) if length is None else length))
        for key, value in headers:
            handler.send_header(key, value)
        handler.end_headers()
        handler.wfile.write(data)

    return send


def test_a_feed_is_downloaded(web):
    base, routes = web
    routes["/feed"] = body(b"evil.example\n")
    assert download(base + "/feed", schemes=HTTP) == b"evil.example\n"


def test_plain_http_is_refused_by_default():
    with pytest.raises(FeedError, match="HTTPS only"):
        download("http://example.com/feed.txt")


def test_a_redirect_to_another_scheme_is_refused(web):
    base, routes = web
    routes["/feed"] = body(b"", status=302, headers=[("Location", "ftp://example.com/f")])
    with pytest.raises(FeedError, match="refused a redirect"):
        download(base + "/feed", schemes=HTTP)


def test_a_redirect_within_the_scheme_is_followed(web):
    base, routes = web
    routes["/old"] = body(b"", status=301, headers=[("Location", base + "/new")])
    routes["/new"] = body(b"evil.example\n")
    assert download(base + "/old", schemes=HTTP) == b"evil.example\n"


def test_a_feed_over_the_cap_is_refused_from_its_length(web):
    base, routes = web
    routes["/big"] = body(b"x" * 100)
    with pytest.raises(FeedError, match="over the 50 byte"):
        download(base + "/big", max_bytes=50, schemes=HTTP)


def test_a_feed_over_the_cap_is_refused_even_without_a_length(web):
    base, routes = web

    def no_length(handler):
        handler.send_response(200)
        handler.end_headers()  # no Content-Length at all
        handler.wfile.write(b"x" * 100)

    routes["/big"] = no_length
    with pytest.raises(FeedError, match="over the 50 byte cap"):
        download(base + "/big", max_bytes=50, schemes=HTTP)


def test_a_slow_server_times_out(web):
    base, routes = web

    def slow(handler):
        time.sleep(1)
        body(b"late\n")(handler)

    routes["/slow"] = slow
    with pytest.raises(FeedError, match="download failed"):
        download(base + "/slow", timeout=0.2, schemes=HTTP)


def test_an_error_status_is_a_failed_download(web):
    base, routes = web
    routes["/gone"] = body(b"", status=404)
    with pytest.raises(FeedError, match="404"):
        download(base + "/gone", schemes=HTTP)


def test_nothing_listening_is_a_failed_download():
    with pytest.raises(FeedError, match="download failed"):
        download("http://127.0.0.1:1/feed", timeout=1, schemes=HTTP)


def test_feeds_read_domains_and_hosts_lines():
    text = (
        "# a feed\n"
        "evil.example\n"
        "0.0.0.0 bad.example\n"
        "127.0.0.1\tWorse.Example  # tab and case\n"
        "127.0.0.1 localhost\n"
        "::1 localhost\n"
    )
    assert parse_feed(text) == listed("evil.example", "bad.example", "worse.example")


@pytest.mark.parametrize(
    "line",
    ["192.0.2.1 evil.example", "0.0.0.0 a.example b.example", "http://evil.example/", "a..b"],
)
def test_other_lines_are_bad(line):
    assert parse_feed(f"ok.example\n{line}\n") == listed("ok.example", bad=(2,))


def test_a_good_feed_passes():
    check_feed(listed("evil.example", "x.github.io"), None, NEVER)


def test_names_under_a_never_block_name_may_be_listed():
    check_feed(listed("bucket.s3.amazonaws.com", "evil.co.uk"), None, NEVER)


def test_an_empty_feed_is_refused():
    with pytest.raises(FeedError, match="no domain names"):
        check_feed(listed(bad=(1, 2)), None, NEVER)


def test_a_feed_that_is_mostly_bad_lines_is_refused():
    with pytest.raises(FeedError, match="2 of 10 lines.*format changed"):
        check_feed(listed(*(f"n{i}.example" for i in range(8)), bad=(3, 7)), None, NEVER)


def test_a_few_bad_lines_are_tolerated():
    check_feed(listed(*(f"n{i}.example" for i in range(10)), bad=(3,)), None, NEVER)


def test_a_feed_listing_a_tld_is_refused():
    with pytest.raises(FeedError, match="top-level domains: zip"):
        check_feed(listed("evil.example", "zip"), None, NEVER)


@pytest.mark.parametrize("poison", ["github.com", "co.uk", "amazonaws.com"])
def test_a_feed_blocking_a_never_block_name_is_refused(poison):
    with pytest.raises(FeedError, match=f"must resolve: .*{poison}"):
        check_feed(listed("evil.example", poison), None, NEVER)


def test_a_feed_blocking_a_parent_of_a_never_block_name_is_refused():
    never = frozenset({"s3.amazonaws.com"})
    with pytest.raises(FeedError, match="must resolve: s3.amazonaws.com"):
        check_feed(listed("amazonaws.com"), None, never)


@pytest.mark.parametrize(("before", "after"), [(100, 49), (100, 151), (2, 4)])
def test_a_feed_that_changes_by_more_than_half_is_refused(before, after):
    previous = frozenset(f"o{i}.example" for i in range(before))
    with pytest.raises(FeedError, match="more than half"):
        check_feed(listed(*(f"n{i}.example" for i in range(after))), previous, NEVER)


@pytest.mark.parametrize("after", [50, 100, 150])
def test_up_to_half_either_way_is_fine(after):
    previous = frozenset(f"o{i}.example" for i in range(100))
    check_feed(listed(*(f"n{i}.example" for i in range(after))), previous, NEVER)


def test_the_never_block_list_is_clean_and_covers_the_basics():
    never = load_never_block()
    assert len(never) > 100
    assert {"captive.apple.com", "windowsupdate.com", "github.com"} <= never


def test_known_feeds_are_https():
    assert all(url.startswith("https://") for url in KNOWN_FEEDS.values())


def test_the_store_keeps_the_last_good_copy(tmp_path):
    store = FeedStore(tmp_path / "feeds")
    store.save("cert-pl", "https://x/f", frozenset({"b.example", "a.example"}), 1000.0)
    stored = store.load("cert-pl")
    assert stored.names == {"a.example", "b.example"} and stored.fetched == 1000.0
    assert (tmp_path / "feeds" / "cert-pl.txt").read_text() == "a.example\nb.example\n"
    assert json.loads((tmp_path / "feeds" / "cert-pl.json").read_text())["names"] == 2
    assert sorted(p.name for p in (tmp_path / "feeds").iterdir()) == ["cert-pl.json", "cert-pl.txt"]


def test_a_missing_copy_is_none(tmp_path):
    assert FeedStore(tmp_path).load("cert-pl") is None


def test_a_copy_edited_behind_the_stores_back_is_not_trusted(tmp_path):
    store = FeedStore(tmp_path)
    store.save("cert-pl", "https://x/f", frozenset({"a.example"}), 1000.0)
    (tmp_path / "cert-pl.txt").write_text("a.example\ngoogle.com\n")
    assert store.load("cert-pl") is None


def test_broken_facts_are_not_trusted(tmp_path):
    store = FeedStore(tmp_path)
    store.save("cert-pl", "https://x/f", frozenset({"a.example"}), 1000.0)
    (tmp_path / "cert-pl.json").write_text("{not json")
    assert store.load("cert-pl") is None


def test_an_update_stores_and_returns_the_names(tmp_path):
    store = FeedStore(tmp_path)
    names = update(
        "f", "u", store, None, NEVER, get=lambda url: b"evil.example\n", clock=lambda: 5.0
    )
    assert names.names == {"evil.example"} and store.load("f").fetched == 5.0


def test_a_refused_update_leaves_the_stored_copy_alone(tmp_path):
    store = FeedStore(tmp_path)
    store.save("f", "u", frozenset({"evil.example"}), 1.0)
    with pytest.raises(FeedError):
        update("f", "u", store, frozenset({"evil.example"}), NEVER, get=lambda url: b"github.com\n")
    assert store.load("f").names == {"evil.example"}


def test_a_feed_that_isnt_utf8_is_refused(tmp_path):
    with pytest.raises(FeedError, match="UTF-8"):
        update("f", "u", FeedStore(tmp_path), None, NEVER, get=lambda url: b"\xff\xfe\x00")


def test_ip_addresses_are_skipped_and_counted_not_bad():
    text = "evil.example\n1.162.102.55\n0.0.0.0 192.0.2.7\n2001:db8::1\n"
    assert parse_feed(text) == DomainList(frozenset({"evil.example"}), (), 3)


def test_a_feed_of_only_addresses_is_refused_and_says_so():
    with pytest.raises(FeedError, match=r"no domain names in it \(only 2 IP addresses\)"):
        check_feed(parse_feed("192.0.2.1\n192.0.2.2\n"), None, NEVER)
