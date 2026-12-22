import threading
import time

import pytest

from app.feeds import FeedError, FeedStore
from app.updater import RETRY_AFTER, ListProblem, Sources, Updater

NEVER = frozenset({"github.com"})
HOUR = 3600.0


class Clock:
    def __init__(self, now=1_800_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


class Web:
    """Feed bodies by URL; a value that is an exception is raised instead."""

    def __init__(self, **bodies):
        self.bodies = bodies
        self.asked = []

    def __call__(self, url):
        self.asked.append(url)
        body = self.bodies[url]
        if isinstance(body, Exception):
            raise body
        return body


def write(path, text):
    path.write_text(text, encoding="utf-8")
    return path


def make(tmp_path, web, feeds=None, blocklists=(), allowlists=(), clock=None):
    clock = clock or Clock()
    sources = Sources(list(blocklists), list(allowlists), feeds or {})
    store = FeedStore(tmp_path / "feeds")
    updater = Updater(
        sources, store, every=6 * HOUR, never=NEVER, get=web, clock=clock, monotonic=clock
    )
    return updater, store, clock


def test_local_lists_block_from_the_start(tmp_path):
    threats = write(tmp_path / "threats.txt", "evil.example\n")
    updater, _, _ = make(tmp_path, Web(), blocklists=[threats])
    live = updater.start()
    assert str(live.check("evil.example")) == "evil.example is on the threats list"


def test_a_bad_local_list_stops_the_start(tmp_path):
    hosts = write(tmp_path / "hosts.txt", "0.0.0.0 evil.example\n")
    updater, _, _ = make(tmp_path, Web(), blocklists=[hosts])
    with pytest.raises(ListProblem, match="none of its 1 lines"):
        updater.start()


def test_a_stored_feed_copy_blocks_from_the_start_without_fetching(tmp_path):
    web = Web()
    updater, store, clock = make(tmp_path, web, feeds={"cert-pl": "u"})
    store.save("cert-pl", "u", frozenset({"phish.example"}), clock.now - HOUR)
    live = updater.start()
    updater.tick()
    assert live.check("phish.example") is not None
    assert web.asked == []  # an hour old, refreshed every six


def test_a_feed_without_a_copy_is_fetched_on_the_first_tick(tmp_path):
    updater, _, _ = make(tmp_path, Web(u=b"phish.example\n"), feeds={"cert-pl": "u"})
    live = updater.start()
    assert live.check("phish.example") is None
    updater.tick()
    assert str(live.check("phish.example")) == "phish.example is on the cert-pl list"


def test_a_stale_copy_is_refreshed_on_the_first_tick(tmp_path):
    web = Web(u=b"new.example\n")
    updater, store, clock = make(tmp_path, web, feeds={"cert-pl": "u"})
    store.save("cert-pl", "u", frozenset({"old.example"}), clock.now - 7 * HOUR)
    live = updater.start()
    updater.tick()
    assert live.check("new.example") is not None and live.check("old.example") is None


def test_feeds_refresh_on_schedule(tmp_path):
    web = Web(u=b"one.example\n")
    updater, _, clock = make(tmp_path, web, feeds={"cert-pl": "u"})
    updater.start()
    updater.tick()
    clock.now += 5 * HOUR
    updater.tick()
    assert len(web.asked) == 1
    clock.now += 1 * HOUR
    updater.tick()
    assert len(web.asked) == 2


def test_a_refused_update_keeps_the_old_rules_and_retries_sooner(tmp_path, caplog):
    web = Web(u=b"phish.example\n")
    updater, store, clock = make(tmp_path, web, feeds={"cert-pl": "u"})
    live = updater.start()
    updater.tick()
    web.bodies["u"] = b"phish.example\ngithub.com\n"  # poisoned
    clock.now += 6 * HOUR
    updater.tick()
    assert live.check("phish.example") is not None and live.check("github.com") is None
    assert "kept the last good copy (1 names): would block names that must resolve" in caplog.text
    assert store.load("cert-pl").names == {"phish.example"}
    clock.now += RETRY_AFTER
    updater.tick()
    assert len(web.asked) == 3


@pytest.mark.parametrize("failure", [FeedError("download failed"), OSError("disk full")])
def test_a_failed_fetch_is_logged_not_raised(tmp_path, caplog, failure):
    updater, _, _ = make(tmp_path, Web(u=failure), feeds={"cert-pl": "u"})
    updater.start()
    updater.tick()
    assert "feed cert-pl: kept the last good copy (nothing yet)" in caplog.text


def test_an_edited_blocklist_is_reloaded(tmp_path):
    threats = write(tmp_path / "threats.txt", "evil.example\n")
    updater, _, _ = make(tmp_path, Web(), blocklists=[threats])
    live = updater.start()
    write(threats, "evil.example\nworse.example\n")
    updater.tick()
    assert live.check("worse.example") is not None


def test_an_edited_allowlist_is_reloaded(tmp_path):
    threats = write(tmp_path / "threats.txt", "evil.example\n")
    mine = write(tmp_path / "mine.txt", "other.example\n")
    updater, _, _ = make(tmp_path, Web(), blocklists=[threats], allowlists=[mine])
    live = updater.start()
    write(mine, "evil.example\n")
    updater.tick()
    assert live.check("evil.example") is None


def test_a_broken_edit_keeps_the_previous_rules(tmp_path, caplog):
    threats = write(tmp_path / "threats.txt", "evil.example\n")
    updater, _, _ = make(tmp_path, Web(), blocklists=[threats])
    live = updater.start()
    write(threats, "0.0.0.0 evil.example\n0.0.0.0 worse.example\n")
    updater.tick()
    assert live.check("evil.example") is not None
    assert "kept the previous rules" in caplog.text


def test_a_deleted_list_keeps_the_previous_rules(tmp_path, caplog):
    threats = write(tmp_path / "threats.txt", "evil.example\n")
    updater, _, _ = make(tmp_path, Web(), blocklists=[threats])
    live = updater.start()
    threats.unlink()
    updater.tick()
    assert live.check("evil.example") is not None
    assert "can't read" in caplog.text


def test_an_unchanged_file_is_not_read_again(tmp_path, monkeypatch):
    threats = write(tmp_path / "threats.txt", "evil.example\n")
    updater, _, _ = make(tmp_path, Web(), blocklists=[threats])
    updater.start()
    monkeypatch.setattr("app.updater.read_list", lambda path: pytest.fail("read again"))
    updater.tick()


def test_your_own_list_is_named_when_a_feed_has_the_same_name(tmp_path):
    threats = write(tmp_path / "threats.txt", "evil.example\n")
    updater, _, _ = make(
        tmp_path, Web(u=b"evil.example\n"), feeds={"cert-pl": "u"}, blocklists=[threats]
    )
    live = updater.start()
    updater.tick()
    assert live.check("evil.example").source == "threats"


def test_run_outlives_a_failing_tick_and_stops_when_asked(tmp_path, monkeypatch, caplog):
    updater, _, _ = make(tmp_path, Web())
    updater.start()
    calls = []

    def failing():
        calls.append(1)
        raise RuntimeError("boom")

    monkeypatch.setattr(updater, "tick", failing)
    monkeypatch.setattr("app.updater.CHECK_EVERY", 0.01)
    stop = threading.Event()
    thread = threading.Thread(target=updater.run, args=(stop,))
    thread.start()
    deadline = time.monotonic() + 5
    while len(calls) < 3 and time.monotonic() < deadline:
        time.sleep(0.01)
    stop.set()
    thread.join(2)
    assert not thread.is_alive()
    assert "updating the block lists failed" in caplog.text


def test_the_log_says_how_many_addresses_were_skipped(tmp_path, caplog):
    updater, _, _ = make(tmp_path, Web(u=b"phish.example\n192.0.2.1\n"), feeds={"f": "u"})
    updater.start()
    with caplog.at_level("INFO", logger="dns"):
        updater.tick()
    assert "feed f: 1 names (+1, -0), 1 IP addresses skipped" in caplog.text
