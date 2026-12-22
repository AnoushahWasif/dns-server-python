"""--feed, --feed-dir and --feed-every."""

import time

import pytest

from app.feeds import KNOWN_FEEDS, FeedStore
from app.main import main


@pytest.fixture
def started(monkeypatch):
    """main() up to serve(), with the updater's background loop switched off: no test here
    should reach the real feeds."""
    seen = {}
    monkeypatch.setattr("app.main.serve", lambda *args, **kwargs: seen.update(kwargs))
    monkeypatch.setattr("app.main.Updater.run", lambda self, stop: seen.update(updater=self))
    return seen


def test_a_known_feed_by_name(started, tmp_path):
    main(["--feed", "cert-pl", "--feed-dir", str(tmp_path)])
    assert started["updater"].sources.feeds == {"cert-pl": KNOWN_FEEDS["cert-pl"]}


def test_any_feed_by_name_and_url(started, tmp_path):
    main(["--feed", "mine=https://example.com/list.txt", "--feed-dir", str(tmp_path)])
    assert started["updater"].sources.feeds == {"mine": "https://example.com/list.txt"}


def test_a_stored_copy_blocks_from_the_start(started, tmp_path):
    FeedStore(tmp_path).save("cert-pl", "u", frozenset({"phish.example"}), time.time())
    main(["--feed", "cert-pl", "--feed-dir", str(tmp_path)])
    assert str(started["policy"].check("phish.example")) == "phish.example is on the cert-pl list"


def test_feeds_refresh_every_six_hours_by_default(started, tmp_path):
    main(["--feed", "cert-pl", "--feed-dir", str(tmp_path)])
    assert started["updater"].every == 6 * 3600
    main(["--feed", "cert-pl", "--feed-dir", str(tmp_path), "--feed-every", "1"])
    assert started["updater"].every == 3600


def test_an_allowlist_works_with_feeds_alone(started, tmp_path):
    mine = tmp_path / "mine.txt"
    mine.write_text("ok.example\n")
    main(["--feed", "cert-pl", "--feed-dir", str(tmp_path), "--allowlist", str(mine)])
    assert started["policy"].allows("ok.example")


@pytest.mark.parametrize(
    ("value", "said"),
    [
        ("nope", "no known feed 'nope' (known: urlhaus-filter, cert-pl)"),
        ("../../etc=https://example.com/x", "lower-case letters, digits and hyphens"),
        ("Mine=https://example.com/x", "lower-case letters"),
        ("mine=http://example.com/x", "HTTPS only"),
        ("mine=file:///etc/passwd", "HTTPS only"),
    ],
)
def test_bad_feed_flags_are_usage_errors(value, said, capsys):
    with pytest.raises(SystemExit):
        main(["--feed", value])
    assert said in capsys.readouterr().err


def test_feeds_arent_fetched_more_than_every_quarter_hour(capsys):
    with pytest.raises(SystemExit):
        main(["--feed", "cert-pl", "--feed-every", "0.1"])
    assert "at least 0.25 hours" in capsys.readouterr().err


def test_a_feed_and_a_blocklist_with_the_same_name_stop_the_start(started, tmp_path):
    clash = tmp_path / "cert-pl.txt"
    clash.write_text("evil.example\n")
    with pytest.raises(SystemExit, match="two lists are called cert-pl"):
        main(["--feed", "cert-pl", "--blocklist", str(clash), "--feed-dir", str(tmp_path)])
