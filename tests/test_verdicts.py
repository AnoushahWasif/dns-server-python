import json
import logging
import os
import stat

import pytest

from app.verdicts import CLEAR, FALSE_ALARM, REAL, VerdictError, key_of, load, save

KEY = ("tunnel", "long_names/10m", "192.168.1.5", "example.com")


def test_nothing_reviewed_when_the_file_is_missing_or_not_given(tmp_path):
    assert load(tmp_path / "verdicts.jsonl") == {}
    assert load(None) == {}


def test_the_last_verdict_for_a_flag_wins(tmp_path):
    path = tmp_path / "verdicts.jsonl"
    save(path, KEY, REAL, "127.0.0.1")
    save(path, KEY, FALSE_ALARM, "127.0.0.1")
    other = ("dga", "name", "192.168.1.6", "qx7k2.net")
    save(path, other, REAL, "127.0.0.1")
    assert load(path) == {KEY: FALSE_ALARM, other: REAL}


def test_clear_undoes_a_verdict(tmp_path):
    path = tmp_path / "verdicts.jsonl"
    save(path, KEY, REAL, "127.0.0.1")
    save(path, KEY, CLEAR, "127.0.0.1")
    assert load(path) == {}
    save(path, KEY, CLEAR, "127.0.0.1")  # clearing an unreviewed flag is harmless
    assert load(path) == {}


def test_each_line_says_who_and_when(tmp_path):
    path = tmp_path / "verdicts.jsonl"
    save(path, KEY, REAL, "192.168.1.2", clock=lambda: 1000.0)
    entry = json.loads(path.read_text(encoding="utf-8"))
    assert entry == {
        "kind": "tunnel",
        "rule": "long_names/10m",
        "client": "192.168.1.5",
        "domain": "example.com",
        "time": 1000.0,
        "verdict": "real",
        "by": "192.168.1.2",
    }


@pytest.mark.skipif(os.name == "nt", reason="mode bits don't describe access on Windows")
def test_the_file_is_readable_by_its_owner_only(tmp_path):
    path = tmp_path / "verdicts.jsonl"
    save(path, KEY, REAL, "127.0.0.1")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


@pytest.mark.parametrize("verdict", ["", "REAL", "true", "maybe"])
def test_unknown_verdicts_are_refused(tmp_path, verdict):
    with pytest.raises(VerdictError):
        save(tmp_path / "v.jsonl", KEY, verdict, "127.0.0.1")
    assert not (tmp_path / "v.jsonl").exists()


@pytest.mark.parametrize(
    "key",
    [("", "name", "c", "d"), ("dga", "name", "c", "x" * 301)],
)
def test_empty_or_oversized_keys_are_refused(tmp_path, key):
    with pytest.raises(VerdictError):
        save(tmp_path / "v.jsonl", key, REAL, "127.0.0.1")


def test_bad_lines_are_skipped_and_the_rest_kept(tmp_path, caplog):
    path = tmp_path / "verdicts.jsonl"
    save(path, KEY, REAL, "127.0.0.1")
    with open(path, "a", encoding="utf-8") as file:
        file.write('{"kind": "dga", "rule": "na')  # a write cut off by a crash
        file.write("\nnot json\n[1, 2]\n\n")
        file.write(json.dumps({"kind": "dga", "rule": "name", "client": "c", "domain": "d"}) + "\n")
        bad_verdict = {"kind": "dga", "rule": "name", "client": "c", "domain": "d", "verdict": "x"}
        file.write(json.dumps(bad_verdict) + "\n")
        wrong_type = {"kind": 1, "rule": "name", "client": "c", "domain": "d", "verdict": "real"}
        file.write(json.dumps(wrong_type) + "\n")
    with caplog.at_level(logging.WARNING, logger="dns"):
        assert load(path) == {KEY: REAL}
    assert "skipped 6 unreadable lines" in caplog.text


def test_a_flag_row_gives_its_key():
    row = {"kind": "dga", "rule": "name", "client": "c", "domain": "d", "times": 3, "id": 7}
    assert key_of(row) == ("dga", "name", "c", "d")
