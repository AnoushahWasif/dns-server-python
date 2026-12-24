import csv
import io
import json
import os
import sqlite3

import pytest

from app.admin import data
from app.admin.data import AllowError, Store, allow, safe_cell, to_csv
from app.querylog import Flag, QueryLog, save_flags

NOW = 1_800_000_000.0


@pytest.fixture
def log(tmp_path):
    path = tmp_path / "queries.db"
    QueryLog(path).close()
    with sqlite3.connect(path) as db:
        db.executemany(
            "INSERT INTO queries (time, client, name, qtype, rcode, blocked, transport)"
            " VALUES (?, ?, ?, 1, ?, ?, 'udp')",
            [
                (NOW - 60, "10.0.0.2", "evil.example", 3, "evil.example is on the threats list"),
                (NOW - 50, "10.0.0.3", "evil.example", 3, "evil.example is on the threats list"),
                (NOW - 40, "10.0.0.2", "www.wikipedia.org", 0, None),
                (
                    NOW - 2 * 86_400,
                    "10.0.0.2",
                    "old.example",
                    3,
                    "old.example is on the threats list",
                ),
                (NOW - 30, "10.0.0.2", "a%b_c.example", 0, None),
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
                    "300 names",
                    {"names": 300},
                )
            ],
            NOW - 10,
        )
    return path


def store(path):
    return Store(path, clock=lambda: NOW)


def test_recent_blocks_are_grouped_by_name(log):
    [row] = store(log).blocks()
    assert row["name"] == "evil.example" and row["times"] == 2 and row["clients"] == 2
    assert row["last"] == NOW - 50


def test_recent_flags(log):
    [row] = store(log).flags()
    assert row["domain"] == "tunnel.example" and row["reason"] == "300 names"


def test_search_matches_part_of_a_name(log):
    assert [r["name"] for r in store(log).search("wiki")] == ["www.wikipedia.org"]


def test_search_treats_wildcards_as_plain_text(log):
    assert [r["name"] for r in store(log).search("%")] == ["a%b_c.example"]
    assert [r["name"] for r in store(log).search("_")] == ["a%b_c.example"]
    assert store(log).search("x' OR '1'='1") == []


def test_the_store_cannot_write_to_the_log(log):
    with pytest.raises(sqlite3.OperationalError, match="readonly"):
        store(log)._rows("DELETE FROM queries", ())


@pytest.mark.parametrize(
    ("value", "cell"),
    [
        ('=HYPERLINK("http://x")', '\'=HYPERLINK("http://x")'),
        ("+1", "'+1"),
        ("-2", "'-2"),
        ("@SUM(A1)", "'@SUM(A1)"),
        ("\tx", "'\tx"),
        ("\rx", "'\rx"),
        ("evil.example", "evil.example"),
        (None, ""),
        (3, "3"),
    ],
)
def test_cells_that_could_be_formulas_are_neutralised(value, cell):
    assert safe_cell(value) == cell


def test_csv_export_has_a_header_and_safe_cells():
    rows = [{"name": "=cmd|' /C calc'!A0", "times": 2}]
    parsed = list(csv.reader(io.StringIO(to_csv(rows, ["name", "times"]))))
    assert parsed == [["name", "times"], ["'=cmd|' /C calc'!A0", "2"]]


@pytest.fixture
def files(tmp_path):
    allowlist = tmp_path / "allowlist.txt"
    allowlist.write_text("# mine\nwikipedia.org\n", encoding="utf-8")
    return allowlist, tmp_path / "audit.jsonl"


def test_allow_adds_the_domain_and_records_who_and_when(files):
    allowlist, audit = files
    assert allow(allowlist, "Ads.Example.COM.", audit, "127.0.0.1", clock=lambda: NOW)
    text = allowlist.read_text(encoding="utf-8")
    assert text.startswith("# mine\nwikipedia.org\n")
    assert "ads.example.com  # allowed in the admin page from 127.0.0.1" in text
    [entry] = [json.loads(line) for line in audit.read_text(encoding="utf-8").splitlines()]
    assert entry == {"time": NOW, "who": "admin", "from": "127.0.0.1", "allowed": "ads.example.com"}
    if os.name != "nt":
        assert audit.stat().st_mode & 0o077 == 0


def test_allowing_twice_changes_nothing(files):
    allowlist, audit = files
    assert not allow(allowlist, "wikipedia.org", audit, "127.0.0.1")
    assert allowlist.read_text(encoding="utf-8") == "# mine\nwikipedia.org\n"
    assert not audit.exists()


def test_allow_makes_the_file_if_there_is_none(tmp_path):
    allowlist = tmp_path / "new.txt"
    assert allow(allowlist, "example.org", tmp_path / "audit.jsonl", "127.0.0.1")
    assert allowlist.read_text(encoding="utf-8").startswith("example.org  #")


@pytest.mark.parametrize(
    ("domain", "said"),
    [
        ("", "isn't a domain name"),
        ("not a domain", "isn't a domain name"),
        ("evil.example\nmalware.example", "isn't a domain name"),  # no smuggled second line
        ("x" * 64 + ".example", "isn't a domain name"),
        ("com", "public suffix"),
        ("co.uk", "public suffix"),
    ],
)
def test_names_that_cant_be_allowed_are_refused(files, domain, said):
    allowlist, audit = files
    with pytest.raises(AllowError, match=said):
        allow(allowlist, domain, audit, "127.0.0.1")
    assert allowlist.read_text(encoding="utf-8") == "# mine\nwikipedia.org\n"


def test_a_crash_while_writing_leaves_the_old_file(files, monkeypatch):
    allowlist, audit = files

    def crash(src, dst):
        raise OSError("disk full")

    monkeypatch.setattr(data.os, "replace", crash)
    with pytest.raises(OSError):
        allow(allowlist, "example.org", audit, "127.0.0.1")
    assert allowlist.read_text(encoding="utf-8") == "# mine\nwikipedia.org\n"
    assert not audit.exists()  # nothing recorded for an allow that didn't happen


def test_csv_times_are_utc_dates():
    rows = [
        {"last_seen": 1_800_000_000.5, "domain": "a.example"},
        {"last_seen": None, "domain": "b"},
    ]
    parsed = list(csv.reader(io.StringIO(to_csv(rows, ["last_seen", "domain"]))))
    assert parsed[1] == ["2027-01-15 08:00:00", "a.example"] and parsed[2] == ["", "b"]
