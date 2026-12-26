import os
import sqlite3
import stat
import threading
import time

import pytest

from app.querylog import (
    DAY,
    SCHEMA,
    SCHEMA_VERSION,
    Entry,
    Flag,
    LogError,
    QueryLog,
    check_private,
    create_private,
    hash_client,
    load_key,
    save_flags,
)

NOW = 1_800_000_000.0
posix_only = pytest.mark.skipif(os.name == "nt", reason="mode bits mean nothing on Windows")


def entry(name="www.example.com", client="192.168.1.20", when=NOW, blocked=None):
    return Entry(when, client, name, 1, 0, blocked, "udp")


def rows(path, columns="client, name, qtype, rcode, blocked, transport"):
    with sqlite3.connect(path) as db:
        db.row_factory = sqlite3.Row
        found = db.execute("SELECT * FROM queries ORDER BY id").fetchall()
    return [tuple(row[c] for c in columns.split(", ")) for row in found]


@pytest.fixture
def path(tmp_path):
    return tmp_path / "log" / "queries.db"


def test_entries_are_written_and_names_lower_cased(path):
    querylog = QueryLog(path, clock=lambda: NOW)
    querylog.put(entry("WWW.Example.COM."))
    querylog.put(entry("evil.example", blocked="evil.example is on the threats list"))
    querylog.close()
    assert rows(path) == [
        ("192.168.1.20", "www.example.com", 1, 0, None, "udp"),
        ("192.168.1.20", "evil.example", 1, 0, "evil.example is on the threats list", "udp"),
    ]
    assert querylog.written == 2


def test_the_root_is_stored_as_a_dot(path):
    querylog = QueryLog(path, clock=lambda: NOW)
    querylog.put(entry("."))
    querylog.close()
    assert rows(path, "name") == [(".",)]


def test_close_writes_everything_still_queued(path):
    querylog = QueryLog(path, batch=50, clock=lambda: NOW)
    for i in range(1000):
        querylog.put(entry(f"n{i}.example"))
    querylog.close()
    assert querylog.written == 1000 and querylog.dropped == 0
    assert len(rows(path)) == 1000


def test_reopening_keeps_the_rows(path):
    for _ in range(2):
        querylog = QueryLog(path, clock=lambda: NOW)
        querylog.put(entry())
        querylog.close()
    assert len(rows(path)) == 2


def test_rows_past_the_retention_period_are_deleted(path):
    querylog = QueryLog(path, retention_days=30, clock=lambda: NOW)
    querylog.put(entry("old.example", when=NOW - 31 * DAY))
    querylog.put(entry("recent.example", when=NOW - 29 * DAY))
    querylog.close()
    assert rows(path, "name") == [("recent.example",)]


def test_retention_under_a_day_is_refused(path):
    with pytest.raises(ValueError):
        QueryLog(path, retention_days=0)


class Stalled(QueryLog):
    """A writer stuck on a slow disk until `go` is set."""

    def __init__(self, *args, **kwargs):
        self.go = threading.Event()
        super().__init__(*args, **kwargs)

    def _write(self, batch):
        self.go.wait(10)
        super()._write(batch)


def test_a_full_queue_drops_and_counts_without_waiting(path, caplog):
    querylog = Stalled(path, max_queue=2, batch=1, clock=lambda: NOW)
    querylog.put(entry("first.example"))  # the writer takes it and gets stuck
    deadline = time.monotonic() + 5
    while not querylog._queue.empty() and time.monotonic() < deadline:
        time.sleep(0.01)
    start = time.perf_counter()
    for i in range(102):  # 2 fit in the queue, 100 don't
        querylog.put(entry(f"n{i}.example"))
    took = time.perf_counter() - start
    assert querylog.dropped == 100
    assert took < 0.5  # about 1 us each; the point is that nothing waited on the disk
    querylog.go.set()
    with caplog.at_level("WARNING", logger="dns"):
        querylog.close()
    assert querylog.written == 3
    assert "100 rows dropped (queue full), 0 lost to write errors" in caplog.text


def test_a_write_error_is_counted_and_logging_carries_on(path, caplog):
    querylog = Stalled(path, clock=lambda: NOW)
    with sqlite3.connect(path) as other:
        other.execute("DROP TABLE queries")  # every insert now fails
    querylog.put(entry())
    querylog.go.set()
    with caplog.at_level("WARNING", logger="dns"):
        querylog.close()
    assert (querylog.failed, querylog.written) == (1, 0)
    assert "1 lost to write errors (no such table: queries)" in caplog.text


def test_nothing_lost_means_no_warning(path, caplog):
    querylog = QueryLog(path, clock=lambda: NOW)
    querylog.put(entry())
    with caplog.at_level("WARNING", logger="dns"):
        querylog.close()
    assert caplog.text == ""


def test_a_log_from_a_newer_version_is_refused(path):
    QueryLog(path).close()
    with sqlite3.connect(path) as db:
        db.execute(f"PRAGMA user_version={SCHEMA_VERSION + 1}")
    with pytest.raises(LogError, match="newer version"):
        QueryLog(path)


def test_a_file_that_isnt_a_database_is_refused(path):
    path.parent.mkdir()
    path.write_bytes(b"this is not sqlite, just some text that goes on for a while" * 10)
    if os.name != "nt":
        path.chmod(0o600)
    with pytest.raises(LogError, match="can't open"):
        QueryLog(path)


def test_hashes_are_stable_per_key_and_hide_the_address():
    key, other = b"k" * 32, b"o" * 32
    value = hash_client(key, "192.168.1.20")
    assert value == hash_client(key, "192.168.1.20")
    assert value != hash_client(key, "192.168.1.21")
    assert value != hash_client(other, "192.168.1.20")
    assert len(value) == 16 and "192" not in value


def test_with_a_key_the_address_is_never_stored(path):
    querylog = QueryLog(path, key=b"k" * 32, clock=lambda: NOW)
    querylog.put(entry(client="192.168.1.20"))
    querylog.close()
    assert rows(path, "client") == [(hash_client(b"k" * 32, "192.168.1.20"),)]
    assert b"192.168.1.20" not in path.read_bytes()


def test_a_key_is_made_once_and_then_reused(tmp_path):
    key = load_key(tmp_path / "querylog.key")
    assert len(key) == 32
    assert load_key(tmp_path / "querylog.key") == key


@pytest.mark.parametrize(("text", "problem"), [("abcd", "at least 16"), ("not hex", "can't use")])
def test_a_short_or_broken_key_is_refused(tmp_path, text, problem):
    path = tmp_path / "querylog.key"
    path.write_text(text)
    if os.name != "nt":
        path.chmod(0o600)
    with pytest.raises(LogError, match=problem):
        load_key(path)


@posix_only
def test_the_database_and_key_are_created_owner_only(path):
    QueryLog(path).close()
    key = path.parent / "querylog.key"
    load_key(key)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(key.stat().st_mode) == 0o600


@posix_only
def test_a_file_others_can_read_is_refused(path):
    create_private(path)
    path.chmod(0o644)
    with pytest.raises(LogError, match="chmod 600"):
        check_private(path)
    with pytest.raises(LogError, match="chmod 600"):
        QueryLog(path)


@posix_only
def test_a_key_others_can_read_is_refused(tmp_path):
    path = tmp_path / "querylog.key"
    load_key(path)
    path.chmod(0o640)
    with pytest.raises(LogError, match="chmod 600"):
        load_key(path)


def test_close_gives_up_on_a_stuck_writer_instead_of_hanging(path, caplog):
    querylog = Stalled(path, max_queue=1, batch=1, clock=lambda: NOW)
    for i in range(5):  # one taken by the stuck writer, one queued, the rest dropped
        querylog.put(entry(f"n{i}.example"))
    start = time.monotonic()
    with caplog.at_level("WARNING", logger="dns"):
        querylog.close(wait=0.3)
    assert time.monotonic() - start < 2
    assert "writer still stuck" in caplog.text
    querylog.go.set()  # the disk comes back: now closing works, and the thread ends
    querylog.close()
    assert not querylog._thread.is_alive()


def flag_rows(path):
    with sqlite3.connect(path) as db:
        db.row_factory = sqlite3.Row
        return [dict(row) for row in db.execute("SELECT * FROM flags ORDER BY id")]


def a_flag(rule="many_names", domain="tunnel.example", reason="300 names", details=None):
    return Flag("192.168.1.20", domain, "tunnel", rule, reason, details or {"names": 300})


def test_a_log_from_before_flags_is_moved_up_and_keeps_its_rows(path):
    path.parent.mkdir()
    with sqlite3.connect(path) as db:
        db.executescript(SCHEMA + "PRAGMA user_version=1;")
        db.execute(
            "INSERT INTO queries (time, client, name, qtype, rcode, blocked, transport)"
            " VALUES (?, 'c', 'old.example', 1, 0, NULL, 'udp')",
            (NOW,),
        )
    if os.name != "nt":
        path.chmod(0o600)
    QueryLog(path, clock=lambda: NOW).close()
    assert rows(path, "name") == [("old.example",)]
    with sqlite3.connect(path) as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
    assert flag_rows(path) == []


def test_a_flag_is_saved_with_its_reason_and_numbers(path):
    QueryLog(path).close()
    with sqlite3.connect(path) as db:
        save_flags(db, [a_flag()], NOW)
    [row] = flag_rows(path)
    assert row["kind"] == "tunnel" and row["rule"] == "many_names"
    assert row["reason"] == "300 names" and row["details"] == '{"names": 300}'
    assert row["first_seen"] == row["last_seen"] == NOW and row["times"] == 1


def test_a_finding_that_keeps_firing_updates_its_row(path):
    QueryLog(path).close()
    with sqlite3.connect(path) as db:
        save_flags(db, [a_flag()], NOW)
        save_flags(db, [a_flag(reason="450 names", details={"names": 450})], NOW + 60)
    [row] = flag_rows(path)
    assert row["first_seen"] == NOW and row["last_seen"] == NOW + 60
    assert row["times"] == 2 and row["reason"] == "450 names"


def test_another_rule_or_domain_is_its_own_row(path):
    QueryLog(path).close()
    with sqlite3.connect(path) as db:
        save_flags(db, [a_flag(), a_flag(rule="long_names"), a_flag(domain="b.example")], NOW)
    assert len(flag_rows(path)) == 3


def test_flags_past_the_retention_period_are_deleted(path):
    QueryLog(path).close()
    with sqlite3.connect(path) as db:
        save_flags(db, [a_flag(domain="old.example")], NOW - 31 * DAY)
        save_flags(db, [a_flag(domain="recent.example")], NOW - 29 * DAY)
    QueryLog(path, retention_days=30, clock=lambda: NOW).close()
    assert [row["domain"] for row in flag_rows(path)] == ["recent.example"]


OTHER = "192.168.1.30"


def test_a_skipped_device_is_never_written(path):
    querylog = QueryLog(path, clock=lambda: NOW, skip=["192.168.1.20"])
    querylog.put(entry("private.example"))
    querylog.put(entry("other.example", client=OTHER))
    querylog.close()
    assert rows(path, "client, name") == [(OTHER, "other.example")]
    assert querylog.dropped == 0  # left out on purpose, so not reported as lost


@pytest.mark.parametrize("before", [None, b"k" * 32])
@pytest.mark.parametrize("after", [None, b"k" * 32])
def test_skipping_a_device_deletes_what_was_kept_on_it(path, before, after):
    """Hashed or not. Rows hashed before hashing was switched off are the exception: without
    the key there's no telling whose they are."""
    querylog = QueryLog(path, key=before, clock=lambda: NOW)
    querylog.put(entry("private.example"))
    querylog.put(entry("other.example", client=OTHER))
    querylog.close()
    stored = [hash_client(before, c) if before else c for c in ("192.168.1.20", OTHER)]
    with sqlite3.connect(path) as db:
        save_flags(db, [Flag(c, "tunnel.example", "tunnel", "long", "why") for c in stored], NOW)

    QueryLog(path, key=after, clock=lambda: NOW, skip=["192.168.1.20"]).close()
    left = stored if before and not after else stored[1:]
    assert rows(path, "client") == [(c,) for c in left]
    with sqlite3.connect(path) as db:
        assert db.execute("SELECT client FROM flags ORDER BY id").fetchall() == [(c,) for c in left]


def test_deleted_names_are_gone_from_the_file_too(path):
    querylog = QueryLog(path, clock=lambda: NOW)
    querylog.put(entry("private.example"))
    querylog.put(entry("other.example", client=OTHER))
    querylog.close()
    assert b"private.example" in path.read_bytes()
    QueryLog(path, clock=lambda: NOW, skip=["192.168.1.20"]).close()
    left = b"".join(file.read_bytes() for file in path.parent.iterdir())
    assert b"other.example" in left and b"private.example" not in left
