import random
import sqlite3

import pytest

from scripts import demo_log, traffic


def test_the_demo_day_has_a_tunnel_and_a_dga_burst(tmp_path, monkeypatch):
    # a thinner day than the real demo, to keep the test quick
    day = traffic.normal_day
    monkeypatch.setattr(
        traffic, "normal_day", lambda rng, hours: day(rng, hours=hours, lookups=300)
    )
    monkeypatch.setattr(demo_log, "STEP", 600)
    end = 1_800_000_000.0
    path = demo_log.write(tmp_path / "demo", clock=lambda: end)
    with sqlite3.connect(path) as db:
        oldest, newest = db.execute("SELECT MIN(time), MAX(time) FROM queries").fetchone()
        found = set(db.execute("SELECT kind, client FROM flags"))
    assert end - 86_400 <= oldest and newest <= end
    assert {("tunnel", "192.168.1.14"), ("dga", "192.168.1.12")} <= found


def test_the_same_seed_gives_the_same_day():
    first, second = (demo_log.rows(random.Random(3), 0.0) for _ in range(2))
    assert first == second


def test_an_existing_log_is_never_touched(tmp_path):
    (tmp_path / "queries.db").write_bytes(b"someone's real log")
    with pytest.raises(SystemExit, match="already there"):
        demo_log.main([str(tmp_path)])
    assert (tmp_path / "queries.db").read_bytes() == b"someone's real log"
