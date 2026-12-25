import logging
import sqlite3
import threading

import pytest

from app.detect.detector import BURST, Detector
from app.detect.model import load
from app.querylog import SCHEMA, LogError, QueryLog

NOW = 1_800_000_000.0
DEVICE = "192.168.1.20"
A, TXT = 1, 16
NOERROR, NXDOMAIN = 0, 3
MADE_UP = ["xjw3kq9vbn2p.com", "q8z2kx7vj4wn.net", "k3j9x2qz7vbw.org", "zq7x9kj2vw4p.info"]


@pytest.fixture(scope="module")
def model():
    shipped = load()
    assert all(shipped.flags(n) for n in MADE_UP)  # the test names must look made up to it
    return shipped


@pytest.fixture
def path(tmp_path):
    path = tmp_path / "queries.db"
    QueryLog(path).close()
    return path


def add(path, rows):
    """rows of (seconds ago, client, name, qtype, rcode, blocked)"""
    with sqlite3.connect(path) as db:
        db.executemany(
            "INSERT INTO queries (time, client, name, qtype, rcode, blocked, transport)"
            " VALUES (?, ?, ?, ?, ?, ?, 'udp')",
            [
                (NOW - ago, client, name, qtype, rcode, blocked)
                for ago, client, name, qtype, rcode, blocked in rows
            ],
        )


def flags(path):
    with sqlite3.connect(path) as db:
        db.row_factory = sqlite3.Row
        return [dict(r) for r in db.execute("SELECT * FROM flags ORDER BY kind, rule, domain")]


def tunnel_rows(n=30, ago=60):
    return [(ago, DEVICE, f"{i:060d}.tunnel.example", TXT, NOERROR, None) for i in range(n)]


def detector(path, model=None, clock=lambda: NOW, **kwargs):
    return Detector(path, model, clock=clock, **kwargs)


def test_a_tunnel_in_the_last_ten_minutes_becomes_flags(path, caplog):
    add(path, tunnel_rows())
    with caplog.at_level(logging.WARNING, logger="dns"):
        detector(path).tick()
    found = flags(path)
    assert {f["rule"] for f in found} == {"long_names/10m", "data_records/10m"}
    assert all(f["client"] == DEVICE and f["domain"] == "tunnel.example" for f in found)
    assert caplog.text.count("flag: 192.168.1.20") == 2


def test_a_second_run_updates_the_flags_and_doesnt_log_them_again(path, caplog):
    add(path, tunnel_rows())
    now = [NOW]
    found = detector(path, clock=lambda: now[0])
    found.tick()
    now[0] += 60
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="dns"):
        found.tick()
    assert all(f["times"] == 2 and f["last_seen"] == NOW + 60 for f in flags(path))
    assert caplog.text == ""


def test_rows_older_than_ten_minutes_are_left_to_the_day_window(path):
    add(path, tunnel_rows(ago=700))
    found = detector(path)
    found.next_day = NOW + 1  # the day window isn't due
    assert found.tick() == []


def test_the_day_window_runs_at_start_and_then_hourly(path):
    add(
        path,
        [(i * 30, DEVICE, f"{i:030x}.cdn-sync.example", A, NOERROR, None) for i in range(2500)],
    )
    now = [NOW]
    found = detector(path, clock=lambda: now[0])
    assert [f.rule for f in found.tick()] == ["many_names/1d"]
    now[0] += 60
    assert found.tick() == []  # not due for an hour
    now[0] += 3600
    assert [f.rule for f in found.tick()] == ["many_names/1d"]


def test_a_burst_of_made_up_names_that_dont_exist_is_flagged(path, model):
    add(path, [(10, DEVICE, name, A, NXDOMAIN, None) for name in MADE_UP[:BURST]])
    [flag] = detector(path, model).tick()
    assert flag.kind == "dga" and flag.rule == "burst/10m" and flag.domain == "(several)"
    assert f"{BURST} made-up looking names" in flag.reason
    assert sorted(flag.details["examples"]) == sorted(MADE_UP[:BURST])


def test_fewer_than_a_burst_is_not_flagged(path, model):
    add(path, [(10, DEVICE, name, A, NXDOMAIN, None) for name in MADE_UP[: BURST - 1]])
    add(path, [(10, "192.168.1.21", MADE_UP[-1], A, NXDOMAIN, None)])  # another device
    assert detector(path, model).tick() == []


def test_a_made_up_name_that_exists_is_a_low_confidence_flag(path, model):
    add(path, [(10, DEVICE, "cdn." + MADE_UP[0], A, NOERROR, None)])
    add(path, [(10, DEVICE, "www.weather.com", A, NOERROR, None)])
    [flag] = detector(path, model).tick()
    assert flag.rule == "name" and flag.domain == MADE_UP[0]
    assert "Worth a look" in flag.reason and flag.details["score"] >= model.threshold


def test_a_made_up_name_under_a_private_suffix_that_exists_isnt_flagged(path, model):
    # CloudFront picks its distribution names at random; one lookup each, like a page load
    names = ["d7mkfjxxsidmm4.cloudfront.net", MADE_UP[0].replace(".com", ".github.io")]
    assert all(model.flags(n) for n in names)  # the model alone would flag them
    add(path, [(10, DEVICE, name, A, NOERROR, None) for name in names])
    assert detector(path, model).tick() == []


def test_a_burst_under_dynamic_dns_is_still_flagged(path, model):
    # DGAs on no-ip style services ask for names that mostly don't exist
    names = [n.split(".")[0] + ".ddns.net" for n in MADE_UP[:BURST]]
    add(path, [(10, DEVICE, name, A, NXDOMAIN, None) for name in names])
    [flag] = detector(path, model).tick()
    assert flag.rule == "burst/10m" and sorted(flag.details["examples"]) == sorted(names)


def test_blocked_local_and_reverse_names_arent_scored(path, model):
    add(path, [(10, DEVICE, n, A, NXDOMAIN, "on the threats list") for n in MADE_UP])
    add(path, [(10, DEVICE, "xjw3kq9vbn2p.local", A, NXDOMAIN, None)])
    add(path, [(10, DEVICE, "xjw3kq9vbn2p", A, NXDOMAIN, None)])
    add(path, [(10, DEVICE, "4.3.2.1.in-addr.arpa", 12, NXDOMAIN, None)])
    assert detector(path, model).tick() == []


def test_without_a_model_only_the_tunnel_rules_run(path):
    add(path, [(10, DEVICE, name, A, NXDOMAIN, None) for name in MADE_UP] + tunnel_rows())
    assert {f.kind for f in detector(path, None).tick()} == {"tunnel"}


def test_a_window_with_too_many_rows_is_cut_and_says_so(path, caplog):
    add(path, tunnel_rows(n=50))
    with caplog.at_level(logging.WARNING, logger="dns"):
        found = detector(path, max_rows=10)
        found.next_day = NOW + 1
        found.tick()
    assert "over 10 rows in the window; checked the newest" in caplog.text


def test_a_log_without_flags_or_missing_is_refused(tmp_path):
    old = tmp_path / "old.db"
    with sqlite3.connect(old) as db:
        db.executescript(SCHEMA + "PRAGMA user_version=1;")
    with pytest.raises(LogError, match="needs schema 2"):
        detector(old)
    with pytest.raises(LogError, match="can't open"):
        detector(tmp_path / "missing.db")
    assert not (tmp_path / "missing.db").exists()  # never created


class Broken(Detector):
    runs = 0

    def tick(self):
        Broken.runs += 1
        raise RuntimeError("a bug")


def test_a_failed_run_is_logged_and_the_next_one_goes_ahead(path, caplog):
    stop = threading.Event()
    broken = Broken(path, None)
    with caplog.at_level(logging.WARNING, logger="dns"):
        thread = threading.Thread(target=broken.run, args=(stop, 0.01))
        thread.start()
        while Broken.runs < 3:
            stop.wait(0.01)
        stop.set()
        thread.join(5)
    assert not thread.is_alive()
    assert caplog.text.count("detection: this run failed") >= 3
