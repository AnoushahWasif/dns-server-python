import sqlite3

import pytest

from app import verdicts
from app.querylog import Flag, QueryLog, save_flags
from app.report import DAY, ReportError, gather, main, render

NOW = 20_000 * DAY + 3600  # 4 Oct 2024, 01:00 UTC


def add(db, when, client, name, blocked=None):
    db.execute(
        "INSERT INTO queries (time, client, name, qtype, rcode, blocked, transport)"
        " VALUES (?, ?, ?, 1, 0, ?, 'udp')",
        (when, client, name, blocked),
    )


@pytest.fixture
def log(tmp_path):
    path = tmp_path / "queries.db"
    QueryLog(path).close()
    with sqlite3.connect(path) as db:
        today, yesterday, last_week = NOW, NOW - DAY, NOW - 7 * DAY
        add(db, today, "a", "example.com")
        add(db, today, "b", "ads.example", "ads.example is on the urlhaus-filter list")
        add(db, yesterday, "a", "bad.example", "bad.example is on the cert-pl list")
        add(db, yesterday, "a", "x.bad.example", "bad.example is on the cert-pl list")
        add(db, yesterday, "c", "local.example", "local.example is on the my|list list")
        add(db, last_week, "a", "old.example")  # outside a 3-day report
        add(db, NOW + 5 * DAY, "a", "future.example")  # a clock set wrong
        save_flags(db, [Flag("a", "qx7k2.net", "dga", "name", "odd", {})], yesterday)
        save_flags(db, [Flag("b", "t.example", "tunnel", "long_names/10m", "long", {})], today)
        save_flags(db, [Flag("b", "u.example", "tunnel", "long_names/10m", "long", {})], today)
        save_flags(db, [Flag("a", "old.net", "dga", "name", "odd", {})], last_week)
    return path


def test_days_rules_and_lists_are_counted(log, tmp_path):
    marks = tmp_path / "verdicts.jsonl"
    verdicts.save(marks, ("dga", "name", "a", "qx7k2.net"), verdicts.REAL, "me")
    verdicts.save(marks, ("tunnel", "long_names/10m", "b", "t.example"), verdicts.FALSE_ALARM, "me")
    report = gather(log, marks, days=3, clock=lambda: NOW)
    assert sorted(report.days) == [19_998, 19_999, 20_000]
    today, yesterday, empty = report.days[20_000], report.days[19_999], report.days[19_998]
    assert (today.lookups, today.devices, today.blocked) == (2, 2, 1)
    assert (yesterday.lookups, yesterday.devices, yesterday.blocked) == (3, 2, 3)
    assert empty.lookups == 0 and not empty.findings
    assert report.devices == 3
    assert yesterday.findings == {"real": 1}
    assert today.findings == {"false_alarm": 1, "open": 1}
    assert report.rules == {
        ("dga", "name"): {"real": 1},
        ("tunnel", "long_names/10m"): {"false_alarm": 1, "open": 1},
    }
    assert report.lists == {"cert-pl": 2, "urlhaus-filter": 1, "my|list": 1}


def test_the_markdown_has_the_numbers_the_readme_needs(log, tmp_path):
    marks = tmp_path / "verdicts.jsonl"
    verdicts.save(marks, ("tunnel", "long_names/10m", "b", "t.example"), verdicts.FALSE_ALARM, "me")
    text = render(gather(log, marks, days=3, clock=lambda: NOW))
    assert text.startswith("## Pilot, 2024-10-02 to 2024-10-04 (UTC)\n")
    assert "- 2 of 3 days with lookups; 5 lookups from 3 devices" in text
    assert "- 4 blocked (80.0%)" in text
    assert "- 3 findings: 0 real, 1 false alarms, 2 not reviewed" in text
    assert "- 0.50 false alarms a day (over days with lookups)" in text
    assert "| 2024-10-02 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |" in text  # the gap shows
    assert "| 2024-10-04 | 2 | 2 | 1 | 2 | 0 | 1 | 1 |" in text
    assert "| tunnel | long_names/10m | 2 | 0 | 1 | 1 |" in text
    assert "| my\\|list | 1 |" in text  # a | in a name can't add a column


def test_no_verdicts_file_means_everything_is_not_reviewed(log, tmp_path):
    report = gather(log, tmp_path / "missing.jsonl", days=3, clock=lambda: NOW)
    assert report.rules[("dga", "name")] == {"open": 1}


def test_an_empty_log_says_so(tmp_path):
    path = tmp_path / "queries.db"
    QueryLog(path).close()
    text = render(gather(path, None, days=7, clock=lambda: NOW))
    assert "No lookups in this period." in text


def test_a_quiet_log_with_no_flags_or_blocks(tmp_path):
    path = tmp_path / "queries.db"
    QueryLog(path).close()
    with sqlite3.connect(path) as db:
        add(db, NOW, "a", "example.com")
    text = render(gather(path, None, days=1, clock=lambda: NOW))
    assert "No flags." in text and "Nothing blocked." in text
    assert "- 0.00 false alarms a day" in text


def test_the_log_is_not_changed(log, tmp_path):
    before = log.read_bytes()
    gather(log, None, days=30, clock=lambda: NOW)
    assert log.read_bytes() == before


@pytest.mark.parametrize("days", [0, -1])
def test_days_must_be_positive(log, days):
    with pytest.raises(ReportError, match="at least 1"):
        gather(log, None, days=days)


def test_a_missing_file_is_an_error_not_a_new_database(tmp_path):
    with pytest.raises(ReportError, match="doesn't exist"):
        gather(tmp_path / "nope.db", None)
    assert not (tmp_path / "nope.db").exists()


def test_an_old_schema_is_refused_with_how_to_fix_it(tmp_path):
    path = tmp_path / "old.db"
    with sqlite3.connect(path) as db:
        db.execute("PRAGMA user_version=1")
    with pytest.raises(ReportError, match="schema 1, this needs 2; start the DNS server"):
        gather(path, None)


def test_a_file_that_isnt_a_database_is_refused(tmp_path):
    path = tmp_path / "notes.db"
    path.write_bytes(b"not sqlite at all, just some text that is long enough" * 4)
    with pytest.raises(ReportError, match="isn't a query log"):
        gather(path, None)


def test_the_command_prints_markdown_and_finds_verdicts_next_to_the_log(log, capsys):
    verdicts.save(
        log.with_name("verdicts.jsonl"), ("dga", "name", "a", "qx7k2.net"), verdicts.REAL, "me"
    )
    main(["--db", str(log), "--days", "3650"])
    out = capsys.readouterr().out
    assert out.startswith("## Pilot, ") and "| dga | name | 2 | 1 | 0 | 1 |" in out


def test_the_command_exits_with_a_message(tmp_path):
    with pytest.raises(SystemExit) as stopped:
        main(["--db", str(tmp_path / "nope.db")])
    assert "doesn't exist" in str(stopped.value.code)


def test_rules_on_one_domain_count_as_one_finding(tmp_path):
    path, marks = tmp_path / "queries.db", tmp_path / "verdicts.jsonl"
    QueryLog(path).close()
    rules = ["long_names/10m", "many_names/10m", "many_names/1d"]
    with sqlite3.connect(path) as db:
        add(db, NOW, "a", "x.t.example")
        add(db, NOW - DAY, "a", "x.t.example")
        flags = [Flag("a", "t.example", "tunnel", rule, "why", {}) for rule in rules]
        save_flags(db, flags[:2], NOW - DAY)
        save_flags(db, flags[2:], NOW)  # the same find, not a new one today
    for rule in rules[:2]:
        verdicts.save(marks, ("tunnel", rule, "a", "t.example"), verdicts.FALSE_ALARM, "me")
    report = gather(path, marks, days=2, clock=lambda: NOW)
    assert [d.findings for d in report.days.values()] == [{"open": 1}, {}]  # one rule unmarked
    verdicts.save(marks, ("tunnel", rules[2], "a", "t.example"), verdicts.FALSE_ALARM, "me")
    report = gather(path, marks, days=2, clock=lambda: NOW)
    assert [d.findings for d in report.days.values()] == [{"false_alarm": 1}, {}]
    assert len(report.rules) == 3 and "- 0.50 false alarms a day" in render(report)
    # found before the period: the rule is new, the finding isn't
    report = gather(path, marks, days=1, clock=lambda: NOW)
    assert not report.days[20_000].findings and len(report.rules) == 1
