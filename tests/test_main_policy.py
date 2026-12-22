"""--blocklist and --allowlist: loading the files, refusing bad ones, logging blocks."""

import pytest

from app.main import describe, main
from app.message import Header, Message, Question, opt_record
from app.server import handle


@pytest.fixture
def started(monkeypatch):
    seen = {}
    monkeypatch.setattr("app.main.serve", lambda *args, **kwargs: seen.update(kwargs))
    return seen


def write(tmp_path, name, text):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return str(path)


def test_without_a_blocklist_there_is_no_policy(started):
    main([])
    assert started["policy"] is None


def test_a_blocklist_is_named_after_its_file(started, tmp_path):
    main(["--blocklist", write(tmp_path, "threats.txt", "evil.example\n")])
    block = started["policy"].check("www.evil.example")
    assert str(block) == "evil.example is on the threats list"


def test_the_allowlist_wins(started, tmp_path):
    main(
        [
            "--blocklist",
            write(tmp_path, "threats.txt", "evil.example\n"),
            "--allowlist",
            write(tmp_path, "mine.txt", "ok.evil.example\n"),
        ]
    )
    assert started["policy"].check("ok.evil.example") is None


def test_several_lists_add_up(started, tmp_path):
    main(
        [
            "--blocklist",
            write(tmp_path, "a.txt", "one.example\n"),
            "--blocklist",
            write(tmp_path, "b.txt", "two.example\n"),
        ]
    )
    assert started["policy"].current.blocked_count == 2


def test_an_allowlist_alone_is_a_usage_error(tmp_path, capsys):
    with pytest.raises(SystemExit):
        main(["--allowlist", write(tmp_path, "mine.txt", "ok.example\n")])
    assert "only makes sense with --blocklist" in capsys.readouterr().err


def test_a_missing_blocklist_stops_the_start(tmp_path):
    with pytest.raises(SystemExit, match="can't read"):
        main(["--blocklist", str(tmp_path / "nope.txt")])


def test_a_blocklist_that_isnt_utf8_stops_the_start(tmp_path):
    path = tmp_path / "threats.txt"
    path.write_bytes(b"\xff\xfeevil.example\n")
    with pytest.raises(SystemExit, match="can't read"):
        main(["--blocklist", str(path)])


def test_a_file_in_the_wrong_format_stops_the_start(tmp_path):
    hosts = write(tmp_path, "hosts.txt", "# hosts\n0.0.0.0 evil.example\n0.0.0.0 bad.example\n")
    with pytest.raises(SystemExit, match="none of its 2 lines.*line 2 first"):
        main(["--blocklist", hosts])


def test_some_bad_lines_are_a_warning_with_their_numbers(started, tmp_path, caplog):
    text = "evil.example\n" + "http://x/\n" * 7
    main(["--blocklist", write(tmp_path, "threats.txt", text)])
    assert started["policy"].current.blocked_count == 1
    assert "skipped 7 bad lines (2, 3, 4, 5, 6...)" in caplog.text


def test_an_empty_blocklist_blocks_nothing_but_starts(started, tmp_path):
    main(["--blocklist", write(tmp_path, "threats.txt", "# nothing yet\n")])
    assert started["policy"].current.blocked_count == 0


def test_two_blocklists_with_the_same_name_stop_the_start(tmp_path):
    (tmp_path / "x").mkdir()
    first = write(tmp_path, "threats.txt", "a.example\n")
    second = write(tmp_path / "x", "threats.txt", "b.example\n")
    with pytest.raises(SystemExit, match="two lists are called threats"):
        main(["--blocklist", first, "--blocklist", second])


def test_the_log_line_says_a_reply_was_blocked_and_why(tmp_path, started):
    main(["--blocklist", write(tmp_path, "threats.txt", "evil.example\n")])
    query = Message(Header(id=1, rd=True), [Question("evil.example")], [], [], [opt_record()])
    reply = handle(query.to_bytes(), policy=started["policy"], forwarder=object())
    assert describe(reply) == "evil.example A NXDOMAIN blocked: evil.example is on the threats list"


def test_the_log_line_for_other_replies_is_unchanged():
    query = Message(Header(id=1), [Question("example.com")], [], [], [opt_record()])
    assert describe(handle(query.to_bytes())) == "example.com A REFUSED"
