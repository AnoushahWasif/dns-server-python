import json
import logging

import pytest

from app.admin import auth
from app.admin.__main__ import main
from app.querylog import QueryLog

PASSWORD = "correct horse battery"  # noqa: S105 - a test password


def answers(*replies):
    it = iter(replies)
    return lambda prompt: next(it)


@pytest.fixture
def cheap(monkeypatch):
    real = auth.hash_password
    monkeypatch.setattr(auth, "hash_password", lambda p: real(p, n=2**14))


def test_set_password_saves_a_hash(tmp_path, cheap, capsys):
    path = tmp_path / "admin.json"
    main(["--set-password", "--password-file", str(path)], ask=answers(PASSWORD, PASSWORD))
    assert auth.check_password(auth.load_password(path), PASSWORD)
    assert "saved to" in capsys.readouterr().out


def test_set_password_refuses_a_mismatch_or_a_short_one(tmp_path):
    path = tmp_path / "admin.json"
    with pytest.raises(SystemExit, match="didn't match"):
        main(["--set-password", "--password-file", str(path)], ask=answers(PASSWORD, "other"))
    with pytest.raises(SystemExit, match="at least 12"):
        main(["--set-password", "--password-file", str(path)], ask=answers("short", "short"))
    assert not path.exists()


def test_it_needs_a_db_that_exists(tmp_path, capsys):
    with pytest.raises(SystemExit):
        main([])
    assert "--db is needed" in capsys.readouterr().err
    with pytest.raises(SystemExit, match="start the DNS server with --query-log first"):
        main(["--db", str(tmp_path / "nope.db")])


def test_it_needs_a_password_file(tmp_path):
    db = tmp_path / "q.db"
    QueryLog(db).close()
    with pytest.raises(SystemExit, match="python -m app.admin --set-password"):
        main(["--db", str(db), "--password-file", str(tmp_path / "none.json")])


class FakeServer:
    def __init__(self, app, host, port):
        FakeServer.made = (app, host, port)
        self.closed = False

    def serve_forever(self):
        raise KeyboardInterrupt

    def server_close(self):
        FakeServer.closed = True


def started(tmp_path, cheap_record, monkeypatch, *extra):
    db = tmp_path / "q.db"
    QueryLog(db).close()
    path = tmp_path / "admin.json"
    path.write_text(cheap_record, encoding="utf-8")
    path.chmod(0o600)
    monkeypatch.setattr("app.admin.__main__.make_server", FakeServer)
    main(["--db", str(db), "--password-file", str(path), *extra])
    return FakeServer.made


@pytest.fixture
def cheap_record():
    return json.dumps(auth.hash_password(PASSWORD, n=2**14))


def test_it_serves_on_loopback_and_stops_cleanly(tmp_path, cheap_record, monkeypatch, caplog):
    with caplog.at_level(logging.INFO, logger="dns"):
        app, host, port = started(tmp_path, cheap_record, monkeypatch)
    assert (host, port) == ("127.0.0.1", 8053)
    assert app.hosts == {"127.0.0.1:8053", "localhost:8053"}
    assert app.allowlist is None and app.audit == tmp_path / "admin-audit.jsonl"
    assert app.verdicts == tmp_path / "verdicts.jsonl"
    assert "the Allow button is off" in caplog.text and FakeServer.closed


def test_a_non_loopback_address_gets_a_warning(tmp_path, cheap_record, monkeypatch, caplog):
    with caplog.at_level(logging.WARNING, logger="dns"):
        app, host, _ = started(tmp_path, cheap_record, monkeypatch, "--host", "192.168.1.2")
    assert "not loopback" in caplog.text
    assert "192.168.1.2:8053" in app.hosts
