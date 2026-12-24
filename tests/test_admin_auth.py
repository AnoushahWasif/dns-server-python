import json
import os

import pytest

from app.admin import auth
from app.admin.auth import LOCKED_FOR, SESSION_FOR, TRIES, AuthError, Gate

PASSWORD = "correct horse battery"  # noqa: S105 - a test password
FAST = 2**14  # the smallest work factor the password file may hold
TINY = 2**10  # far too cheap for real use; keeps the sign-in tests quick


@pytest.fixture(scope="module")
def record():
    return auth.hash_password(PASSWORD, n=TINY)


auth_hash = auth.hash_password


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def test_the_right_password_checks_and_a_wrong_one_doesnt(record):
    assert auth.check_password(record, PASSWORD)
    assert not auth.check_password(record, PASSWORD + "!")
    assert not auth.check_password(record, "")
    assert not auth.check_password(record, "\udcff lone surrogate")


def test_the_hash_is_salted(record):
    again = auth.hash_password(PASSWORD, n=TINY)
    assert again["salt"] != record["salt"] and again["hash"] != record["hash"]
    assert PASSWORD not in json.dumps(record)


def test_a_short_password_is_refused():
    with pytest.raises(AuthError, match="at least 12"):
        auth.hash_password("short")


def test_the_password_file_round_trips_owner_only(tmp_path, monkeypatch):
    monkeypatch.setattr(auth, "hash_password", lambda p: auth_hash(p, n=FAST))
    path = tmp_path / "admin.json"
    auth.save_password(path, PASSWORD)
    assert auth.check_password(auth.load_password(path), PASSWORD)
    if os.name != "nt":
        assert path.stat().st_mode & 0o077 == 0
    assert not (tmp_path / "admin.json.tmp").exists()


@pytest.mark.parametrize(
    "content",
    [
        "not json",
        "{}",
        '{"scrypt": {"n": 16, "r": 8, "p": 1}, "salt": "00", "hash": "00"}',  # far too cheap
        '{"scrypt": {"n": 16384, "r": 8, "p": 1}, "salt": "zz", "hash": "00"}',
        "[]",
    ],
)
def test_a_broken_or_weak_password_file_is_refused(tmp_path, content):
    path = tmp_path / "admin.json"
    path.write_text(content, encoding="utf-8")
    if os.name != "nt":
        path.chmod(0o600)
    with pytest.raises(AuthError, match="can't use the password file"):
        auth.load_password(path)


def test_a_missing_password_file_is_refused(tmp_path):
    with pytest.raises(AuthError):
        auth.load_password(tmp_path / "nope.json")


def test_sign_in_gives_a_session_with_its_own_csrf_token(record):
    gate = Gate(record)
    token = gate.sign_in(PASSWORD)
    session = gate.session(token)
    assert session is not None and len(session.csrf) >= 40
    assert gate.csrf_ok(token, session.csrf)
    assert not gate.csrf_ok(token, "wrong")
    assert not gate.csrf_ok(token, None)
    assert not gate.csrf_ok("not a session", session.csrf)


def test_a_wrong_password_gives_nothing(record):
    gate = Gate(record)
    assert gate.sign_in("wrong password!") is None
    assert gate.session(None) is None and gate.session("") is None


def test_five_wrong_tries_lock_sign_in_even_for_the_right_password(record):
    clock = Clock()
    gate = Gate(record, clock)
    for _ in range(TRIES):
        assert gate.sign_in("wrong password!") is None
    assert gate.locked() == LOCKED_FOR
    assert gate.sign_in(PASSWORD) is None
    clock.now += LOCKED_FOR
    assert gate.locked() == 0
    assert gate.sign_in(PASSWORD) is not None


def test_a_right_password_resets_the_count(record):
    gate = Gate(record)
    for _ in range(TRIES - 1):
        gate.sign_in("wrong password!")
    gate.sign_in(PASSWORD)
    for _ in range(TRIES - 1):
        gate.sign_in("wrong password!")
    assert gate.locked() == 0


def test_sessions_expire(record):
    clock = Clock()
    gate = Gate(record, clock)
    token = gate.sign_in(PASSWORD)
    clock.now += SESSION_FOR - 1
    assert gate.session(token) is not None
    clock.now += 1
    assert gate.session(token) is None
    assert token not in gate.sessions


def test_sign_out_ends_the_session(record):
    gate = Gate(record)
    token = gate.sign_in(PASSWORD)
    gate.sign_out(token)
    assert gate.session(token) is None
    gate.sign_out(None)  # nothing to end, no error
