"""Sign-in for the admin app: one account, a scrypt hash, server-side sessions, a lockout
(docs/SENSOR.md, S10)."""

import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from app.querylog import check_private

# scrypt at n=2^15, r=8: 32 MB and 0.4 s a try on this laptop, which is nothing for one
# person signing in and a lot for someone guessing.
N, R, P = 2**15, 8, 1
MAX_MEMORY = 64 * 1024 * 1024
MIN_PASSWORD = 12
TRIES = 5
LOCKED_FOR = 15 * 60.0
SESSION_FOR = 8 * 3600.0


class AuthError(Exception):
    """The password file can't be used, or a password isn't good enough."""


def hash_password(password: str, salt: bytes | None = None, n: int = N) -> dict:
    if len(password) < MIN_PASSWORD:
        raise AuthError(f"use at least {MIN_PASSWORD} characters")
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=n, r=R, p=P, maxmem=MAX_MEMORY)
    return {"scrypt": {"n": n, "r": R, "p": P}, "salt": salt.hex(), "hash": digest.hex()}


def save_password(path: Path, password: str) -> None:
    """Write the hash readable by its owner only, replacing any old one in one step."""
    record = json.dumps(hash_password(password))
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as file:
        file.write(record)
    os.replace(tmp, path)


def load_password(path: Path) -> dict:
    try:
        check_private(path)
        record = json.loads(path.read_text(encoding="utf-8"))
        params = record["scrypt"]
        bytes.fromhex(record["salt"]), bytes.fromhex(record["hash"])
        if (params["r"], params["p"]) != (R, P) or not 2**14 <= params["n"] <= 2**20:
            raise ValueError(f"unexpected scrypt settings {params}")
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise AuthError(f"can't use the password file {path}: {error}") from None
    return record


def check_password(record: dict, password: str) -> bool:
    try:
        digest = hashlib.scrypt(
            password.encode(),
            salt=bytes.fromhex(record["salt"]),
            n=record["scrypt"]["n"],
            r=R,
            p=P,
            maxmem=MAX_MEMORY,
        )
    except (ValueError, UnicodeEncodeError):  # a lone surrogate from a badly encoded form
        return False
    return hmac.compare_digest(digest, bytes.fromhex(record["hash"]))


@dataclass
class Session:
    expires: float
    csrf: str


class Gate:
    """Sign-in, sessions and the lockout. There's one account, so the lockout is for the
    account, not per address: someone guessing from many addresses is still stopped."""

    def __init__(self, record: dict, clock: Callable[[], float] = time.monotonic):
        self.record = record
        self.clock = clock
        self.sessions: dict[str, Session] = {}
        self.failures = 0
        self.locked_until = 0.0
        self.lock = threading.Lock()

    def locked(self) -> float:
        """Seconds until sign-in opens again, or 0."""
        return max(0.0, self.locked_until - self.clock())

    def sign_in(self, password: str) -> str | None:
        """A new session token, or None for a wrong password or while locked. While locked
        the password isn't even checked, so guessing gets no answer at all."""
        with self.lock:
            if self.locked():
                return None
        right = check_password(self.record, password)
        with self.lock:
            if not right:
                self.failures += 1
                if self.failures >= TRIES:
                    self.failures = 0
                    self.locked_until = self.clock() + LOCKED_FOR
                return None
            self.failures = 0
            token = secrets.token_urlsafe(32)
            self.sessions[token] = Session(self.clock() + SESSION_FOR, secrets.token_urlsafe(32))
            return token

    def session(self, token: str | None) -> Session | None:
        if not token:
            return None
        with self.lock:
            found = self.sessions.get(token)
            if found is None:
                return None
            if self.clock() >= found.expires:
                del self.sessions[token]
                return None
            return found

    def csrf_ok(self, token: str | None, sent: str | None) -> bool:
        found = self.session(token)
        return found is not None and sent is not None and hmac.compare_digest(found.csrf, sent)

    def sign_out(self, token: str | None) -> None:
        with self.lock:
            self.sessions.pop(token or "", None)
