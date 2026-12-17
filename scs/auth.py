"""Authentication module: UserStore (scrypt password hashing, lockout) and SessionManager (expiring tokens).

Password storage
    Passwords are never stored. For each user we store a random 16-byte salt and
    ``scrypt(password, salt, N=2**14, r=8, p=1, dklen=32)``. scrypt is a *memory-hard* key derivation
    function: each guess costs ~16 MB of RAM and noticeable CPU, which makes GPU/ASIC brute force of a
    stolen database expensive. The per-user salt means identical passwords give different hashes and
    precomputed (rainbow) tables are useless. Hashes are compared with ``hmac.compare_digest``
    (constant time).

Online guessing
    After ``max_attempts`` (5) consecutive failures the account is locked for ``lockout_seconds`` (60).
    Unknown users and wrong passwords produce the *same* error message, and unknown users still pay
    for one scrypt computation to reduce timing differences. Lockout and registration can still reveal
    account existence; exact response times are not guaranteed equal.

Sessions
    A successful login returns ``secrets.token_urlsafe(32)`` (256 bits of randomness); tokens expire
    after ``ttl`` seconds (30 minutes). Only the server holds the token → username mapping.

Uses ``hashlib.scrypt`` from the standard library (allowed by the crypto isolation rule).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from pathlib import Path
from typing import Any, Callable

from . import public_key as pk
from .exceptions import AccountLockedError, AuthenticationError, RegistrationError, ProtocolError

USERNAME_RE = re.compile(r"^[a-z0-9_]{3,20}$")
SCRYPT_PARAMS = {"n": 2 ** 14, "r": 8, "p": 1, "dklen": 32}
SALT_SIZE = 16
INVALID_CREDENTIALS = "invalid username or password"

Clock = Callable[[], float]


def check_password_policy(password: str) -> None:
    """Raise :class:`RegistrationError` unless the password has ≥ 8 chars, a letter and a digit."""
    if not isinstance(password, str):
        raise RegistrationError("password must be a string")
    if len(password) < 8:
        raise RegistrationError("password must be at least 8 characters long")
    if not any(c.isalpha() for c in password):
        raise RegistrationError("password must contain at least one letter")
    if not any(c.isdigit() for c in password):
        raise RegistrationError("password must contain at least one digit")


def hash_password(password: str, salt: bytes, params: dict[str, int] | None = None) -> bytes:
    """Derive the scrypt hash of ``password`` with ``salt``."""
    p = params or SCRYPT_PARAMS
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=p["n"], r=p["r"], p=p["p"],
                          dklen=p["dklen"], maxmem=64 * 1024 * 1024)


class UserStore:
    """JSON-backed user database: ``{username: {salt, hash, scrypt, failed_attempts, locked_until, public_key_pem}}``."""

    def __init__(self, path: str | Path, max_attempts: int = 5, lockout_seconds: float = 60.0,
                 clock: Clock = time.time) -> None:
        self.path = Path(path)
        self.max_attempts = max_attempts
        self.lockout_seconds = lockout_seconds
        self._clock = clock
        self._lock = threading.RLock()
        self._dummy_salt = secrets.token_bytes(SALT_SIZE)

    # -------------------------------------------------------------- persistence
    def _load(self) -> dict[str, dict[str, Any]]:
        if not self.path.exists():
            return {}
        return json.loads(self.path.read_text(encoding="utf-8"))

    def _save(self, users: dict[str, dict[str, Any]]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        tmp.write_text(json.dumps(users, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, self.path)

    # -------------------------------------------------------------- operations
    def register(self, username: str, password: str, public_key_pem: str) -> None:
        """Create an account; raise :class:`RegistrationError` on invalid input or duplicates."""
        if not isinstance(username, str) or not USERNAME_RE.fullmatch(username):
            raise RegistrationError("username must be 3-20 characters: a-z, 0-9 or _")
        check_password_policy(password)
        try:
            pk.RSAPublicKey.from_pem(public_key_pem)
        except (ValueError, TypeError, IndexError) as exc:
            raise RegistrationError("invalid RSA public key") from exc
        with self._lock:
            users = self._load()
            if username in users:
                raise RegistrationError("username already taken")
            salt = secrets.token_bytes(SALT_SIZE)
            users[username] = {
                "salt": salt.hex(),
                "hash": hash_password(password, salt).hex(),
                "scrypt": dict(SCRYPT_PARAMS),
                "failed_attempts": 0,
                "locked_until": 0.0,
                "public_key_pem": public_key_pem,
            }
            self._save(users)

    def verify(self, username: str, password: str) -> None:
        """Check credentials; return normally on success.

        Raises :class:`AccountLockedError` while the account is locked and
        :class:`AuthenticationError` (same message for unknown user / wrong password) otherwise.
        """
        if not isinstance(username, str) or not isinstance(password, str):
            raise AuthenticationError(INVALID_CREDENTIALS)
        with self._lock:
            record = self._load().get(username)
        if record is None:
            hash_password(password, self._dummy_salt)  # equalise timing with a real check
            raise AuthenticationError(INVALID_CREDENTIALS)
        # The expensive scrypt runs OUTSIDE the store lock so one client hammering logins
        # cannot serialise every other user's requests behind it.
        computed = hash_password(password, bytes.fromhex(record["salt"]), record["scrypt"])

        with self._lock:
            users = self._load()
            record = users[username]
            now = self._clock()
            if record["locked_until"] > now:
                remaining = int(record["locked_until"] - now) + 1
                raise AccountLockedError(f"account locked, try again in {remaining} s")
            if record["locked_until"] and record["failed_attempts"] >= self.max_attempts:
                record["failed_attempts"] = 0  # lock expired: start a fresh window
                record["locked_until"] = 0.0

            if hmac.compare_digest(computed, bytes.fromhex(record["hash"])):
                record["failed_attempts"] = 0
                record["locked_until"] = 0.0
                self._save(users)
                return

            record["failed_attempts"] += 1
            locked = record["failed_attempts"] >= self.max_attempts
            if locked:
                record["locked_until"] = now + self.lockout_seconds
            self._save(users)
            if locked:
                raise AccountLockedError(
                    f"too many failed attempts: account locked for {int(self.lockout_seconds)} s")
            raise AuthenticationError(INVALID_CREDENTIALS)

    def exists(self, username: str) -> bool:
        with self._lock:
            return username in self._load()

    def list_users(self) -> list[str]:
        with self._lock:
            return sorted(self._load())

    def get_public_key(self, username: str) -> str | None:
        with self._lock:
            record = self._load().get(username)
            return record["public_key_pem"] if record else None

    def get_rotation(self, username: str) -> dict[str, str] | None:
        """Return the last key-rotation proof ``{old_public_key, signature}`` published by ``username``."""
        with self._lock:
            record = self._load().get(username)
            return record.get("rotation") if record else None

    def get_key_record(self, username: str) -> dict[str, Any] | None:
        with self._lock:
            record = self._load().get(username)
            if record is None:
                return None
            return {"public_key": record["public_key_pem"], "rotation": record.get("rotation"),
                    "rotation_history": record.get("rotation_history", [])}

    def set_public_key(self, username: str, public_key_pem: str,
                       rotation: dict[str, str] | None = None, *, expected_old: str | None = None) -> None:
        """Replace a user's public key (key rotation). The caller must have re-authenticated the user.

        ``rotation`` optionally stores a statement signed with the *old* key vouching for the new one,
        which contacts use to follow the change without a TOFU warning.
        """
        pk.RSAPublicKey.from_pem(public_key_pem)  # validate before storing
        with self._lock:
            users = self._load()
            if username not in users:
                raise AuthenticationError(INVALID_CREDENTIALS)
            record = users[username]
            if expected_old is not None and record["public_key_pem"] != expected_old:
                raise ProtocolError("public key changed concurrently; retry after login")
            if expected_old is not None and rotation is not None:
                history = record.get("rotation_history", [])
                if not history and record.get("rotation"):
                    previous = record["rotation"]
                    history = [{**previous, "new_public_key": expected_old}]
                record["rotation_history"] = (history + [rotation])[-32:]
            else:
                # Unverified administrative changes break the previous continuity chain.
                record["rotation_history"] = []
            record["public_key_pem"] = public_key_pem
            record["rotation"] = rotation
            self._save(users)


class SessionManager:
    """In-memory session tokens with a fixed time-to-live (default 30 minutes)."""

    def __init__(self, ttl: float = 30 * 60, clock: Clock = time.time) -> None:
        self.ttl = ttl
        self._clock = clock
        self._sessions: dict[str, tuple[str, float]] = {}
        self._lock = threading.Lock()

    def create(self, username: str) -> str:
        """Issue a new random token for ``username``."""
        token = secrets.token_urlsafe(32)
        now = self._clock()
        with self._lock:
            self._sessions = {t: v for t, v in self._sessions.items() if v[1] > now}  # purge expired
            self._sessions[token] = (username, now + self.ttl)
        return token

    def validate(self, token: str | None) -> str:
        """Return the username for a valid token; raise :class:`AuthenticationError` otherwise."""
        if not token or not isinstance(token, str):
            raise AuthenticationError("authentication required: missing session token")
        with self._lock:
            entry = self._sessions.get(token)
            if entry is None:
                raise AuthenticationError("invalid or expired session token")
            username, expires = entry
            if expires <= self._clock():
                del self._sessions[token]
                raise AuthenticationError("invalid or expired session token")
            return username

    def revoke(self, token: str) -> None:
        with self._lock:
            self._sessions.pop(token, None)
