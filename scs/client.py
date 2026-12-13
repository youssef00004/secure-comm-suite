"""Client API used by the CLI, the demo and the integration tests.

A ``Client`` owns one user's local state under ``<data_dir>/clients/<username>/``:

* ``private.pem`` / ``public.pem`` / ``trusted_keys.json`` — the :class:`KeyStore`;
* ``server_fingerprint.txt`` — the pinned server key (SecureChannel MITM defence);
* ``seen_ids.json`` — IDs of opened messages (replay defence that survives restarts).

All network traffic goes through one :class:`protocol.SecureChannel`, opened lazily.
"""
from __future__ import annotations

import json
import os
import socket
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from . import exceptions as exc_mod
from . import protocol, public_key as pk, hashing
from .auth import USERNAME_RE, check_password_policy
from .exceptions import AuthenticationError, ProtocolError, RegistrationError, SCSError, UntrustedKeyError
from .key_management import KeyStore


class SeenIds:
    """Persistent set of message IDs already opened (``seen_ids.json``)."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._ids: set[str] = set(json.loads(path.read_text(encoding="utf-8"))) if path.exists() else set()

    def __contains__(self, msg_id: object) -> bool:
        return msg_id in self._ids

    def __iter__(self) -> Iterator[str]:
        return iter(self._ids)

    def __len__(self) -> int:
        return len(self._ids)

    def add(self, msg_id: str) -> None:
        updated = self._ids | {msg_id}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        tmp.write_text(json.dumps(sorted(updated)), encoding="utf-8")
        os.replace(tmp, self.path)
        self._ids = updated

    def discard(self, msg_id: str) -> None:  # MutableSet protocol completeness
        self._ids.discard(msg_id)


@dataclass
class ReceivedMessage:
    """Result of opening one envelope: either a verified message or the reason it was rejected."""

    msg_id: str
    sender: str
    timestamp: str
    body: str | None
    report: dict[str, bool] = field(default_factory=dict)
    error: str | None = None
    error_type: str | None = None
    key_note: str | None = None  # e.g. "new contact trusted" / "key rotation verified"

    @property
    def ok(self) -> bool:
        return self.error is None


def _raise_remote(resp: dict[str, Any]) -> None:
    """Re-raise a server-side error as the matching local exception class."""
    cls = getattr(exc_mod, str(resp.get("error_type")), None)
    if not (isinstance(cls, type) and issubclass(cls, SCSError)):
        cls = ProtocolError
    raise cls(resp.get("error", "server error"))


class Client:
    """High-level client: ``register``, ``login``, ``send_message``, ``fetch_messages``, ``rotate_keys``..."""

    def __init__(self, host: str, port: int, username: str, data_dir: str | Path = "data",
                 timeout: float = 10.0) -> None:
        if not isinstance(username, str) or not USERNAME_RE.fullmatch(username):
            raise RegistrationError("username must be 3-20 characters: a-z, 0-9 or _")
        self.host, self.port, self.username = host, port, username
        self.data_dir = Path(data_dir)
        self.dir = self.data_dir / "clients" / username
        self.keystore = KeyStore(self.data_dir / "clients", username)
        self.pin_path = self.dir / "server_fingerprint.txt"
        self.seen = SeenIds(self.dir / "seen_ids.json")
        self.timeout = timeout
        self.token: str | None = None
        self._private: pk.RSAPrivateKey | None = None