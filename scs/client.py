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
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from . import exceptions as exc_mod
from . import hashing, protocol, public_key as pk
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
        self._old_privates: list[pk.RSAPrivateKey] = []
        self._channel: protocol.SecureChannel | None = None
        self.message_max_age = protocol.DEFAULT_MAX_AGE
        self.more_messages = False
        self.inbox_ack_failed = False

    # ------------------------------------------------------------------ transport
    def connect(self) -> protocol.SecureChannel:
        """Open the SecureChannel (pins the server key on first use)."""
        if self._channel is None:
            sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
            try:
                self._channel = protocol.client_handshake(sock, self.pin_path)
            except BaseException:
                sock.close()
                raise
        return self._channel

    @property
    def server_fingerprint(self) -> str | None:
        return self._channel.server_fingerprint if self._channel else None

    def close(self) -> None:
        if self._channel is not None:
            self._channel.close()
            self._channel = None

    def __enter__(self) -> "Client":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def request(self, cmd: str, **fields: Any) -> dict[str, Any]:
        """Send one command (adding the session token) and return the response or raise its error."""
        channel = self.connect()
        msg = {"cmd": cmd, **fields}
        if self.token and cmd not in ("register", "login"):
            msg["token"] = self.token
        try:
            channel.send(msg)
            resp = channel.recv()
        except (OSError, SCSError):
            self.close()
            raise
        if not resp.get("ok"):
            _raise_remote(resp)
        return resp

    # ------------------------------------------------------------------ account
    def register(self, password: str) -> str:
        """Create the local key pair (if needed) and register it with the server. Returns my fingerprint."""
        check_password_policy(password)
        created = not self.keystore.exists()
        if created:
            if self.keystore.private_path.exists() or self.keystore.public_path.exists():
                raise RegistrationError("incomplete local key pair; refusing to overwrite it")
            self.keystore.create(password)
        elif self.keystore.load_private(password).public_key() != self.keystore.public_key():
            raise RegistrationError("local public/private keys do not match")
        try:
            self.request("register", username=self.username, password=password,
                         public_key=self.keystore.public_pem())
        except RegistrationError:
            # A lost response is ambiguous. Only discard new keys on a definite rejection.
            if created:
                self.keystore.remove_new_pair()
            raise
        return self.keystore.fingerprint()

    def login(self, password: str) -> str:
        """Authenticate to the server and unlock the local private key. Returns the session token."""
        if self.token:
            with suppress(AuthenticationError):
                self.logout()
        resp = self.request("login", username=self.username, password=password)
        self.token = resp["token"]
        try:
            published = self.request("get_public_key", username=self.username)["public_key"]
            if self.keystore.pending_path.exists():
                self.keystore.finish_rotation(published, password)
            if not self.keystore.exists():
                raise AuthenticationError("no local key pair for this user on this machine")
            private = self.keystore.load_private(password)
            public = self.keystore.public_key()
            if private.public_key() != public or public != pk.RSAPublicKey.from_pem(published):
                raise AuthenticationError("local keys do not match the registered public key")
            self._old_privates = self.keystore.load_archived_privates(password)
            self._private = private
        except BaseException:
            with suppress(OSError, SCSError):
                self.logout()
            raise
        return self.token

    def logout(self) -> None:
        try:
            if self.token:
                self.request("logout")
        finally:
            self.token, self._private = None, None
            self._old_privates.clear()

    def _require_login(self) -> pk.RSAPrivateKey:
        if self.keystore.pending_path.exists():
            raise ProtocolError("pending key rotation; log in again to reconcile it")
        if self._private is None or self.token is None:
            raise AuthenticationError("please log in first")
        return self._private

    def list_users(self) -> list[str]:
        return self.request("list_users")["users"]

    # ------------------------------------------------------------------ keys
    @staticmethod
    def _verified_rotation(username: str, new_pem: str, new_key: pk.RSAPublicKey,
                           rotation: Any) -> pk.RSAPublicKey | None:
        """Return the previous key if the rotation statement is signed by both old and new key."""
        if not isinstance(rotation, dict) or rotation.get("new_public_key", new_pem) != new_pem:
            return None
        try:
            old_pem = rotation["old_public_key"]
            old_key = pk.RSAPublicKey.from_pem(old_pem)
            statement = protocol.rotation_statement(username, old_pem, new_pem)
            if (pk.verify(statement, protocol.b64d(rotation["signature_old"]), old_key)
                    and pk.verify(statement, protocol.b64d(rotation["signature_new"]), new_key)):
                return old_key
        except (ValueError, TypeError, KeyError, IndexError, SCSError):
            pass
        return None

    def _contact_keys(self, username: str) -> tuple[list[pk.RSAPublicKey], str]:
        """Return the current contact key followed by its verified predecessors."""
        resp = self.request("get_public_key", username=username)
        pem = resp["public_key"]
        keys = [pk.RSAPublicKey.from_pem(pem)]
        # Walk backwards from the published key. Never skip a missing or invalid link.
        history = resp.get("rotation_history") or [resp.get("rotation")]
        for proof in reversed(history):
            old_key = self._verified_rotation(username, pem, keys[-1], proof)
            if old_key is None:
                break
            keys.append(old_key)
            pem = proof["old_public_key"]
        try:
            return keys, self.keystore.check_trust(username, keys[0])
        except UntrustedKeyError:
            trusted = self.keystore.trusted_fingerprint(username)
            if not any(pk.fingerprint(key) == trusted for key in keys[1:]):
                raise
            self.keystore.retrust(username, keys[0])
            return keys, "rotated"

    def contact_fingerprint(self, username: str) -> dict[str, str | None]:
        """Return the server-provided fingerprint of ``username`` and the locally trusted one."""
        resp = self.request("get_public_key", username=username)
        return {"username": username,
                "server": pk.fingerprint(pk.RSAPublicKey.from_pem(resp["public_key"])),
                "trusted": self.keystore.trusted_fingerprint(username)}

    def retrust_contact(self, username: str) -> str:
        """Explicitly accept the key the server currently has for ``username``."""
        resp = self.request("get_public_key", username=username)
        return self.keystore.retrust(username, pk.RSAPublicKey.from_pem(resp["public_key"]))

    def rotate_keys(self, password: str) -> str:
        """Generate a new key pair and publish it with a statement signed by old AND new key.

        The old private key stays usable (archived as ``*.revoked.pem``) to decrypt messages that
        were already encrypted to it. Returns the new fingerprint.
        """
        old_private = self._require_login()
        pending = self.keystore.stage_rotation(password)
        old_pem, new_pem = pending["old_public"], pending["new_public"]
        new_private = pk.RSAPrivateKey.from_pem(pending["new_private"], password)
        statement = protocol.rotation_statement(self.username, old_pem, new_pem)
        self.request("update_public_key", password=password, public_key=new_pem,
                     expected_old_public_key=old_pem,
                     rotation={"signature_old": protocol.b64e(pk.sign(statement, old_private)),
                               "signature_new": protocol.b64e(pk.sign(statement, new_private))})
        # Keep the journal until publication and local installation have both succeeded.
        new_fp = self.keystore.finish_rotation(new_pem, password)
        self._private = new_private
        self._old_privates.insert(0, old_private)
        return new_fp

    # ------------------------------------------------------------------ messaging
    def send_message(self, to: str, text: str) -> str:
        """Encrypt ``text`` for ``to``, sign it, and hand it to the server. Returns the message id."""
        private = self._require_login()
        recipient_keys, _ = self._contact_keys(to)
        env = protocol.build_envelope(self.username, to, text, private, recipient_keys[0])
        self.request("send", envelope=env)
        return env["msg_id"]

    def fetch_messages(self, max_age: float = protocol.DEFAULT_MAX_AGE) -> list[ReceivedMessage]:
        """Open one inbox batch and acknowledge only envelopes processed locally."""
        private = self._require_login()
        batch = self.request("fetch")
        self.more_messages = batch["more"]
        self.inbox_ack_failed = False
        results: list[ReceivedMessage] = []
        receipts = []
        for env in batch["envelopes"]:
            sender = str(env.get("from", "?"))
            base = {"msg_id": str(env.get("msg_id", "?")), "sender": sender,
                    "timestamp": str(env.get("timestamp", "?"))}
            try:
                sender_keys, note = self._contact_keys(sender)
            except UntrustedKeyError as exc:
                results.append(ReceivedMessage(**base, body=None, error=str(exc),
                                               error_type=type(exc).__name__, report=_failure_report(exc)))
                continue  # leave the message queued until the contact key is verified
            except (OSError, SCSError):
                self.inbox_ack_failed = True
                break
            try:
                opened = protocol.open_envelope(env, self.username, [private, *self._old_privates],
                                                sender_keys, self.seen, max_age=max_age)
                results.append(ReceivedMessage(**base, body=opened.body, report=opened.report,
                                               key_note={"new": "new contact key trusted (TOFU)",
                                                         "rotated": "contact key rotation verified"}.get(note)))
            except OSError:
                # A replay-cache write failed. The unprocessed envelope must remain queued.
                self.inbox_ack_failed = True
                break
            except SCSError as exc:
                results.append(ReceivedMessage(**base, body=None, error=str(exc),
                                               error_type=type(exc).__name__, report=_failure_report(exc)))
            receipts.append(hashing.sha256_bytes(protocol.canonical_json(env)))
        if receipts:
            try:
                self.request("ack", receipts=receipts)
            except (OSError, SCSError):
                # Return processed messages even when the relay may redeliver them.
                self.inbox_ack_failed = True
        return results


def _failure_report(exc: SCSError) -> dict[str, bool]:
    """Which checks passed before ``exc`` stopped the pipeline (signature → integrity → freshness)."""
    if isinstance(exc, exc_mod.ReplayError):
        return {"signature_ok": True, "integrity_ok": True, "fresh": False}
    if isinstance(exc, exc_mod.IntegrityError) and not isinstance(exc, exc_mod.SignatureError):
        return {"signature_ok": True, "integrity_ok": False, "fresh": False}
    return {"signature_ok": False, "integrity_ok": False, "fresh": False}
