"""Relay server: ThreadingTCPServer that handles register/login/key directory/inbox commands over a SecureChannel.

The server is deliberately *untrusted* for message content: it stores only end-to-end encrypted,
signed envelopes and salted scrypt password hashes. For honest clients the disk contains encrypted message bodies and salted password hashes, not their
plaintext equivalents. Metadata remains visible. It is trusted for availability and delivering public keys
(which clients double-check with TOFU fingerprints).

Commands (JSON objects with a ``"cmd"`` field, sent inside the SecureChannel):

=====================  ===========================================  =============
command                fields                                       needs token
=====================  ===========================================  =============
register               username, password, public_key               no
login                  username, password                           no
get_public_key         username                                     yes
list_users             —                                            yes
send                   envelope                                     yes
fetch                  —  (returns a bounded batch)                  yes
ack                    receipts                                     yes
update_public_key      password, public_key, rotation (optional)    yes
logout                 —                                            yes
=====================  ===========================================  =============
"""
from __future__ import annotations

import json
import logging
import os
import socketserver
import threading
from pathlib import Path
from typing import Any

from . import protocol, public_key as pk, hashing
from .auth import SessionManager, UserStore, USERNAME_RE
from .exceptions import AuthenticationError, ProtocolError, SCSError

log = logging.getLogger("scs.server")

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 5050
MAX_FETCH_BYTES = 4 * 1024 * 1024  # before channel encryption/base64; below 16 MiB frame limit
MAX_INBOX = 1000  # envelopes per user, to bound disk usage
MAX_ENVELOPE = 1024 * 1024  # bytes of JSON per envelope (text messages are tiny)
IDLE_TIMEOUT = 300.0  # seconds a connection may stay silent before the server drops it


def load_or_create_server_key(data_dir: Path, passphrase: str) -> pk.RSAPrivateKey:
    """Load ``server_private.pem`` or generate it on first run (encrypted with ``passphrase``)."""
    path = data_dir / "server_private.pem"
    if path.exists():
        return pk.RSAPrivateKey.from_pem(path.read_bytes(), passphrase)
    data_dir.mkdir(parents=True, exist_ok=True)
    private, public = pk.generate_keypair()
    path.write_bytes(private.to_pem(passphrase))
    (data_dir / "server_public.pem").write_bytes(public.to_pem())
    log.info("generated new server key, fingerprint %s", pk.fingerprint(public))
    return private


class _Handler(socketserver.BaseRequestHandler):
    server: "SCSServer"

    def handle(self) -> None:
        peer = f"{self.client_address[0]}:{self.client_address[1]}"
        self.request.settimeout(self.server.idle_timeout)  # silent clients must not pin a thread forever
        try:
            channel = protocol.server_handshake(self.request, self.server.private_key)
        except (SCSError, OSError, ValueError) as exc:
            log.warning("%s handshake failed: %s", peer, type(exc).__name__)
            return
        while True:
            try:
                request = channel.recv()
            except ProtocolError:
                return  # client closed the connection
            except (SCSError, OSError, ValueError) as exc:
                log.warning("%s dropped connection: %s", peer, type(exc).__name__)
                return
            response = self.server.handle_command(request, peer)
            try:
                channel.send(response)
            except (OSError, SCSError):
                return


class SCSServer(socketserver.ThreadingTCPServer):
    """Threaded relay server. All mutable state lives on this object, guarded by ``self.lock``."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, host: str = DEFAULT_HOST, port: int = DEFAULT_PORT,
                 data_dir: str | Path = Path("data") / "server", passphrase: str | None = None,
                 session_ttl: float = 30 * 60, lockout_seconds: float = 60.0,
                 idle_timeout: float = IDLE_TIMEOUT) -> None:
        self.data_dir = Path(data_dir)
        self.idle_timeout = idle_timeout
        self.inbox_dir = self.data_dir / "inbox"
        self.inbox_dir.mkdir(parents=True, exist_ok=True)
        passphrase = passphrase or os.environ.get("SCS_SERVER_PASSPHRASE")
        if not passphrase:
            raise ValueError("provide SCS_SERVER_PASSPHRASE or an explicit server passphrase")
        self.private_key = load_or_create_server_key(self.data_dir, passphrase)
        self.fingerprint = pk.fingerprint(self.private_key.public_key())
        self.users = UserStore(self.data_dir / "users.json", lockout_seconds=lockout_seconds)
        self.sessions = SessionManager(ttl=session_ttl)
        self.lock = threading.Lock()  # guards the inbox JSON files
        super().__init__((host, port), _Handler)

    @property
    def port(self) -> int:
        return self.server_address[1]

    # ------------------------------------------------------------------ dispatch
    def handle_command(self, req: dict[str, Any], peer: str = "-") -> dict[str, Any]:
        """Run one command and return the response dict. Never logs passwords, keys or tokens."""
        cmd = req.get("cmd")
        allowed = ("register", "login", "get_public_key", "list_users", "send", "fetch", "ack", "update_public_key", "logout")
        log_cmd = cmd if cmd in allowed else "unknown"
        user = req.get("username") if cmd in ("register", "login") else None
        if not isinstance(user, str) or not USERNAME_RE.fullmatch(user):
            user = None
        try:
            if cmd in ("register", "login"):
                result = getattr(self, f"_cmd_{cmd}")(req)
            elif cmd in ("get_public_key", "list_users", "send", "fetch", "ack", "update_public_key", "logout"):
                user = self.sessions.validate(req.get("token"))
                result = getattr(self, f"_cmd_{cmd}")(req, user)
            else:
                raise ProtocolError(f"unknown command {cmd!r}")
            log.info("%s %s user=%s ok", peer, log_cmd, user)
            return {"ok": True, **result}
        except SCSError as exc:
            log.info("%s %s user=%s error=%s", peer, log_cmd, user, type(exc).__name__)
            return {"ok": False, "error": str(exc), "error_type": type(exc).__name__}
        except (ValueError, TypeError, KeyError) as exc:
            log.info("%s %s user=%s error=BadRequest", peer, log_cmd, user)
            return {"ok": False, "error": f"bad request: {type(exc).__name__}",
                    "error_type": "ProtocolError"}

    # ------------------------------------------------------------------ commands
    def _cmd_register(self, req: dict[str, Any]) -> dict[str, Any]:
        self.users.register(req.get("username"), req.get("password"), req.get("public_key"))
        return {}

    def _cmd_login(self, req: dict[str, Any]) -> dict[str, Any]:
        self.users.verify(req.get("username"), req.get("password"))
        return {"token": self.sessions.create(req["username"])}

    def _cmd_get_public_key(self, req: dict[str, Any], _user: str) -> dict[str, Any]:
        username = req.get("username")
        record = self.users.get_key_record(username)
        if record is None:
            raise ProtocolError(f"unknown user {username!r}")
        return {"username": username, **record}

    def _cmd_list_users(self, _req: dict[str, Any], _user: str) -> dict[str, Any]:
        return {"users": self.users.list_users()}

    def _cmd_send(self, req: dict[str, Any], user: str) -> dict[str, Any]:
        env = req.get("envelope")
        if not isinstance(env, dict):
            raise ProtocolError("missing envelope")
        if len(json.dumps(env)) > MAX_ENVELOPE:
            raise ProtocolError("envelope too large")
        if env.get("from") != user:
            raise AuthenticationError("envelope sender does not match the logged-in user")
        recipient = env.get("to")
        if not isinstance(recipient, str) or not self.users.exists(recipient):
            raise ProtocolError(f"unknown recipient {recipient!r}")
        with self.lock:
            inbox = self._read_inbox(recipient)
            if len(inbox) >= MAX_INBOX:
                raise ProtocolError("recipient inbox is full")
            inbox.append(env)
            self._write_inbox(recipient, inbox)
        return {"msg_id": env.get("msg_id")}

    def _cmd_fetch(self, _req: dict[str, Any], user: str) -> dict[str, Any]:
        """Return a bounded batch without removing anything until acknowledgement."""
        with self.lock:
            inbox = self._read_inbox(user)
            batch = []
            size = 128  # space for response wrapper
            for env in inbox:
                cost = len(json.dumps(env).encode("utf-8")) + 2
                if size + cost > MAX_FETCH_BYTES:
                    if not batch:
                        raise ProtocolError("stored envelope exceeds fetch limit")
                    break
                batch.append(env)
                size += cost
        return {"envelopes": batch, "more": len(batch) < len(inbox)}

    def _cmd_ack(self, req: dict[str, Any], user: str) -> dict[str, Any]:
        receipts = req.get("receipts")
        if (not isinstance(receipts, list) or len(receipts) > MAX_INBOX
                or any(not isinstance(x, str) or len(x) != 64 for x in receipts)):
            raise ProtocolError("invalid acknowledgement receipts")
        remaining = set(receipts)
        with self.lock:
            inbox = self._read_inbox(user)
            kept = [env for env in inbox if hashing.sha256_bytes(protocol.canonical_json(env)) not in remaining]
            self._write_inbox(user, kept)
        return {}

    def _cmd_update_public_key(self, req: dict[str, Any], user: str) -> dict[str, Any]:
        self.users.verify(user, req.get("password"))
        old_pem = self.users.get_public_key(user)
        new_pem = req.get("public_key")
        rotation = req.get("rotation")
        if req.get("expected_old_public_key") != old_pem or not isinstance(rotation, dict):
            raise ProtocolError("rotation needs current key and dual-signed proof")
        old_key, new_key = pk.RSAPublicKey.from_pem(old_pem), pk.RSAPublicKey.from_pem(new_pem)
        statement = protocol.rotation_statement(user, old_pem, new_pem)
        if (old_key == new_key or not pk.verify(statement, protocol.b64d(rotation.get("signature_old", "")), old_key)
                or not pk.verify(statement, protocol.b64d(rotation.get("signature_new", "")), new_key)):
            raise AuthenticationError("invalid key rotation proof")
        proof = {"old_public_key": old_pem, "signature_old": rotation["signature_old"],
                 "signature_new": rotation["signature_new"], "new_public_key": new_pem}
        self.users.set_public_key(user, new_pem, proof, expected_old=old_pem)
        return {}

    def _cmd_logout(self, req: dict[str, Any], _user: str) -> dict[str, Any]:
        self.sessions.revoke(req["token"])
        return {}

    # ------------------------------------------------------------------ inbox storage
    def inbox_path(self, user: str) -> Path:
        return self.inbox_dir / f"{user}.json"

    def _read_inbox(self, user: str) -> list[dict[str, Any]]:
        path = self.inbox_path(user)
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else []

    def _write_inbox(self, user: str, inbox: list[dict[str, Any]]) -> None:
        path = self.inbox_path(user)
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps(inbox, indent=1), encoding="utf-8")
        os.replace(tmp, path)


def start_in_thread(**kwargs: Any) -> tuple[SCSServer, threading.Thread]:
    """Start a server in a daemon thread (used by tests and the demo). ``port=0`` picks a free port."""
    server = SCSServer(**kwargs)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread
