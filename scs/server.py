"""Relay server: ThreadingTCPServer that handles register/login/key directory/inbox commands over a SecureChannel.

The server is deliberately *untrusted* for message content: it stores only end-to-end encrypted,
signed envelopes and salted scrypt password hashes. Compromising its disk reveals no message
plaintext and no passwords. It is trusted only for availability and for delivering public keys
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
fetch                  —  (returns and clears the inbox)            yes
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

from . import protocol, public_key as pk
from .auth import SessionManager, UserStore
from .exceptions import AuthenticationError, ProtocolError, SCSError

log = logging.getLogger("scs.server")

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 5050
DEFAULT_PASSPHRASE = "scs-dev-server-passphrase"  # override with SCS_SERVER_PASSPHRASE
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
            except OSError:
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
        passphrase = passphrase or os.environ.get("SCS_SERVER_PASSPHRASE", DEFAULT_PASSPHRASE)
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
        user = req.get("username") if cmd in ("register", "login") else None
        try:
            if cmd in ("register", "login"):
                result = getattr(self, f"_cmd_{cmd}")(req)
            elif cmd in ("get_public_key", "list_users", "send", "fetch", "update_public_key", "logout"):
                user = self.sessions.validate(req.get("token"))
                result = getattr(self, f"_cmd_{cmd}")(req, user)
            else:
                raise ProtocolError(f"unknown command {cmd!r}")
            log.info("%s %s user=%s ok", peer, cmd, user)
            return {"ok": True, **result}
        except SCSError as exc:
            log.info("%s %s user=%s error=%s", peer, cmd, user, type(exc).__name__)
            return {"ok": False, "error": str(exc), "error_type": type(exc).__name__}
        except (ValueError, TypeError, KeyError) as exc:
            log.info("%s %s user=%s error=BadRequest", peer, cmd, user)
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
        pem = self.users.get_public_key(username)
        if pem is None:
            raise ProtocolError(f"unknown user {username!r}")
        return {"username": username, "public_key": pem, "rotation": self.users.get_rotation(username)}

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
        with self.lock:
            inbox = self._read_inbox(user)
            self._write_inbox(user, [])
        return {"envelopes": inbox}

    def _cmd_update_public_key(self, req: dict[str, Any], user: str) -> dict[str, Any]:
        self.users.verify(user, req.get("password"))  # re-authenticate for a sensitive change
        rotation = req.get("rotation")
        if isinstance(rotation, dict):
            # the old key comes from OUR records, never from the request; clients verify both signatures
            rotation = {"old_public_key": self.users.get_public_key(user),
                        "signature_old": str(rotation.get("signature_old", "")),
                        "signature_new": str(rotation.get("signature_new", ""))}
        else:
            rotation = None
        self.users.set_public_key(user, req.get("public_key"), rotation)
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
