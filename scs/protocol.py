"""Wire protocol: length-prefixed JSON framing, SecureChannel handshake and the end-to-end message envelope.

Two independent layers protect a message (defence in depth):

1. **SecureChannel (client ↔ server, data in transit).** Like a minimal TLS: the server sends its RSA
   public key, the client checks the fingerprint against the pinned value (MITM defence), wraps a
   fresh AES-256 session key with RSA-OAEP, and from then on every frame is AES-GCM encrypted with
   ``direction|sequence`` as associated data. Eavesdroppers see only ciphertext; modified, replayed,
   reordered or reflected frames are rejected. This hides commands, passwords and tokens.

2. **Envelope (user → user, end-to-end).** The message body is encrypted for the *recipient's* RSA key
   and signed with the *sender's* key, so the server that relays and stores it cannot read or forge it.

All cryptography is delegated to ``block_cipher``, ``public_key`` and ``hashing`` (isolation rule).
"""
from __future__ import annotations

import base64
import json
import socket
import struct
import uuid
from collections.abc import MutableSet, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import block_cipher, hashing, public_key as pk
from .exceptions import (IntegrityError, KeyPinningError, ProtocolError, ReplayError,
                         SignatureError)

MAX_FRAME = 16 * 1024 * 1024  # 16 MB
HEADER = struct.Struct(">I")  # 4-byte big-endian length prefix
DEFAULT_MAX_AGE = 7 * 24 * 60 * 60.0  # seconds: offline-message freshness window
MAX_CLOCK_SKEW = 60.0  # tolerate a sender clock up to 1 minute ahead

ENVELOPE_FIELDS = ("msg_id", "from", "to", "timestamp", "wrapped_key", "nonce", "ciphertext", "tag")


# ----------------------------------------------------------------------------- helpers
def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    try:
        return base64.b64decode(text, validate=True)
    except (ValueError, TypeError) as exc:
        raise ProtocolError("invalid base64 field") from exc


def canonical_json(obj: dict[str, Any]) -> bytes:
    """Deterministic JSON (sorted keys, no spaces) so signer and verifier hash identical bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


# ----------------------------------------------------------------------------- framing
def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ProtocolError("connection closed by peer")
        buf.extend(chunk)
    return bytes(buf)


def send_frame(sock: socket.socket, obj: dict[str, Any]) -> None:
    """Send one frame: 4-byte big-endian length followed by UTF-8 JSON."""
    data = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    if len(data) > MAX_FRAME:
        raise ProtocolError("frame too large")
    sock.sendall(HEADER.pack(len(data)) + data)


def recv_frame(sock: socket.socket) -> dict[str, Any]:
    """Receive one frame; refuse frames over 16 MB before allocating memory for them."""
    (length,) = HEADER.unpack(_recv_exact(sock, HEADER.size))
    if length > MAX_FRAME:
        raise ProtocolError(f"frame of {length} bytes exceeds the 16 MB limit")
    try:
        obj = json.loads(_recv_exact(sock, length).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError("malformed frame") from exc
    if not isinstance(obj, dict):
        raise ProtocolError("frame must be a JSON object")
    return obj


# ----------------------------------------------------------------------------- secure channel
class SecureChannel:
    """AES-256-GCM encrypted, sequence-numbered frames over a connected socket.

    Each direction has its own counter starting at 0. The AAD of a frame is ``b"c2s|<seq>"`` or
    ``b"s2c|<seq>"``: changing, dropping, repeating or reordering a frame breaks either the sequence
    check or the GCM tag, and the direction label stops a frame being reflected back to its sender.
    """

    def __init__(self, sock: socket.socket, session_key: bytes, is_client: bool) -> None:
        self.sock = sock
        self._key = session_key
        self._send_dir, self._recv_dir = (b"c2s", b"s2c") if is_client else (b"s2c", b"c2s")
        self._send_seq = 0
        self._recv_seq = 0
        self.server_fingerprint: str | None = None
        self.pinned_now = False

    def send(self, obj: dict[str, Any]) -> None:
        aad = self._send_dir + b"|" + str(self._send_seq).encode()
        blob = block_cipher.encrypt(json.dumps(obj).encode("utf-8"), self._key, aad=aad)
        send_frame(self.sock, {"seq": self._send_seq, "nonce": b64e(blob["nonce"]),
                               "ciphertext": b64e(blob["ciphertext"]), "tag": b64e(blob["tag"])})
        self._send_seq += 1

    def recv(self) -> dict[str, Any]:
        frame = recv_frame(self.sock)
        seq = frame.get("seq")
        if seq != self._recv_seq:
            raise ReplayError(f"unexpected frame sequence {seq!r} (expected {self._recv_seq}): "
                              "replayed, dropped or reordered frame")
        aad = self._recv_dir + b"|" + str(seq).encode()
        try:
            blob = {k: b64d(frame[k]) for k in ("nonce", "ciphertext", "tag")}
        except KeyError as exc:
            raise ProtocolError("incomplete encrypted frame") from exc
        plaintext = block_cipher.decrypt(blob, self._key, aad=aad)  # IntegrityError if tampered
        self._recv_seq += 1
        obj = json.loads(plaintext.decode("utf-8"))
        if not isinstance(obj, dict):
            raise ProtocolError("frame must be a JSON object")
        return obj

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def client_handshake(sock: socket.socket, pin_path: str | Path) -> SecureChannel:
    """Run the client side of the handshake and return an established channel.

    The server key is pinned in ``pin_path`` on first use; a different key later raises
    :class:`KeyPinningError` and the socket is closed before any secret is sent.
    """
    pin_path = Path(pin_path)
    hello = recv_frame(sock)
    if hello.get("type") != "hello" or "server_public_key" not in hello:
        raise ProtocolError("expected server hello")
    server_key = pk.RSAPublicKey.from_pem(hello["server_public_key"])
    fp = pk.fingerprint(server_key)
    pinned = pin_path.read_text(encoding="ascii").strip() if pin_path.exists() else None
    if pinned is not None and pinned != fp:
        sock.close()
        raise KeyPinningError(
            f"server key fingerprint changed!\n  pinned  : {pinned}\n  received: {fp}\n"
            "Possible man-in-the-middle attack - connection closed.")

    session_key = block_cipher.generate_key(256)
    send_frame(sock, {"type": "key_exchange", "wrapped_key": b64e(pk.wrap_key(session_key, server_key))})
    channel = SecureChannel(sock, session_key, is_client=True)
    if channel.recv().get("type") != "handshake_ok":  # key confirmation from the server
        raise ProtocolError("handshake not confirmed by server")
    if pinned is None:
        pin_path.parent.mkdir(parents=True, exist_ok=True)
        pin_path.write_text(fp + "\n", encoding="ascii")
        channel.pinned_now = True
    channel.server_fingerprint = fp
    return channel


def server_handshake(sock: socket.socket, server_private: pk.RSAPrivateKey) -> SecureChannel:
    """Run the server side of the handshake and return an established channel."""
    send_frame(sock, {"type": "hello", "server_public_key": server_private.public_key().to_pem().decode()})
    msg = recv_frame(sock)
    if msg.get("type") != "key_exchange" or "wrapped_key" not in msg:
        raise ProtocolError("expected key_exchange")
    session_key = pk.unwrap_key(b64d(msg["wrapped_key"]), server_private)
    if len(session_key) != 32:
        raise ProtocolError("session key must be 256 bits")
    channel = SecureChannel(sock, session_key, is_client=False)
    channel.send({"type": "handshake_ok"})
    return channel


# ----------------------------------------------------------------------------- envelopes
def envelope_aad(env: dict[str, Any]) -> bytes:
    """Associated data binding the ciphertext to its metadata: ``msg_id|from|to|timestamp``."""
    return f"{env['msg_id']}|{env['from']}|{env['to']}|{env['timestamp']}".encode("utf-8")


def _signed_part(env: dict[str, Any]) -> bytes:
    return canonical_json({k: env[k] for k in ENVELOPE_FIELDS})


def build_envelope(sender: str, recipient: str, body: str, sender_private: pk.RSAPrivateKey,
                   recipient_public: pk.RSAPublicKey, now: datetime | None = None) -> dict[str, str]:
    """Encrypt ``body`` for ``recipient`` and sign it as ``sender``. Returns a JSON-ready dict.

    A fresh AES-256 key is generated for this message only (never stored) and wrapped with the
    recipient's public key. The payload carries a SHA-256 of the body as an explicit integrity check.
    """
    ts = (now or datetime.now(timezone.utc)).isoformat(timespec="seconds")
    env: dict[str, str] = {"msg_id": str(uuid.uuid4()), "from": sender, "to": recipient, "timestamp": ts}
    payload = json.dumps({"body": body, "sha256": hashing.sha256_bytes(body.encode("utf-8"))}).encode()
    aes_key = block_cipher.generate_key(256)
    blob = block_cipher.encrypt(payload, aes_key, aad=envelope_aad(env))
    env["wrapped_key"] = b64e(pk.wrap_key(aes_key, recipient_public))
    env.update({k: b64e(v) for k, v in blob.items()})
    env["signature"] = b64e(pk.sign(_signed_part(env), sender_private))
    return env


@dataclass
class OpenedMessage:
    """A successfully verified message plus the report printed by the CLI."""

    msg_id: str
    sender: str
    recipient: str
    timestamp: str
    body: str
    report: dict[str, bool] = field(default_factory=dict)


def _as_list(keys: Any) -> list[Any]:
    return list(keys) if isinstance(keys, (list, tuple)) else [keys]


def open_envelope(env: dict[str, Any], recipient: str,
                  recipient_private: pk.RSAPrivateKey | Sequence[pk.RSAPrivateKey],
                  sender_public: pk.RSAPublicKey | Sequence[pk.RSAPublicKey], seen_ids: MutableSet[str],
                  max_age: float = DEFAULT_MAX_AGE, now: datetime | None = None) -> OpenedMessage:
    """Verify and decrypt an envelope. Each failed check raises its own exception.

    Order: (1) RSA-PSS signature with the sender's trusted key → :class:`SignatureError`;
    (2) RSA-OAEP unwrap → :class:`IntegrityError`; (3) AES-GCM decrypt → :class:`IntegrityError`;
    (4) SHA-256 of the body → :class:`IntegrityError`; (5) ``msg_id`` not seen before and timestamp
    within ``max_age`` → :class:`ReplayError`. The signature is checked first so that nothing
    unauthenticated is ever processed further.

    ``sender_public`` / ``recipient_private`` may be lists (current key first, then keys being
    rotated out) so that messages in flight during a key rotation are still accepted.
    """
    missing = [k for k in (*ENVELOPE_FIELDS, "signature") if not isinstance(env.get(k), str)]
    if missing:
        raise ProtocolError(f"envelope missing fields: {', '.join(missing)}")
    if env["to"] != recipient:
        raise ProtocolError("envelope is not addressed to this user")

    signed, signature = _signed_part(env), b64d(env["signature"])
    if not any(pk.verify(signed, signature, key) for key in _as_list(sender_public)):
        raise SignatureError(f"signature check failed: message not from '{env['from']}' or modified")
    wrapped = b64d(env["wrapped_key"])
    aes_key: bytes | None = None
    for private in _as_list(recipient_private):
        try:
            aes_key = pk.unwrap_key(wrapped, private)
            break
        except IntegrityError:
            continue
    if aes_key is None or len(aes_key) != 32:
        raise IntegrityError("RSA-OAEP unwrap failed or invalid AES-256 key")
    blob = {k: b64d(env[k]) for k in ("nonce", "ciphertext", "tag")}
    try:
        payload = json.loads(block_cipher.decrypt(blob, aes_key, aad=envelope_aad(env)))
        body = payload["body"]
        digest = payload["sha256"]
    except (ValueError, KeyError, TypeError) as exc:  # GCM failures propagate as IntegrityError
        raise IntegrityError("decrypted payload is malformed") from exc
    if not isinstance(body, str):
        raise IntegrityError("decrypted payload is malformed")
    if not hashing.digests_equal(hashing.sha256_bytes(body.encode("utf-8")), str(digest)):
        raise IntegrityError("SHA-256 of the message body does not match")

    if env["msg_id"] in seen_ids:
        raise ReplayError(f"message {env['msg_id']} was already received (replay)")
    try:
        sent = datetime.fromisoformat(env["timestamp"])
        if sent.utcoffset() is None:
            raise ValueError("timezone required")
    except (ValueError, OverflowError) as exc:
        raise ProtocolError("invalid timestamp") from exc
    age = ((now or datetime.now(timezone.utc)) - sent).total_seconds()
    if age > max_age or age < -MAX_CLOCK_SKEW:
        raise ReplayError(f"message timestamp outside the freshness window ({age:.0f} s old)")
    seen_ids.add(env["msg_id"])
    return OpenedMessage(env["msg_id"], env["from"], env["to"], env["timestamp"], body,
                         {"signature_ok": True, "integrity_ok": True, "fresh": True})


def rotation_statement(username: str, old_public_pem: str, new_public_pem: str) -> bytes:
    """Statement signed by BOTH the old and the new key when a user rotates.

    * The old key's signature lets contacts who trusted the old key follow the change (key continuity).
    * The new key's signature proves the new key holder claims the old key, so messages still in
      flight that were signed with the old key can be accepted by contacts trusting the new key.
    A server cannot forge either half, so it cannot use this mechanism to inject its own key.
    """
    return canonical_json({"type": "key_rotation", "user": username,
                           "old_public_key": old_public_pem, "new_public_key": new_public_pem})
