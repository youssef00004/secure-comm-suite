"""Unit tests for scs.protocol: framing, SecureChannel and envelopes (no server needed)."""
import socket
import struct
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from scs import protocol
from scs.exceptions import (IntegrityError, KeyPinningError, ProtocolError, ReplayError,
                            SignatureError)


# ----------------------------------------------------------------------------- framing
def test_frame_round_trip() -> None:
    a, b = socket.socketpair()
    with a, b:
        protocol.send_frame(a, {"x": 1, "s": "héllo"})
        assert protocol.recv_frame(b) == {"x": 1, "s": "héllo"}


def test_oversized_and_malformed_frames_rejected() -> None:
    a, b = socket.socketpair()
    with a, b:
        a.sendall(struct.pack(">I", protocol.MAX_FRAME + 1))
        with pytest.raises(ProtocolError, match="16 MB"):
            protocol.recv_frame(b)
    a, b = socket.socketpair()
    with a, b:
        a.sendall(struct.pack(">I", 3) + b"{{{")
        with pytest.raises(ProtocolError, match="malformed"):
            protocol.recv_frame(b)
        a.sendall(struct.pack(">I", 2) + b"[]")
        with pytest.raises(ProtocolError):
            protocol.recv_frame(b)
        a.close()
        with pytest.raises(ProtocolError, match="closed"):
            protocol.recv_frame(b)


def test_b64_and_canonical_json() -> None:
    assert protocol.b64d(protocol.b64e(b"\x00\xff")) == b"\x00\xff"
    with pytest.raises(ProtocolError):
        protocol.b64d("not base64!!")
    assert protocol.canonical_json({"b": 1, "a": 2}) == b'{"a":2,"b":1}'


# ----------------------------------------------------------------------------- secure channel
def _handshake(tmp_path: Path, server_priv):
    c_sock, s_sock = socket.socketpair()
    box = {}
    t = threading.Thread(target=lambda: box.setdefault("s", protocol.server_handshake(s_sock, server_priv)))
    t.start()
    client = protocol.client_handshake(c_sock, tmp_path / "pin.txt")
    t.join()
    return client, box["s"]


def test_handshake_pins_and_encrypts(tmp_path: Path, rsa_pair) -> None:
    client, server = _handshake(tmp_path, rsa_pair[0])
    assert client.pinned_now and (tmp_path / "pin.txt").exists()
    client.send({"cmd": "hello", "secret": "p4ssword"})
    assert server.recv() == {"cmd": "hello", "secret": "p4ssword"}
    server.send({"ok": True})
    assert client.recv() == {"ok": True}
    client.close(), server.close()
    client2, server2 = _handshake(tmp_path, rsa_pair[0])  # same key: pin matches
    assert not client2.pinned_now
    client2.close(), server2.close()


def test_pinning_detects_different_server_key(tmp_path: Path, rsa_pair, rsa_pair2) -> None:
    c, s = _handshake(tmp_path, rsa_pair[0])
    c.close(), s.close()
    c_sock, s_sock = socket.socketpair()
    protocol.send_frame(s_sock, {"type": "hello", "server_public_key": rsa_pair2[1].to_pem().decode()})
    with pytest.raises(KeyPinningError):
        protocol.client_handshake(c_sock, tmp_path / "pin.txt")
    s_sock.close()


def test_bad_hello_rejected(tmp_path: Path) -> None:
    c_sock, s_sock = socket.socketpair()
    with c_sock, s_sock:
        protocol.send_frame(s_sock, {"type": "nope"})
        with pytest.raises(ProtocolError):
            protocol.client_handshake(c_sock, tmp_path / "pin.txt")


def test_server_rejects_bad_key_exchange(rsa_pair) -> None:
    c_sock, s_sock = socket.socketpair()
    with c_sock, s_sock:
        protocol.send_frame(c_sock, {"type": "garbage"})
        with pytest.raises(ProtocolError):
            protocol.server_handshake(s_sock, rsa_pair[0])


class _Tap:
    """Socket stand-in that records frames instead of sending them."""

    def __init__(self) -> None:
        self.data = b""

    def sendall(self, data: bytes) -> None:
        self.data += data


def test_replayed_and_tampered_frames_rejected(tmp_path: Path, rsa_pair) -> None:
    client, server = _handshake(tmp_path, rsa_pair[0])
    real = client.sock
    tap = _Tap()
    client.sock = tap
    client.send({"n": 1})
    first = tap.data
    client.sock = real
    real.sendall(first)
    assert server.recv() == {"n": 1}
    real.sendall(first)  # replay the same frame
    with pytest.raises(ReplayError):
        server.recv()


def test_tampered_frame_rejected(tmp_path: Path, rsa_pair) -> None:
    client, server = _handshake(tmp_path, rsa_pair[0])
    tap = _Tap()
    real, client.sock = client.sock, tap
    client.send({"amount": 10})
    frame = bytearray(tap.data)
    frame[-10] ^= 1  # flip a bit inside the base64 tag/ciphertext region
    real.sendall(bytes(frame))
    with pytest.raises((IntegrityError, ProtocolError)):
        server.recv()


def test_reflected_frame_rejected(tmp_path: Path, rsa_pair) -> None:
    client, server = _handshake(tmp_path, rsa_pair[0])
    tap = _Tap()
    real, client.sock = client.sock, tap
    client.send({"x": 1})  # c2s frame with seq 0
    # deliver the client's own frame back to the client as if it came from the server
    a, b = socket.socketpair()
    a.sendall(tap.data)
    client.sock = b
    client._recv_seq = 0  # align the counter so only the direction label (c2s vs s2c) differs
    with pytest.raises(IntegrityError):
        client.recv()
    a.close(), b.close(), real.close()


# ----------------------------------------------------------------------------- envelopes
@pytest.fixture
def env_parties(rsa_pair, rsa_pair2):
    alice_priv, alice_pub = rsa_pair
    bob_priv, bob_pub = rsa_pair2
    return alice_priv, alice_pub, bob_priv, bob_pub


def test_envelope_round_trip(env_parties) -> None:
    a_priv, a_pub, b_priv, b_pub = env_parties
    env = protocol.build_envelope("alice", "bob", "meet at 6 ☕", a_priv, b_pub)
    assert "meet" not in str(env)
    seen: set[str] = set()
    msg = protocol.open_envelope(env, "bob", b_priv, a_pub, seen)
    assert msg.body == "meet at 6 ☕" and msg.sender == "alice"
    assert msg.report == {"signature_ok": True, "integrity_ok": True, "fresh": True}
    assert env["msg_id"] in seen
    with pytest.raises(ReplayError):
        protocol.open_envelope(env, "bob", b_priv, a_pub, seen)


def _flip_bit(encoded: str) -> str:
    data = bytearray(protocol.b64d(encoded))
    data[0] ^= 1
    return protocol.b64e(bytes(data))


@pytest.mark.parametrize("field", ["ciphertext", "tag", "nonce", "wrapped_key", "to", "timestamp", "from"])
def test_envelope_tampering_detected(env_parties, field: str) -> None:
    a_priv, a_pub, b_priv, b_pub = env_parties
    env = protocol.build_envelope("alice", "bob", "pay 10", a_priv, b_pub)
    env[field] = ("bob2" if field == "to" else
                  "mallory" if field == "from" else
                  "2020-01-01T00:00:00+00:00" if field == "timestamp" else
                  _flip_bit(env[field]))
    with pytest.raises((SignatureError, ProtocolError)):
        protocol.open_envelope(env, "bob", b_priv, a_pub, set())


def test_wrong_sender_key_fails_signature(env_parties, rsa_pair2) -> None:
    a_priv, _, b_priv, b_pub = env_parties
    env = protocol.build_envelope("alice", "bob", "hi", a_priv, b_pub)
    with pytest.raises(SignatureError):
        protocol.open_envelope(env, "bob", b_priv, b_pub, set())


def test_resigned_tampered_payload_fails_integrity(env_parties) -> None:
    """Attacker who can sign (e.g. compromised sender key) but changes ciphertext: GCM catches it."""
    a_priv, a_pub, b_priv, b_pub = env_parties
    env = protocol.build_envelope("alice", "bob", "hi", a_priv, b_pub)
    env["ciphertext"] = _flip_bit(env["ciphertext"])
    env["signature"] = protocol.b64e(protocol.pk.sign(protocol._signed_part(env), a_priv))
    with pytest.raises(IntegrityError) as exc:
        protocol.open_envelope(env, "bob", b_priv, a_pub, set())
    assert not isinstance(exc.value, SignatureError)


def test_sha256_mismatch_detected(env_parties) -> None:
    """Valid signature and GCM but a wrong body digest inside the payload."""
    a_priv, a_pub, b_priv, b_pub = env_parties
    env = {"msg_id": "m1", "from": "alice", "to": "bob",
           "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    key = protocol.block_cipher.generate_key()
    payload = b'{"body": "hi", "sha256": "00"}'
    blob = protocol.block_cipher.encrypt(payload, key, aad=protocol.envelope_aad(env))
    env["wrapped_key"] = protocol.b64e(protocol.pk.wrap_key(key, b_pub))
    env.update({k: protocol.b64e(v) for k, v in blob.items()})
    env["signature"] = protocol.b64e(protocol.pk.sign(protocol._signed_part(env), a_priv))
    with pytest.raises(IntegrityError, match="SHA-256"):
        protocol.open_envelope(env, "bob", b_priv, a_pub, set())


def test_stale_and_future_messages_rejected(env_parties) -> None:
    a_priv, a_pub, b_priv, b_pub = env_parties
    old = protocol.build_envelope("alice", "bob", "old", a_priv, b_pub,
                                  now=datetime.now(timezone.utc) - timedelta(minutes=6))
    with pytest.raises(ReplayError, match="freshness"):
        protocol.open_envelope(old, "bob", b_priv, a_pub, set(), max_age=300)
    assert protocol.open_envelope(old, "bob", b_priv, a_pub, set()).body == "old"
    stale = protocol.build_envelope("alice", "bob", "stale", a_priv, b_pub,
                                    now=datetime.now(timezone.utc) - timedelta(days=8))
    with pytest.raises(ReplayError, match="freshness"):
        protocol.open_envelope(stale, "bob", b_priv, a_pub, set())
    future = protocol.build_envelope("alice", "bob", "future", a_priv, b_pub,
                                     now=datetime.now(timezone.utc) + timedelta(minutes=5))
    with pytest.raises(ReplayError):
        protocol.open_envelope(future, "bob", b_priv, a_pub, set())


def test_malformed_envelopes(env_parties) -> None:
    a_priv, a_pub, b_priv, b_pub = env_parties
    with pytest.raises(ProtocolError, match="missing"):
        protocol.open_envelope({"from": "alice"}, "bob", b_priv, a_pub, set())
    env = protocol.build_envelope("alice", "bob", "x", a_priv, b_pub)
    with pytest.raises(ProtocolError, match="addressed"):
        protocol.open_envelope(env, "carol", b_priv, a_pub, set())
