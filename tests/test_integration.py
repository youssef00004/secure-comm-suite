"""End-to-end tests: a real server on an ephemeral port in a background thread, real clients over TCP."""
from __future__ import annotations

import json
import socket
from pathlib import Path

import pytest

from scs import client as client_mod
from scs import public_key as pk
from scs.protocol import b64d, b64e
from scs.client import Client
from scs.exceptions import (AccountLockedError, AuthenticationError, KeyPinningError,
                            ProtocolError, RegistrationError, UntrustedKeyError)
from scs.server import SCSServer, start_in_thread

ALICE_PW = "alice-pass-1"
BOB_PW = "bob-pass-22"


@pytest.fixture
def server(tmp_path: Path):
    srv, _ = start_in_thread(host="127.0.0.1", port=0, data_dir=tmp_path / "server",
                             lockout_seconds=60)
    yield srv
    srv.shutdown()
    srv.server_close()


def make_client(server: SCSServer, tmp_path: Path, name: str) -> Client:
    return Client("127.0.0.1", server.port, name, tmp_path / "data")


@pytest.fixture
def alice_bob(server: SCSServer, tmp_path: Path):
    alice, bob = make_client(server, tmp_path, "alice"), make_client(server, tmp_path, "bob")
    alice.register(ALICE_PW)
    bob.register(BOB_PW)
    alice.login(ALICE_PW)
    bob.login(BOB_PW)
    yield alice, bob
    alice.close()
    bob.close()


def test_register_login_and_exchange_both_ways(alice_bob, server: SCSServer, tmp_path: Path) -> None:
    alice, bob = alice_bob
    assert alice.list_users() == ["alice", "bob"]
    alice.send_message("bob", "Hi Bob, the report is ready.")
    bob.send_message("alice", "Thanks Alice!")
    (to_bob,) = bob.fetch_messages()
    (to_alice,) = alice.fetch_messages()
    assert to_bob.ok and to_bob.body == "Hi Bob, the report is ready." and to_bob.sender == "alice"
    assert to_bob.report == {"signature_ok": True, "integrity_ok": True, "fresh": True}
    assert to_alice.ok and to_alice.body == "Thanks Alice!"
    assert bob.fetch_messages() == []  # client acknowledged the processed inbox
    # pinned server key on disk matches the real server key
    assert alice.pin_path.read_text().strip() == server.fingerprint
    assert alice.contact_fingerprint("bob")["server"] == bob.keystore.fingerprint()


def test_server_stores_only_ciphertext_and_hashes(alice_bob, server: SCSServer) -> None:
    alice, _ = alice_bob
    alice.send_message("bob", "TOP SECRET plan")
    assert "TOP SECRET" not in server.inbox_path("bob").read_text()
    users_raw = server.users.path.read_text()
    assert ALICE_PW not in users_raw and BOB_PW not in users_raw


class Recorder:
    """Wraps a real socket and records every byte sent and received."""

    def __init__(self, sock: socket.socket, log: bytearray) -> None:
        self._sock, self._log = sock, log

    def sendall(self, data: bytes) -> None:
        self._log.extend(data)
        self._sock.sendall(data)

    def recv(self, n: int) -> bytes:
        data = self._sock.recv(n)
        self._log.extend(data)
        return data

    def close(self) -> None:
        self._sock.close()


def test_wire_never_contains_plaintext(server: SCSServer, tmp_path: Path,
                                       monkeypatch: pytest.MonkeyPatch) -> None:
    wire = bytearray()
    real = socket.create_connection
    monkeypatch.setattr(client_mod.socket, "create_connection",
                        lambda *a, **kw: Recorder(real(*a, **kw), wire))
    alice, bob = make_client(server, tmp_path, "alice"), make_client(server, tmp_path, "bob")
    alice.register(ALICE_PW), bob.register(BOB_PW)
    alice.login(ALICE_PW), bob.login(BOB_PW)
    secret = "the vault code is 4711-XYZ"
    alice.send_message("bob", secret)
    assert bob.fetch_messages()[0].body == secret
    assert len(wire) > 1000
    for needle in (secret, "4711", ALICE_PW, BOB_PW, alice.token, "send_message", '"cmd"'):
        assert needle.encode() not in wire, needle
    alice.close(), bob.close()


def test_message_tampered_in_server_inbox_is_rejected(alice_bob, server: SCSServer) -> None:
    alice, bob = alice_bob
    alice.send_message("bob", "transfer 10 EUR")
    path = server.inbox_path("bob")
    inbox = json.loads(path.read_text())
    ct = bytearray(b64d(inbox[0]["ciphertext"]))
    ct[0] ^= 0xFF
    inbox[0]["ciphertext"] = b64e(bytes(ct))
    path.write_text(json.dumps(inbox))
    (msg,) = bob.fetch_messages()
    assert not msg.ok and msg.body is None
    assert msg.error_type == "SignatureError"
    assert msg.report["signature_ok"] is False


def test_replayed_envelope_is_rejected_even_after_restart(alice_bob, server: SCSServer,
                                                          tmp_path: Path) -> None:
    alice, bob = alice_bob
    alice.send_message("bob", "pay 100 EUR to alice")
    captured = server.inbox_path("bob").read_text()  # attacker copies the stored envelope
    assert bob.fetch_messages()[0].ok
    server.inbox_path("bob").write_text(captured)  # ... and re-injects it
    (replayed,) = bob.fetch_messages()
    assert not replayed.ok and replayed.error_type == "ReplayError"
    assert replayed.report == {"signature_ok": True, "integrity_ok": True, "fresh": False}
    # a fresh Client object (restart) still remembers the message id
    server.inbox_path("bob").write_text(captured)
    bob2 = make_client(server, tmp_path, "bob")
    bob2.login(BOB_PW)
    assert bob2.fetch_messages()[0].error_type == "ReplayError"
    bob2.close()


def test_changed_server_key_triggers_pinning_error(server: SCSServer, tmp_path: Path) -> None:
    alice = make_client(server, tmp_path, "alice")
    alice.register(ALICE_PW)
    alice.close()
    impostor, _ = start_in_thread(host="127.0.0.1", port=0, data_dir=tmp_path / "evil-server")
    try:
        mitm = Client("127.0.0.1", impostor.port, "alice", tmp_path / "data")
        with pytest.raises(KeyPinningError):
            mitm.login(ALICE_PW)
    finally:
        impostor.shutdown()
        impostor.server_close()


def test_requests_without_valid_token_refused(alice_bob, server: SCSServer, tmp_path: Path) -> None:
    eve = make_client(server, tmp_path, "eve")
    for cmd in ("list_users", "fetch", "get_public_key", "send", "update_public_key"):
        with pytest.raises(AuthenticationError):
            eve.request(cmd, username="bob")
    eve.token = "forged-token-value"
    with pytest.raises(AuthenticationError):
        eve.request("list_users")
    with pytest.raises(AuthenticationError):
        eve.send_message("bob", "x")  # not logged in locally either
    eve.close()


def test_logout_invalidates_token(alice_bob) -> None:
    alice, _ = alice_bob
    token = alice.token
    alice.logout()
    alice.token = token
    with pytest.raises(AuthenticationError):
        alice.request("list_users")


def test_cannot_send_as_someone_else(alice_bob) -> None:
    alice, bob = alice_bob
    env = {"from": "bob", "to": "alice", "msg_id": "x"}
    with pytest.raises(AuthenticationError, match="sender"):
        alice.request("send", envelope=env)
    with pytest.raises(ProtocolError):
        alice.request("send", envelope={"from": "alice", "to": "nobody"})
    with pytest.raises(ProtocolError):
        alice.request("send")
    with pytest.raises(ProtocolError):
        alice.request("get_public_key", username="nobody")
    with pytest.raises(ProtocolError):
        alice.request("no_such_command")


def test_oversized_envelope_refused(alice_bob) -> None:
    alice, _ = alice_bob
    with pytest.raises(ProtocolError, match="too large"):
        alice.request("send", envelope={"from": "alice", "to": "bob", "pad": "x" * (1024 * 1024 + 1)})


def test_idle_connection_is_dropped(tmp_path: Path) -> None:
    srv, _ = start_in_thread(host="127.0.0.1", port=0, data_dir=tmp_path / "s", idle_timeout=0.5)
    try:
        sock = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
        from scs.protocol import recv_frame
        recv_frame(sock)  # server hello, then we stay silent
        sock.settimeout(5)
        assert sock.recv(1) == b""  # server closed the connection after the idle timeout
        sock.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_registration_rules_over_network(server: SCSServer, tmp_path: Path) -> None:
    c = make_client(server, tmp_path, "carol")
    with pytest.raises(RegistrationError):
        c.register("weak")
    c.register("carol-pass-1")
    assert c.login("carol-pass-1")
    with pytest.raises(RegistrationError, match="taken"):
        c.register("carol-pass-1")
    c.close()


def test_lockout_over_network(alice_bob, server: SCSServer, tmp_path: Path) -> None:
    _, bob = alice_bob
    attacker = make_client(server, tmp_path, "bob")
    errors = []
    for guess in ("123456aa", "password1", "qwerty123", "letmein1", "bob12345"):
        with pytest.raises(AuthenticationError) as exc:
            attacker.login(guess)
        errors.append(type(exc.value))
    assert errors[:4] == [AuthenticationError] * 4 and errors[4] is AccountLockedError
    with pytest.raises(AccountLockedError):
        attacker.login(BOB_PW)
    assert bob.list_users()  # the existing session keeps working
    attacker.close()


def test_key_rotation_then_new_message_works(alice_bob, server: SCSServer) -> None:
    alice, bob = alice_bob
    alice.send_message("bob", "before rotation")
    assert bob.fetch_messages()[0].ok  # bob now trusts alice's first key
    old_fp = alice.keystore.fingerprint()
    new_fp = alice.rotate_keys(ALICE_PW)
    assert new_fp != old_fp and len(alice.keystore.revoked_keys()) == 2
    alice.send_message("bob", "after rotation")
    (msg,) = bob.fetch_messages()
    assert msg.ok and msg.body == "after rotation" and msg.key_note == "contact key rotation verified"
    assert bob.keystore.trusted_fingerprint("alice") == new_fp
    bob.send_message("alice", "got it")  # encrypted to alice's new key
    assert alice.fetch_messages()[0].body == "got it"


def test_messages_in_flight_during_rotation_are_accepted(alice_bob) -> None:
    """Sender rotates before a first-contact recipient fetches; recipient rotates with mail pending."""
    alice, bob = alice_bob
    alice.send_message("bob", "signed with alice's old key")
    bob.send_message("alice", "encrypted to alice's old key")
    alice.rotate_keys(ALICE_PW)
    (to_bob,) = bob.fetch_messages()
    assert to_bob.ok and to_bob.body == "signed with alice's old key"
    (to_alice,) = alice.fetch_messages()
    assert to_alice.ok and to_alice.body == "encrypted to alice's old key"


def test_old_keys_reloaded_after_restart(alice_bob, server: SCSServer, tmp_path: Path) -> None:
    alice, bob = alice_bob
    bob.send_message("alice", "pending before rotation")
    alice.rotate_keys(ALICE_PW)
    alice.close()
    alice2 = make_client(server, tmp_path, "alice")
    alice2.login(ALICE_PW)
    assert alice2.fetch_messages()[0].body == "pending before rotation"
    alice2.close()


def test_forged_rotation_proof_is_rejected(alice_bob, server: SCSServer) -> None:
    """A malicious server invents an 'old key' + proof to slip in forged messages: refused."""
    from scs.protocol import build_envelope, rotation_statement, b64e as enc
    alice, bob = alice_bob
    alice.send_message("bob", "hello")
    assert bob.fetch_messages()[0].ok
    fake_priv, fake_pub = pk.generate_keypair()
    real_pem = server.users.get_public_key("alice")
    stmt = rotation_statement("alice", fake_pub.to_pem().decode(), real_pem)
    server.users.set_public_key("alice", real_pem, {
        "old_public_key": fake_pub.to_pem().decode(),
        "signature_old": enc(pk.sign(stmt, fake_priv)),
        "signature_new": enc(pk.sign(stmt, fake_priv))})  # cannot sign with alice's real key
    forged = build_envelope("alice", "bob", "send me your password", fake_priv,
                            bob.keystore.public_key())
    server.inbox_path("bob").write_text(json.dumps([forged]))
    (msg,) = bob.fetch_messages()
    assert not msg.ok and msg.error_type == "SignatureError"


def test_rotation_requires_correct_password(alice_bob) -> None:
    alice, _ = alice_bob
    with pytest.raises(AuthenticationError):
        alice.rotate_keys("wrong-pass-9")


def test_unvouched_key_change_is_refused(alice_bob, server: SCSServer) -> None:
    """A malicious server swaps bob's key in the directory: alice's TOFU check refuses it."""
    alice, bob = alice_bob
    alice.send_message("bob", "first")  # alice trusts bob's real key
    _, attacker_pub = pk.generate_keypair()
    server.users.set_public_key("bob", attacker_pub.to_pem().decode())
    with pytest.raises(UntrustedKeyError):
        alice.send_message("bob", "second")
    info = alice.contact_fingerprint("bob")
    assert info["server"] != info["trusted"]
    alice.retrust_contact("bob")  # explicit decision by the user
    alice.send_message("bob", "third")

