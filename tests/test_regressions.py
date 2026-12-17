"""Regression cases for the post-audit repair; run with the real PyCryptodome dependency."""
from datetime import datetime, timezone
from pathlib import Path

import pytest
from Crypto.PublicKey import RSA

from scs import protocol, public_key as pk, server as server_mod
from scs.client import Client
from scs.exceptions import AuthenticationError, ProtocolError, RegistrationError
from scs.key_management import KeyStore
from scs.server import SCSServer, start_in_thread
from scs.vault import Vault

PW = "alice-pass-1"


@pytest.fixture
def relay(tmp_path):
    srv, _ = start_in_thread(host="127.0.0.1", port=0, data_dir=tmp_path / "server")
    try:
        yield srv
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.fixture
def parties(relay, tmp_path):
    alice = Client("127.0.0.1", relay.port, "alice", tmp_path / "client-data")
    bob = Client("127.0.0.1", relay.port, "bob", tmp_path / "client-data")
    try:
        for c in (alice, bob):
            c.register(PW)
            c.login(PW)
        yield alice, bob
    finally:
        alice.close()
        bob.close()


def test_rejected_registration_does_not_leave_new_keys(relay, tmp_path):
    with Client("127.0.0.1", relay.port, "alice", tmp_path / "first") as first:
        first.register(PW)
    with Client("127.0.0.1", relay.port, "alice", tmp_path / "second") as second:
        with pytest.raises(RegistrationError):
            second.register("weak")
        assert not second.keystore.private_path.exists()
        with pytest.raises(RegistrationError, match="taken"):
            second.register(PW)
        assert not second.keystore.private_path.exists()
        assert not second.keystore.public_path.exists()


def test_vault_old_files_survive_rotation(tmp_path):
    store = KeyStore(tmp_path / "keys", "alice")
    store.create(PW)
    vault = Vault(tmp_path / "vault", store)
    src = tmp_path / "notes.txt"
    src.write_text("original document")
    encrypted = vault.encrypt_files([src])[0]
    store.rotate(PW)
    result = vault.decrypt_all(PW, tmp_path / "output")[0]
    assert result.ok and result.sha256 == encrypted.sha256
    assert result.output.read_bytes() == src.read_bytes()
    assert vault.decrypt_file(encrypted.output, PW, tmp_path / "other").output.read_bytes() == src.read_bytes()


@pytest.mark.parametrize("committed", [False, True])
def test_rotation_recovers_after_lost_response(parties, relay, monkeypatch, committed):
    alice, bob = parties
    old = alice.keystore.fingerprint()
    real = alice.request

    def interrupted(cmd, **fields):
        if cmd == "update_public_key":
            if committed:
                real(cmd, **fields)
            raise OSError("simulated dropped connection")
        return real(cmd, **fields)

    with monkeypatch.context() as m:
        m.setattr(alice, "request", interrupted)
        with pytest.raises(OSError):
            alice.rotate_keys(PW)
    assert alice.keystore.pending_path.exists()
    assert alice.keystore.fingerprint() == old
    with pytest.raises(ProtocolError, match="pending"):
        alice.send_message("bob", "blocked until reconciliation")
    alice.login(PW)
    assert not alice.keystore.pending_path.exists()
    assert (alice.keystore.fingerprint() != old) == committed
    assert alice.keystore.public_pem() == relay.users.get_public_key("alice")
    alice.send_message("bob", "after recovery")
    assert bob.fetch_messages()[0].body == "after recovery"


def test_rotation_recovery_after_local_write_failure(parties, relay, monkeypatch):
    from scs import key_management as km
    alice, bob = parties
    real = km._atomic_write

    def interrupted(path, data):
        if path == alice.keystore.public_path:
            raise OSError("simulated interrupted local installation")
        return real(path, data)

    with monkeypatch.context() as m:
        m.setattr(km, "_atomic_write", interrupted)
        with pytest.raises(OSError):
            alice.rotate_keys(PW)
    assert alice.keystore.pending_path.exists()
    alice.login(PW)
    assert alice.keystore.public_pem() == relay.users.get_public_key("alice")
    alice.send_message("bob", "recovered")
    assert bob.fetch_messages()[0].body == "recovered"


def test_two_missed_rotations_follow_verified_chain(parties):
    alice, bob = parties
    alice.send_message("bob", "first")
    assert bob.fetch_messages()[0].ok
    alice.send_message("bob", "signed before rotations")
    alice.rotate_keys(PW)
    alice.rotate_keys(PW)
    alice.send_message("bob", "signed after rotations")
    messages = bob.fetch_messages()
    assert [m.body for m in messages] == ["signed before rotations", "signed after rotations"]
    assert bob.keystore.trusted_fingerprint("alice") == alice.keystore.fingerprint()


def test_network_rotation_rejects_missing_proof(parties):
    alice, _ = parties
    _, other = pk.generate_keypair()
    with pytest.raises(ProtocolError, match="proof"):
        alice.request("update_public_key", password=PW, public_key=other.to_pem().decode())


def test_no_implicit_server_passphrase(tmp_path, monkeypatch):
    monkeypatch.delenv("SCS_SERVER_PASSPHRASE", raising=False)
    with pytest.raises(ValueError, match="passphrase"):
        SCSServer(port=0, data_dir=tmp_path / "server")
    assert not (tmp_path / "server" / "server_private.pem").exists()


def test_weak_imported_rsa_keys_rejected():
    weak = RSA.generate(1024)
    with pytest.raises(ValueError, match="2048"):
        pk.RSAPublicKey.from_pem(weak.publickey().export_key())
    pem = weak.export_key(passphrase=PW, pkcs=8, protection="scryptAndAES256-CBC")
    with pytest.raises(ValueError, match="2048"):
        pk.RSAPrivateKey.from_pem(pem, PW)


def test_fetch_is_bounded_and_does_not_delete_before_ack(parties, relay, monkeypatch):
    alice, bob = parties
    for i in range(3):
        alice.send_message("bob", f"message {i}")
    # A deliberately small batch cap forces pagination without generating megabytes of data.
    import json
    env = json.loads(relay.inbox_path("bob").read_text())[0]
    monkeypatch.setattr(server_mod, "MAX_FETCH_BYTES", len(json.dumps(env).encode()) + 130)
    assert len(bob.request("fetch")["envelopes"]) == 1
    assert len(relay._read_inbox("bob")) == 3
    bob.close()  # simulated disconnect before acknowledgement
    assert bob.fetch_messages()[0].body == "message 0"
    assert bob.more_messages
    assert len(relay._read_inbox("bob")) == 2
    assert bob.fetch_messages()[0].body == "message 1"
    assert bob.fetch_messages()[0].body == "message 2"
    assert bob.fetch_messages() == []


def test_ack_failure_keeps_message_queued(parties, relay, monkeypatch):
    alice, bob = parties
    alice.send_message("bob", "processed before ACK failure")
    real = bob.request

    def interrupted(cmd, **fields):
        if cmd == "ack":
            raise OSError("simulated disconnect")
        return real(cmd, **fields)

    with monkeypatch.context() as m:
        m.setattr(bob, "request", interrupted)
        assert bob.fetch_messages()[0].ok
        assert bob.inbox_ack_failed
    assert len(relay._read_inbox("bob")) == 1
    assert bob.fetch_messages()[0].error_type == "ReplayError"
    assert relay._read_inbox("bob") == []


def test_naive_timestamp_rejected(rsa_pair, rsa_pair2):
    sender, sender_public = rsa_pair
    recipient, recipient_public = rsa_pair2
    env = protocol.build_envelope("alice", "bob", "invalid time", sender, recipient_public,
                                  now=datetime.now(timezone.utc).replace(tzinfo=None))
    with pytest.raises(ProtocolError, match="timestamp"):
        protocol.open_envelope(env, "bob", recipient, sender_public, set())


def test_logout_clears_archived_keys_and_revokes_token(parties, relay):
    alice, _ = parties
    alice.rotate_keys(PW)
    assert alice._old_privates
    token = alice.token
    alice.logout()
    assert alice._private is None and alice.token is None and alice._old_privates == []
    with pytest.raises(AuthenticationError):
        relay.sessions.validate(token)
