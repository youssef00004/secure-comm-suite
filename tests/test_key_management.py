"""Tests for scs.key_management.KeyStore."""
from pathlib import Path

import pytest

from scs import public_key as pk
from scs.exceptions import AuthenticationError, UntrustedKeyError
from scs.key_management import KeyStore

PW = "alice-pass-1"


@pytest.fixture
def ks(tmp_path: Path) -> KeyStore:
    store = KeyStore(tmp_path, "alice")
    store.create(PW)
    return store


def test_create_and_load(ks: KeyStore) -> None:
    assert ks.exists()
    priv = ks.load_private(PW)
    assert priv.public_key() == ks.public_key()
    assert ks.public_pem().startswith("-----BEGIN PUBLIC KEY-----")


def test_create_refuses_overwrite(ks: KeyStore) -> None:
    with pytest.raises(FileExistsError):
        ks.create(PW)


def test_wrong_password_cannot_load(ks: KeyStore) -> None:
    with pytest.raises(AuthenticationError):
        ks.load_private("not-the-password-1")


def test_private_key_file_is_not_plaintext_pem(ks: KeyStore) -> None:
    raw = ks.private_path.read_bytes()
    assert b"BEGIN ENCRYPTED PRIVATE KEY" in raw
    assert b"BEGIN RSA PRIVATE KEY" not in raw
    assert b"BEGIN PRIVATE KEY" not in raw


def test_fingerprint_stable(ks: KeyStore, tmp_path: Path) -> None:
    fp = ks.fingerprint()
    assert fp == ks.fingerprint() == KeyStore(tmp_path, "alice").fingerprint()
    assert fp == pk.fingerprint(ks.public_key())


def test_rotation_changes_fingerprint_and_archives(ks: KeyStore) -> None:
    old_fp = ks.fingerprint()
    old_pub = ks.public_key()
    new_fp = ks.rotate(PW)
    assert new_fp != old_fp
    archived = ks.revoked_keys()
    assert len(archived) == 2
    pub_archive = next(p for p in archived if p.name.startswith("public."))
    assert pk.RSAPublicKey.from_pem(pub_archive.read_bytes()) == old_pub
    assert ks.load_private(PW).public_key() == ks.public_key()


def test_rotation_requires_password(ks: KeyStore) -> None:
    fp = ks.fingerprint()
    with pytest.raises(AuthenticationError):
        ks.rotate("wrong-password-1")
    assert ks.fingerprint() == fp and ks.revoked_keys() == []


def test_failed_rotation_restores_old_key(ks: KeyStore, monkeypatch: pytest.MonkeyPatch) -> None:
    fp = ks.fingerprint()

    def boom(*_args, **_kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(pk, "generate_keypair", boom)
    with pytest.raises(OSError):
        ks.rotate(PW)
    assert ks.fingerprint() == fp
    assert ks.load_private(PW).public_key() == ks.public_key()
    assert ks.revoked_keys() == []


def test_tofu_detects_changed_key(ks: KeyStore, rsa_pair, rsa_pair2) -> None:
    bob1, bob2 = rsa_pair[1], rsa_pair2[1]
    assert ks.check_trust("bob", bob1) == "new"
    assert ks.check_trust("bob", bob1) == "trusted"
    assert ks.trusted_fingerprint("bob") == pk.fingerprint(bob1)
    with pytest.raises(UntrustedKeyError) as exc:
        ks.check_trust("bob", bob2)
    assert pk.fingerprint(bob2) in str(exc.value)
    # still refused until explicitly re-trusted
    with pytest.raises(UntrustedKeyError):
        ks.check_trust("bob", bob2)
    ks.retrust("bob", bob2)
    assert ks.check_trust("bob", bob2) == "trusted"
    assert ks.trusted_keys() == {"bob": pk.fingerprint(bob2)}
