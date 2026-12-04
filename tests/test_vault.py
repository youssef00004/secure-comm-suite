"""Tests for scs.vault: batch encryption with EncryptionWorker threads, decryption, tampering."""
from pathlib import Path

import pytest

from scs import hashing
from scs.exceptions import AuthenticationError, IntegrityError
from scs.key_management import KeyStore
from scs.vault import Vault

PW = "vault-pass-1"


@pytest.fixture(scope="module")
def keystore(tmp_path_factory: pytest.TempPathFactory) -> KeyStore:
    ks = KeyStore(tmp_path_factory.mktemp("keys"), "alice")
    ks.create(PW)
    return ks


@pytest.fixture
def files(tmp_path: Path) -> list[Path]:
    src = tmp_path / "src"
    src.mkdir()
    out = []
    for i in range(10):
        f = src / f"file{i}.txt"
        f.write_bytes((f"document {i}\n" * (i * 1000 + 1)).encode())
        out.append(f)
    return out


def test_batch_encrypt_10_files_4_workers_and_decrypt(tmp_path: Path, keystore: KeyStore,
                                                      files: list[Path]) -> None:
    vault = Vault(tmp_path / "vault", keystore)
    results = vault.encrypt_files(files, workers=4)
    assert len(results) == 10 and all(r.ok for r in results)
    assert [r.source for r in results] == files
    for r in results:
        raw = r.output.read_bytes()
        assert raw.startswith(b"SCSV") and b"document" not in raw
    decrypted = vault.decrypt_all(PW, tmp_path / "out")
    assert len(decrypted) == 10 and all(d.ok for d in decrypted)
    for f in files:
        assert hashing.sha256_file(tmp_path / "out" / f.name) == hashing.sha256_file(f)
    by_name = {d.output.name: d.sha256 for d in decrypted}
    assert all(by_name[r.source.name] == r.sha256 for r in results)


def test_wrong_password_fails(tmp_path: Path, keystore: KeyStore, files: list[Path]) -> None:
    vault = Vault(tmp_path / "vault", keystore)
    (res,) = vault.encrypt_files(files[:1])
    with pytest.raises(AuthenticationError):
        vault.decrypt_file(res.output, "wrong-pass-1")
    with pytest.raises(AuthenticationError):
        vault.decrypt_all("wrong-pass-1")


def test_tampered_file_and_header_detected(tmp_path: Path, keystore: KeyStore, files: list[Path]) -> None:
    vault = Vault(tmp_path / "vault", keystore)
    a, b = vault.encrypt_files(files[:2])
    raw = bytearray(a.output.read_bytes())
    raw[-1] ^= 1
    a.output.write_bytes(bytes(raw))
    with pytest.raises(IntegrityError):
        vault.decrypt_file(a.output, PW)
    # rename attack: change the stored original name inside the authenticated header
    raw_b = b.output.read_bytes().replace(b"file1.txt", b"evil1.txt", 1)
    b.output.write_bytes(raw_b)
    with pytest.raises(IntegrityError):
        vault.decrypt_file(b.output, PW)
    results = vault.decrypt_all(PW)
    assert [r.ok for r in results] == [False, False]
    junk = tmp_path / "vault" / "junk.scs"
    junk.write_bytes(b"SCSV\x00")
    with pytest.raises(IntegrityError):
        vault.decrypt_file(junk, PW)


def test_unreadable_file_reported_others_encrypted(tmp_path: Path, keystore: KeyStore,
                                                   files: list[Path]) -> None:
    vault = Vault(tmp_path / "vault", keystore)
    results = vault.encrypt_files([files[0], tmp_path / "missing.txt", files[1]], workers=2)
    assert [r.ok for r in results] == [True, False, True]
    assert "cannot read" in results[1].error


def test_duplicate_names_and_no_overwrite(tmp_path: Path, keystore: KeyStore, files: list[Path]) -> None:
    vault = Vault(tmp_path / "vault", keystore)
    r1, r2 = vault.encrypt_files([files[0], files[0]])
    assert r1.output != r2.output
    vault.decrypt_file(r1.output, PW)
    with pytest.raises(FileExistsError):
        vault.decrypt_file(r2.output, PW)
