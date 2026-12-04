"""Tests for scs.block_cipher: AES-GCM properties and the fixed EncryptionWorker."""
import queue
from pathlib import Path

import pytest

from scs import block_cipher as bc
from scs.exceptions import IntegrityError


@pytest.fixture
def key() -> bytes:
    return bc.generate_key()


def test_generate_key_sizes() -> None:
    assert len(bc.generate_key()) == 32
    assert len(bc.generate_key(128)) == 16
    with pytest.raises(ValueError):
        bc.generate_key(100)


def test_round_trip(key: bytes) -> None:
    blob = bc.encrypt(b"attack at dawn", key, aad=b"ctx")
    assert set(blob) == {"nonce", "ciphertext", "tag"}
    assert len(blob["nonce"]) == 12 and len(blob["tag"]) == 16
    assert bc.decrypt(blob, key, aad=b"ctx") == b"attack at dawn"


def test_empty_plaintext_round_trip(key: bytes) -> None:
    assert bc.decrypt(bc.encrypt(b"", key), key) == b""


def test_same_plaintext_twice_differs(key: bytes) -> None:
    a = bc.encrypt(b"same message", key)
    b = bc.encrypt(b"same message", key)
    assert a["nonce"] != b["nonce"]
    assert a["ciphertext"] != b["ciphertext"]


def test_nonces_unique_over_many_calls(key: bytes) -> None:
    nonces = {bc.encrypt(b"x", key)["nonce"] for _ in range(1000)}
    assert len(nonces) == 1000


@pytest.mark.parametrize("field", ["ciphertext", "tag", "nonce"])
def test_tampering_detected(key: bytes, field: str) -> None:
    blob = bc.encrypt(b"transfer 100 EUR to bob", key)
    tampered = dict(blob)
    tampered[field] = bytes([blob[field][0] ^ 0x01]) + blob[field][1:]
    with pytest.raises(IntegrityError):
        bc.decrypt(tampered, key)


def test_wrong_aad_detected(key: bytes) -> None:
    blob = bc.encrypt(b"hello", key, aad=b"alice|bob")
    with pytest.raises(IntegrityError):
        bc.decrypt(blob, key, aad=b"alice|eve")


def test_wrong_key_fails(key: bytes) -> None:
    blob = bc.encrypt(b"hello", key)
    with pytest.raises(IntegrityError):
        bc.decrypt(blob, bc.generate_key())


def test_bad_key_and_plaintext_types(key: bytes) -> None:
    with pytest.raises(ValueError):
        bc.encrypt(b"x", b"short")
    with pytest.raises(TypeError):
        bc.encrypt("not bytes", key)  # type: ignore[arg-type]
    with pytest.raises(IntegrityError):
        bc.decrypt({"nonce": b"x"}, key)


def test_file_round_trip(tmp_path: Path, key: bytes) -> None:
    src = tmp_path / "report.txt"
    data = b"confidential\n" * 10_000
    src.write_bytes(data)
    enc = bc.encrypt_file(src, key)
    assert enc.name == "report.txt.scs"
    raw = enc.read_bytes()
    assert raw.startswith(b"SCS1") and b"confidential" not in raw
    src.unlink()
    dec = bc.decrypt_file(enc, key)
    assert dec == src and dec.read_bytes() == data


def test_decrypt_file_does_not_overwrite(tmp_path: Path, key: bytes) -> None:
    src = tmp_path / "keep.txt"
    src.write_bytes(b"original")
    enc = bc.encrypt_file(src, key)
    src.write_bytes(b"edited since")
    with pytest.raises(FileExistsError):
        bc.decrypt_file(enc, key)
    assert src.read_bytes() == b"edited since"
    assert bc.decrypt_file(enc, key, overwrite=True).read_bytes() == b"original"


def test_file_explicit_paths_and_tamper(tmp_path: Path, key: bytes) -> None:
    src = tmp_path / "a.bin"
    src.write_bytes(b"abc")
    enc = bc.encrypt_file(src, key, tmp_path / "a.enc")
    assert bc.decrypt_file(enc, key).name == "a.enc.dec"
    assert bc.decrypt_file(enc, key, tmp_path / "out.bin").read_bytes() == b"abc"
    raw = bytearray(enc.read_bytes())
    raw[-1] ^= 0xFF
    enc.write_bytes(bytes(raw))
    with pytest.raises(IntegrityError):
        bc.decrypt_file(enc, key)
    (tmp_path / "junk").write_bytes(b"NOPE")
    with pytest.raises(IntegrityError):
        bc.decrypt_file(tmp_path / "junk", key)


def _run_workers(items: list, n_workers: int, key: bytes | None) -> list[bc.WorkResult]:
    q_in: queue.Queue = queue.Queue()
    q_out: queue.Queue = queue.Queue()
    workers = [bc.EncryptionWorker(q_in, q_out, key=key) for _ in range(n_workers)]
    for w in workers:
        w.start()
    for item in items:
        q_in.put(item)
    for _ in workers:
        q_in.put(None)
    for w in workers:
        w.join(timeout=10)
        assert not w.is_alive()
    return [q_out.get_nowait() for _ in range(q_out.qsize())]


def test_encryption_worker_many_items_several_threads(key: bytes) -> None:
    items = [(i, f"message number {i}".encode()) for i in range(200)]
    results = _run_workers(items, n_workers=4, key=key)
    assert len(results) == 200
    assert all(r.error is None for r in results)
    assert len({r.nonce for r in results}) == 200  # no nonce reuse across items or threads
    for r in results:
        blob = {"nonce": r.nonce, "ciphertext": r.ciphertext, "tag": r.tag}
        assert bc.decrypt(blob, key) == f"message number {r.item_id}".encode()


def test_encryption_worker_per_item_key_and_aad() -> None:
    k1, k2 = bc.generate_key(), bc.generate_key()
    results = {r.item_id: r for r in _run_workers([("a", b"one", k1, b"A"), ("b", b"two", k2)], 2, None)}
    assert bc.decrypt(results["a"]._asdict(), k1, aad=b"A") == b"one"
    assert bc.decrypt(results["b"]._asdict(), k2) == b"two"


def test_encryption_worker_bad_item_reports_error(key: bytes) -> None:
    items = [(1, b"good"), (2, "not bytes"), (3, b"also good"), ("no-plaintext",)]
    results = {r.item_id: r for r in _run_workers(items, 2, key)}
    assert results[1].error is None and results[3].error is None
    assert results[2].error and "TypeError" in results[2].error
    assert results["no-plaintext"].error


def test_encryption_worker_without_key_reports_error() -> None:
    (result,) = _run_workers([(1, b"x")], 1, None)
    assert result.error and "no key" in result.error
