"""Tests for scs.hashing: known vectors, file hashing, HMAC."""
from pathlib import Path

from scs import hashing


def test_sha256_abc_known_vector() -> None:
    # FIPS 180-2 Appendix B.1
    assert hashing.sha256_bytes(b"abc") == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")


def test_sha256_empty_known_vector() -> None:
    assert hashing.sha256_bytes(b"") == (
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")


def test_file_hash_equals_bytes_hash(tmp_path: Path) -> None:
    data = bytes(range(256)) * 1000  # 256 KB: spans several 64 KB chunks
    f = tmp_path / "data.bin"
    f.write_bytes(data)
    assert hashing.sha256_file(f) == hashing.sha256_bytes(data)


def test_small_change_changes_digest() -> None:
    assert hashing.sha256_bytes(b"pay bob 10") != hashing.sha256_bytes(b"pay bob 11")


def test_hmac_verify_ok_and_fail() -> None:
    key = b"k" * 32
    tag = hashing.hmac_sha256(key, b"message")
    assert len(tag) == 32
    assert hashing.verify_hmac(key, b"message", tag)
    assert not hashing.verify_hmac(key, b"messagE", tag)
    assert not hashing.verify_hmac(b"x" * 32, b"message", tag)


def test_hmac_rfc4231_case2() -> None:
    tag = hashing.hmac_sha256(b"Jefe", b"what do ya want for nothing?")
    assert tag.hex() == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"


def test_digests_equal() -> None:
    assert hashing.digests_equal("ab", "ab")
    assert hashing.digests_equal(b"ab", "ab")
    assert not hashing.digests_equal("ab", "ac")


def test_md5_insecure_known_vector() -> None:
    assert hashing.md5_insecure(b"abc") == "900150983cd24fb0d6963f7d28e17f72"
