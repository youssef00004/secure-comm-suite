"""Tests for the educational SHA-256 implementation (NIST vectors and hashlib as an oracle)."""
import hashlib
import os

import pytest

from scs import hashing
from scs import sha256_from_scratch as sha


@pytest.mark.parametrize("message, expected", [
    (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
     "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
])
def test_nist_example_vectors(message: bytes, expected: str) -> None:
    assert sha.sha256_hex(message) == expected


def test_constants_match_fips_180_4() -> None:
    assert sha.H0[0] == 0x6A09E667 and sha.H0[7] == 0x5BE0CD19
    assert sha.K[0] == 0x428A2F98 and sha.K[63] == 0xC67178F2
    assert len(sha.K) == 64


@pytest.mark.parametrize("length", [0, 1, 55, 56, 63, 64, 65, 119, 120, 128, 1000])
def test_padding_boundaries_match_hashlib(length: int) -> None:
    data = os.urandom(length)
    assert sha.sha256(data) == hashlib.sha256(data).digest()
    assert len(sha.pad(data)) % 64 == 0


def test_random_inputs_match_library_hashing_module() -> None:
    for _ in range(20):
        data = os.urandom(int.from_bytes(os.urandom(2), "big") % 3000)
        assert sha.sha256_hex(data) == hashing.sha256_bytes(data)


def test_incremental_update_equals_one_shot() -> None:
    data = os.urandom(500)
    h = sha.SHA256()
    for i in range(0, len(data), 37):
        h.update(data[i:i + 37])
    assert h.digest() == sha.sha256(data)
    h.update(b"more")  # digest() must not finalise the object
    assert h.digest() == sha.sha256(data + b"more")


def test_avalanche_one_bit_changes_about_half_the_output() -> None:
    data = bytearray(os.urandom(64))
    before = int.from_bytes(sha.sha256(bytes(data)), "big")
    data[0] ^= 1
    after = int.from_bytes(sha.sha256(bytes(data)), "big")
    assert 80 <= bin(before ^ after).count("1") <= 176  # ~128 of 256 bits expected


def test_rejects_non_bytes() -> None:
    with pytest.raises(TypeError):
        sha.SHA256().update("text")  # type: ignore[arg-type]
