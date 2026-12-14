"""Tests for the educational AES-128 implementation."""
import os

import pytest
from Crypto.Cipher import AES  # tests may use the library as an oracle

from scs import aes_from_scratch as aes


def test_fips197_appendix_c1() -> None:
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    plaintext = bytes.fromhex("00112233445566778899aabbccddeeff")
    expected = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
    assert aes.aes128_encrypt_block(plaintext, key) == expected


def test_fips197_appendix_b() -> None:
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    plaintext = bytes.fromhex("3243f6a8885a308d313198a2e0370734")
    assert aes.aes128_encrypt_block(plaintext, key).hex() == "3925841d02dc09fbdc118597196a0b32"


def test_sbox_known_values() -> None:
    assert aes.SBOX[0x00] == 0x63
    assert aes.SBOX[0x53] == 0xED  # FIPS-197 §5.1.1 example
    assert sorted(aes.SBOX) == list(range(256))  # it is a permutation


def test_key_expansion_last_word() -> None:
    words = aes.key_expansion(bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c"))
    assert len(words) == 44
    assert bytes(words[43]).hex() == "b6630ca6"  # FIPS-197 Appendix A.1


def test_50_random_blocks_match_pycryptodome() -> None:
    for _ in range(50):
        key, block = os.urandom(16), os.urandom(16)
        expected = AES.new(key, AES.MODE_ECB).encrypt(block)
        assert aes.aes128_encrypt_block(block, key) == expected


def test_rejects_wrong_sizes() -> None:
    with pytest.raises(ValueError):
        aes.aes128_encrypt_block(b"short", b"k" * 16)


def test_fips197_appendix_c1_decrypt() -> None:
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    ciphertext = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
    assert aes.aes128_decrypt_block(ciphertext, key).hex() == "00112233445566778899aabbccddeeff"


def test_inverse_sbox() -> None:
    assert all(aes.INV_SBOX[aes.SBOX[b]] == b for b in range(256))
    assert aes.INV_SBOX[0x63] == 0x00


def test_inverse_steps_undo_forward_steps() -> None:
    block = os.urandom(16)
    state = aes._bytes_to_state(block)
    aes.shift_rows(state)
    aes.inv_shift_rows(state)
    aes.mix_columns(state)
    aes.inv_mix_columns(state)
    aes.sub_bytes(state)
    aes.inv_sub_bytes(state)
    assert aes._state_to_bytes(state) == block


def test_50_random_blocks_decrypt_like_pycryptodome() -> None:
    for _ in range(50):
        key, block = os.urandom(16), os.urandom(16)
        ciphertext = AES.new(key, AES.MODE_ECB).encrypt(block)
        assert aes.aes128_decrypt_block(ciphertext, key) == block
        assert aes.aes128_decrypt_block(aes.aes128_encrypt_block(block, key), key) == block


def test_decrypt_rejects_wrong_sizes() -> None:
    with pytest.raises(ValueError):
        aes.aes128_decrypt_block(b"short", b"k" * 16)
