"""Tests for scs.public_key: OAEP, PSS, hybrid encryption, key serialisation, fingerprints."""
import re

import pytest

from scs import block_cipher, public_key as pk
from scs.exceptions import AuthenticationError, IntegrityError


def test_keypair_is_2048_bits(rsa_pair) -> None:
    priv, pub = rsa_pair
    assert pub.bits == 2048
    assert priv.public_key() == pub
    assert "RSAPrivateKey" in repr(priv) and "BEGIN" not in repr(priv)


def test_short_keys_refused() -> None:
    with pytest.raises(ValueError):
        pk.generate_keypair(1024)


def test_oaep_round_trip(rsa_pair) -> None:
    priv, pub = rsa_pair
    aes_key = block_cipher.generate_key()
    wrapped = pk.wrap_key(aes_key, pub)
    assert len(wrapped) == 256 and aes_key not in wrapped
    assert pk.unwrap_key(wrapped, priv) == aes_key


def test_oaep_is_randomised(rsa_pair) -> None:
    _, pub = rsa_pair
    k = block_cipher.generate_key()
    assert pk.wrap_key(k, pub) != pk.wrap_key(k, pub)


def test_unwrap_with_wrong_key_fails(rsa_pair, rsa_pair2) -> None:
    wrapped = pk.wrap_key(b"k" * 32, rsa_pair[1])
    with pytest.raises(IntegrityError):
        pk.unwrap_key(wrapped, rsa_pair2[0])


def test_sign_verify(rsa_pair) -> None:
    priv, pub = rsa_pair
    sig = pk.sign(b"I owe Bob 10 EUR", priv)
    assert pk.verify(b"I owe Bob 10 EUR", sig, pub)


def test_modified_data_or_signature_fails(rsa_pair) -> None:
    priv, pub = rsa_pair
    sig = pk.sign(b"I owe Bob 10 EUR", priv)
    assert not pk.verify(b"I owe Bob 99 EUR", sig, pub)
    bad_sig = bytes([sig[0] ^ 1]) + sig[1:]
    assert not pk.verify(b"I owe Bob 10 EUR", bad_sig, pub)
    assert not pk.verify(b"I owe Bob 10 EUR", b"garbage", pub)


def test_verify_with_wrong_key_fails(rsa_pair, rsa_pair2) -> None:
    sig = pk.sign(b"hello", rsa_pair[0])
    assert not pk.verify(b"hello", sig, rsa_pair2[1])


def test_hybrid_round_trip(rsa_pair) -> None:
    priv, pub = rsa_pair
    data = b"x" * 100_000  # much larger than RSA could encrypt directly
    blob = pk.hybrid_encrypt(data, pub, aad=b"ctx")
    assert set(blob) == {"wrapped_key", "nonce", "ciphertext", "tag"}
    assert pk.hybrid_decrypt(blob, priv, aad=b"ctx") == data


def test_hybrid_tamper_and_wrong_key(rsa_pair, rsa_pair2) -> None:
    blob = pk.hybrid_encrypt(b"secret", rsa_pair[1])
    with pytest.raises(IntegrityError):
        pk.hybrid_decrypt(blob, rsa_pair2[0])
    ciphertext = blob["ciphertext"]
    blob["ciphertext"] = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
    with pytest.raises(IntegrityError):
        pk.hybrid_decrypt(blob, rsa_pair[0])


def test_public_pem_round_trip(rsa_pair) -> None:
    pub = rsa_pair[1]
    pem = pub.to_pem()
    assert pem.startswith(b"-----BEGIN PUBLIC KEY-----")
    assert pk.RSAPublicKey.from_pem(pem) == pub
    assert pk.RSAPublicKey.from_pem(pem.decode()) == pub
    assert hash(pub) == hash(pk.RSAPublicKey.from_pem(pem))


def test_public_from_pem_refuses_private_key(rsa_pair) -> None:
    unencrypted_private_pem = rsa_pair[0]._key.export_key(format="PEM")
    with pytest.raises(ValueError):
        pk.RSAPublicKey.from_pem(unencrypted_private_pem)


def test_private_pem_is_encrypted_and_password_protected(rsa_pair) -> None:
    priv, pub = rsa_pair
    pem = priv.to_pem("correct horse 1")
    assert b"ENCRYPTED PRIVATE KEY" in pem
    assert pk.RSAPrivateKey.from_pem(pem, "correct horse 1").public_key() == pub
    with pytest.raises(AuthenticationError):
        pk.RSAPrivateKey.from_pem(pem, "wrong password 1")
    with pytest.raises(ValueError):
        priv.to_pem("")
    with pytest.raises(ValueError):
        pk.RSAPrivateKey(pub._key)  # a public key cannot be wrapped as private


def test_fingerprint_format_and_stability(rsa_pair, rsa_pair2) -> None:
    fp = pk.fingerprint(rsa_pair[1])
    assert re.fullmatch(r"([0-9A-F]{2}:){15}[0-9A-F]{2}", fp)
    assert fp == pk.fingerprint(pk.RSAPublicKey.from_pem(rsa_pair[1].to_pem()))
    assert fp != pk.fingerprint(rsa_pair2[1])
    assert fp in repr(rsa_pair[1])
