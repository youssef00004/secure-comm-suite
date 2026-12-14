"""Tests for the educational textbook RSA implementation."""
import pytest
from Crypto.PublicKey import RSA  # tests may use the library as an oracle

from scs import rsa_from_scratch as rsa


@pytest.fixture(scope="module")
def keypair() -> tuple[rsa.PrivateKey, rsa.PublicKey]:
    return rsa.generate_keypair(1024)  # 1024 bits keeps the test fast; the default is 2048


def test_textbook_worked_example() -> None:
    # Classic example: p=61, q=53, n=3233, e=17, d=2753; m=65 encrypts to c=2790
    key = rsa.key_from_primes(61, 53, e=17)
    assert (key.n, key.d) == (3233, 2753)
    assert rsa.encrypt_int(65, key.public_key) == 2790
    assert rsa.decrypt_int(2790, key) == 65
    assert rsa.decrypt_int_crt(2790, key) == 65


def test_mod_pow_and_inverse_match_builtins() -> None:
    for base, exp, mod in [(4, 13, 497), (2, 10 ** 6, 10 ** 9 + 7), (123456789, 65537, 2 ** 127 - 1)]:
        assert rsa.mod_pow(base, exp, mod) == pow(base, exp, mod)
    assert rsa.mod_inverse(17, 3120) == 2753
    with pytest.raises(ValueError):
        rsa.mod_inverse(6, 9)


def test_miller_rabin() -> None:
    primes = [2, 3, 5, 97, 7919, 2 ** 61 - 1, 2 ** 127 - 1]
    composites = [0, 1, 4, 561, 1105, 7917, (2 ** 61 - 1) * (2 ** 31 - 1)]  # 561, 1105: Carmichael
    assert all(rsa.is_probable_prime(p) for p in primes)
    assert not any(rsa.is_probable_prime(c) for c in composites)


def test_generated_key_is_consistent(keypair) -> None:
    private, public = keypair
    assert public.bits == 1024 and public.e == 65537
    assert private.p * private.q == private.n
    assert (private.e * private.d) % ((private.p - 1) * (private.q - 1)) == 1


def test_encrypt_decrypt_roundtrip_and_crt_equivalence(keypair) -> None:
    private, public = keypair
    c = rsa.encrypt_bytes(b"session key 1234", public)
    assert rsa.decrypt_bytes(c, private) == b"session key 1234"
    assert rsa.decrypt_int(c, private) == rsa.decrypt_int_crt(c, private)


def test_sign_and_verify(keypair) -> None:
    private, public = keypair
    s = rsa.sign(b"pay bob 10", private)
    assert rsa.verify(b"pay bob 10", s, public)
    assert not rsa.verify(b"pay bob 1000", s, public)
    assert not rsa.verify(b"pay bob 10", s ^ 1, public)


def test_textbook_rsa_is_malleable(keypair) -> None:
    """Why the real suite uses OAEP: E(m) * 2^e decrypts to 2m without knowing m."""
    private, public = keypair
    m = 424242
    c = rsa.encrypt_int(m, public)
    forged = (c * rsa.mod_pow(2, public.e, public.n)) % public.n
    assert rsa.decrypt_int_crt(forged, private) == 2 * m


def test_interoperates_with_library_keys() -> None:
    lib = RSA.generate(1024)
    key = rsa.PrivateKey(lib.n, lib.e, lib.d, lib.p, lib.q)
    m = 0xC0FFEE
    assert rsa.encrypt_int(m, key.public_key) == pow(m, lib.e, lib.n)
    assert rsa.decrypt_int_crt(rsa.encrypt_int(m, key.public_key), key) == m


def test_input_validation(keypair) -> None:
    private, public = keypair
    with pytest.raises(ValueError):
        rsa.encrypt_int(public.n, public)
    with pytest.raises(ValueError):
        rsa.generate_keypair(256)
    assert "bits" in repr(private) and str(private.d) not in repr(private)
