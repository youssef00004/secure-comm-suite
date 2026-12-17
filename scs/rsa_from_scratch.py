"""Educational RSA written from scratch: prime generation, key generation, textbook encryption and signing.

!!! EDUCATIONAL ONLY: NOT USED FOR REAL TRAFFIC !!!
This is *textbook* RSA with no padding. It is deterministic and malleable (see
``scripts/attacks_demo.py``), and the pure-Python arithmetic is not constant time. All real RSA in
SCS goes through ``public_key.py`` (RSA-2048 with OAEP and PSS padding). The test suite checks
this implementation against the classic worked example and against the library's keys.

RSA in one paragraph
    Pick two large random primes p and q and compute n = p*q and phi(n) = (p-1)(q-1). Choose the
    public exponent e = 65537 with gcd(e, phi) = 1, and compute the private exponent
    d = e^-1 mod phi with the extended Euclidean algorithm. Encryption is c = m^e mod n and
    decryption is m = c^d mod n. This works because m^(ed) = m (mod n) by Euler's theorem. Security
    rests on factoring: knowing n alone, computing phi(n) (and therefore d) is believed to be
    infeasible for 2048-bit n. Signing is the reverse: s = H(m)^d mod n, verified by s^e = H(m).

Building blocks implemented here
    * Square-and-multiply modular exponentiation (``mod_pow``)
    * Extended Euclid and modular inverse (``egcd``, ``mod_inverse``)
    * Miller-Rabin probabilistic primality test (``is_probable_prime``)
    * Chinese Remainder Theorem decryption, about 3-4x faster than plain c^d mod n
"""
from __future__ import annotations

import secrets
from dataclasses import dataclass

from . import sha256_from_scratch as sha

PUBLIC_EXPONENT = 65537
MILLER_RABIN_ROUNDS = 40  # error probability <= 4^-40 per composite
_SMALL_PRIMES = [p for p in range(3, 1000, 2) if all(p % q for q in range(3, int(p ** 0.5) + 1, 2))]


# ----------------------------------------------------------------------------- number theory
def mod_pow(base: int, exponent: int, modulus: int) -> int:
    """Compute base^exponent mod modulus by left-to-right square-and-multiply.

    Scans the exponent bits from the most significant: square for every bit, multiply by the base
    when the bit is 1. This needs about log2(exponent) steps instead of exponent multiplications.
    (Python's built-in ``pow(b, e, m)`` does the same thing in C; this version shows the algorithm.)
    """
    if modulus == 1:
        return 0
    result = 1
    base %= modulus
    for bit in bin(exponent)[2:]:
        result = (result * result) % modulus
        if bit == "1":
            result = (result * base) % modulus
    return result


def egcd(a: int, b: int) -> tuple[int, int, int]:
    """Extended Euclid: return (g, x, y) with a*x + b*y = g = gcd(a, b). Iterative, no recursion limit."""
    old_r, r = a, b
    old_x, x = 1, 0
    old_y, y = 0, 1
    while r:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_x, x = x, old_x - q * x
        old_y, y = y, old_y - q * y
    return old_r, old_x, old_y


def mod_inverse(a: int, m: int) -> int:
    """Return a^-1 mod m; raise ``ValueError`` if gcd(a, m) != 1."""
    g, x, _ = egcd(a % m, m)
    if g != 1:
        raise ValueError("no modular inverse: numbers are not coprime")
    return x % m


def is_probable_prime(n: int, rounds: int = MILLER_RABIN_ROUNDS) -> bool:
    """Miller-Rabin test. Write n-1 = 2^s * d with d odd; a random base a is a witness of
    compositeness unless a^d = 1 or a^(2^r * d) = -1 (mod n) for some r < s."""
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False
    for p in _SMALL_PRIMES:  # cheap trial division removes most candidates
        if n == p:
            return True
        if n % p == 0:
            return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2  # random base in [2, n-2]
        x = mod_pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False  # a is a witness: n is certainly composite
    return True


def generate_prime(bits: int) -> int:
    """Return a random probable prime of exactly ``bits`` bits (top two bits set so p*q has 2*bits bits)."""
    if bits < 16:
        raise ValueError("prime size too small")
    while True:
        candidate = secrets.randbits(bits) | (0b11 << (bits - 2)) | 1
        if is_probable_prime(candidate):
            return candidate


# ----------------------------------------------------------------------------- keys
@dataclass(frozen=True)
class PublicKey:
    n: int
    e: int

    @property
    def bits(self) -> int:
        return self.n.bit_length()


@dataclass(frozen=True)
class PrivateKey:
    n: int
    e: int
    d: int
    p: int
    q: int

    @property
    def public_key(self) -> PublicKey:
        return PublicKey(self.n, self.e)

    def __repr__(self) -> str:  # never print key material
        return f"PrivateKey({self.n.bit_length()} bits)"


def key_from_primes(p: int, q: int, e: int = PUBLIC_EXPONENT) -> PrivateKey:
    """Build a key pair from two primes (used by keygen and by the worked-example test)."""
    if p == q:
        raise ValueError("p and q must be different")
    phi = (p - 1) * (q - 1)
    d = mod_inverse(e, phi)  # raises if gcd(e, phi) != 1
    return PrivateKey(p * q, e, d, p, q)


def generate_keypair(bits: int = 2048) -> tuple[PrivateKey, PublicKey]:
    """Generate an RSA key pair with an n of ``bits`` bits (default 2048; tests use 1024 for speed)."""
    if bits < 512 or bits % 2:
        raise ValueError("use an even key size of at least 512 bits")
    while True:
        p, q = generate_prime(bits // 2), generate_prime(bits // 2)
        if p == q:
            continue
        try:
            private = key_from_primes(p, q)
        except ValueError:  # gcd(e, phi) != 1: pick new primes
            continue
        if private.n.bit_length() == bits:
            return private, private.public_key


# ----------------------------------------------------------------------------- textbook operations
def encrypt_int(m: int, public: PublicKey) -> int:
    """Textbook encryption c = m^e mod n."""
    if not 0 <= m < public.n:
        raise ValueError("message representative out of range")
    return mod_pow(m, public.e, public.n)


def decrypt_int(c: int, private: PrivateKey) -> int:
    """Textbook decryption m = c^d mod n (slow path, shown for comparison with CRT)."""
    if not 0 <= c < private.n:
        raise ValueError("ciphertext representative out of range")
    return mod_pow(c, private.d, private.n)


def decrypt_int_crt(c: int, private: PrivateKey) -> int:
    """Decrypt with the Chinese Remainder Theorem: two half-size exponentiations, then Garner's recombination."""
    if not 0 <= c < private.n:
        raise ValueError("ciphertext representative out of range")
    p, q = private.p, private.q
    m1 = mod_pow(c, private.d % (p - 1), p)
    m2 = mod_pow(c, private.d % (q - 1), q)
    h = (mod_inverse(q, p) * (m1 - m2)) % p
    return m2 + h * q


def encrypt_bytes(message: bytes, public: PublicKey) -> int:
    """Encrypt a short byte string (must be shorter than the modulus). Textbook: deterministic, malleable."""
    m = int.from_bytes(b"\x01" + message, "big")  # leading 0x01 keeps leading zero bytes
    return encrypt_int(m, public)


def decrypt_bytes(c: int, private: PrivateKey) -> bytes:
    m = decrypt_int_crt(c, private)
    raw = m.to_bytes((m.bit_length() + 7) // 8, "big")
    if not raw or raw[0] != 1:
        raise ValueError("decryption failed")
    return raw[1:]


def sign(message: bytes, private: PrivateKey) -> int:
    """Hash-then-sign: s = SHA-256(message)^d mod n, hash computed with the from-scratch SHA-256."""
    h = int.from_bytes(sha.sha256(message), "big")
    return decrypt_int_crt(h, private)


def verify(message: bytes, signature: int, public: PublicKey) -> bool:
    """Return True iff signature^e mod n equals SHA-256(message)."""
    if not 0 <= signature < public.n:
        return False
    return encrypt_int(signature, public) == int.from_bytes(sha.sha256(message), "big")
