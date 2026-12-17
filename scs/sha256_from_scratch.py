"""Educational SHA-256 written from scratch (FIPS 180-4).

!!! EDUCATIONAL ONLY: NOT USED FOR REAL TRAFFIC !!!
This file shows *how* SHA-256 works. It is pure Python and roughly 100x slower than the library.
Every real hash in SCS goes through ``hashing.py``. The test suite checks this implementation
against the NIST example vectors and against ``hashlib.sha256`` on random inputs.

SHA-256 in one paragraph
    The message is padded to a multiple of 512 bits: append a single 1 bit, then zeros, then the
    original length in bits as a 64-bit big-endian number. Each 512-bit block is expanded into a
    message schedule of 64 32-bit words. Eight working variables a..h, initialised from the current
    hash value, go through 64 rounds that mix in one schedule word and one round constant K[t]
    using the functions Ch, Maj, Σ0 and Σ1 (bitwise choose, majority and rotations). The result is
    added (mod 2^32) to the hash value. This is the Merkle-Damgard construction: the output of
    one block is the chaining input of the next, and the final 256-bit value is the digest.

Why it gives integrity
    Changing any input bit changes about half the output bits (avalanche effect). Finding two
    inputs with the same digest needs about 2^128 work (birthday bound), so a matching digest shows
    the data was not changed.
"""
from __future__ import annotations

MASK32 = 0xFFFFFFFF


def _first_primes(count: int) -> list[int]:
    primes: list[int] = []
    n = 2
    while len(primes) < count:
        if all(n % p for p in primes if p * p <= n):
            primes.append(n)
        n += 1
    return primes


def _frac_root_bits(p: int, root: int) -> int:
    """First 32 bits of the fractional part of p^(1/root), computed with exact integers.

    FIPS 180-4 defines K and H0 this way ("nothing up my sleeve" numbers), so we derive them rather
    than copy 72 magic constants.
    """
    scaled = p << (32 * root)  # p * 2^(32*root)
    lo, hi = 0, 1 << (32 + 8)
    while lo < hi:  # integer root: the largest x with x^root <= scaled
        mid = (lo + hi + 1) // 2
        if mid ** root <= scaled:
            lo = mid
        else:
            hi = mid - 1
    return lo & MASK32


_PRIMES = _first_primes(64)
K = [_frac_root_bits(p, 3) for p in _PRIMES]  # cube roots of the first 64 primes
H0 = [_frac_root_bits(p, 2) for p in _PRIMES[:8]]  # square roots of the first 8 primes


def _rotr(x: int, n: int) -> int:
    """Rotate a 32-bit word right by n bits."""
    return ((x >> n) | (x << (32 - n))) & MASK32


def _ch(x: int, y: int, z: int) -> int:
    """Choose: each bit of x selects the bit from y (if 1) or z (if 0)."""
    return (x & y) ^ (~x & z)


def _maj(x: int, y: int, z: int) -> int:
    """Majority: each output bit is the value held by at least two of x, y, z."""
    return (x & y) ^ (x & z) ^ (y & z)


def _big_sigma0(x: int) -> int:
    return _rotr(x, 2) ^ _rotr(x, 13) ^ _rotr(x, 22)


def _big_sigma1(x: int) -> int:
    return _rotr(x, 6) ^ _rotr(x, 11) ^ _rotr(x, 25)


def _small_sigma0(x: int) -> int:
    return _rotr(x, 7) ^ _rotr(x, 18) ^ (x >> 3)


def _small_sigma1(x: int) -> int:
    return _rotr(x, 17) ^ _rotr(x, 19) ^ (x >> 10)


def pad(message: bytes) -> bytes:
    """Apply SHA-256 padding: 0x80, zeros, then the 64-bit big-endian bit length (FIPS 180-4 §5.1.1)."""
    bit_len = (len(message) * 8) & ((1 << 64) - 1)
    padded = message + b"\x80"
    padded += b"\x00" * ((56 - len(padded) % 64) % 64)
    return padded + bit_len.to_bytes(8, "big")


def compress(state: list[int], block: bytes) -> list[int]:
    """Process one 64-byte block and return the new 8-word hash state (FIPS 180-4 §6.2.2)."""
    w = [int.from_bytes(block[4 * i:4 * i + 4], "big") for i in range(16)]
    for t in range(16, 64):  # message schedule
        w.append((_small_sigma1(w[t - 2]) + w[t - 7] + _small_sigma0(w[t - 15]) + w[t - 16]) & MASK32)

    a, b, c, d, e, f, g, h = state
    for t in range(64):
        t1 = (h + _big_sigma1(e) + _ch(e, f, g) + K[t] + w[t]) & MASK32
        t2 = (_big_sigma0(a) + _maj(a, b, c)) & MASK32
        h, g, f, e = g, f, e, (d + t1) & MASK32
        d, c, b, a = c, b, a, (t1 + t2) & MASK32
    return [(x + y) & MASK32 for x, y in zip(state, (a, b, c, d, e, f, g, h))]


class SHA256:
    """Incremental interface like ``hashlib``: ``h = SHA256(); h.update(b"..."); h.hexdigest()``."""

    digest_size = 32
    block_size = 64

    def __init__(self, data: bytes = b"") -> None:
        self._state = list(H0)
        self._buffer = b""
        self._length = 0
        self.update(data)

    def update(self, data: bytes) -> "SHA256":
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("data must be bytes")
        data = bytes(data)
        self._length += len(data)
        self._buffer += data
        full = len(self._buffer) - len(self._buffer) % 64
        for i in range(0, full, 64):
            self._state = compress(self._state, self._buffer[i:i + 64])
        self._buffer = self._buffer[full:]
        return self

    def digest(self) -> bytes:
        # Pad a copy so update() can still be called after digest(), like hashlib.
        tail = self._buffer + b"\x80"
        tail += b"\x00" * ((56 - len(tail) % 64) % 64)
        tail += ((self._length * 8) & ((1 << 64) - 1)).to_bytes(8, "big")
        state = list(self._state)
        for i in range(0, len(tail), 64):
            state = compress(state, tail[i:i + 64])
        return b"".join(x.to_bytes(4, "big") for x in state)

    def hexdigest(self) -> str:
        return self.digest().hex()


def sha256(data: bytes) -> bytes:
    """Return the 32-byte SHA-256 digest of ``data``."""
    return SHA256(data).digest()


def sha256_hex(data: bytes) -> str:
    """Return the SHA-256 digest of ``data`` as a lowercase hex string."""
    return SHA256(data).hexdigest()
