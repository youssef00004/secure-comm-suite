"""Hashing module: SHA-256, HMAC-SHA256 and an insecure MD5 helper kept for comparison only.

A cryptographic hash maps any input to a fixed-size digest such that (a) it is infeasible to find two
inputs with the same digest (collision resistance) and (b) any change to the input changes the digest
unpredictably. The suite uses SHA-256 to give every message and file a fingerprint that the receiver
recomputes: if the recomputed digest differs, the data was altered.

A plain hash only detects *accidental* or *unauthenticated* changes — an attacker who modifies the
data can simply recompute the hash. That is why digests in SCS are always carried inside an
authenticated container (AES-GCM ciphertext and an RSA-PSS signature), or keyed with HMAC.

This is one of the three modules allowed to import pycryptodome (crypto isolation rule).
"""
from __future__ import annotations

import hmac
from pathlib import Path

from Crypto.Hash import HMAC, MD5, SHA256

CHUNK_SIZE = 64 * 1024  # stream files in 64 KB chunks so memory use is constant for any file size


def sha256_bytes(data: bytes) -> str:
    """Return the SHA-256 digest of ``data`` as a lowercase hex string."""
    return SHA256.new(data).hexdigest()


def sha256_file(path: str | Path) -> str:
    """Return the SHA-256 hex digest of a file, read in 64 KB chunks (works for files larger than RAM)."""
    h = SHA256.new()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(CHUNK_SIZE), b""):
            h.update(chunk)
    return h.hexdigest()


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    """Return the HMAC-SHA256 tag of ``data`` under ``key`` (32 raw bytes).

    Unlike a bare hash, an HMAC can only be produced by someone who knows the key, so it authenticates
    the data as well as protecting its integrity.
    """
    return HMAC.new(key, data, digestmod=SHA256).digest()


def verify_hmac(key: bytes, data: bytes, tag: bytes) -> bool:
    """Check an HMAC-SHA256 tag in constant time.

    ``hmac.compare_digest`` takes the same time whatever the position of the first differing byte,
    so an attacker cannot learn the correct tag byte by byte from response timing.
    """
    return hmac.compare_digest(hmac_sha256(key, data), tag)


def digests_equal(a: str | bytes, b: str | bytes) -> bool:
    """Constant-time equality for two digests (hex strings or bytes)."""
    if isinstance(a, str):
        a = a.encode()
    if isinstance(b, str):
        b = b.encode()
    return hmac.compare_digest(a, b)


def md5_insecure(data: bytes) -> str:
    """Return the MD5 hex digest of ``data`` — INSECURE, for comparison/teaching only.

    MD5 is broken: practical collision attacks (Wang et al., 2004) produce two different inputs with
    the same digest in seconds, and chosen-prefix collisions were used to forge a CA certificate (2008)
    and by the Flame malware (2012). An attacker can therefore swap a document for another with the
    same MD5. SCS never uses MD5 for any security decision; it is only shown next to SHA-256 in the
    CLI/benchmark to illustrate the difference in digest size and speed.
    """
    return MD5.new(data).hexdigest()
