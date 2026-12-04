"""Block cipher module: AES-256-GCM for bytes and files, plus the fixed ``EncryptionWorker`` thread.

Why AES-GCM?
    AES is a 128-bit block cipher; on its own it only maps one 16-byte block to another. A *mode of
    operation* turns it into a cipher for messages of any length. GCM (Galois/Counter Mode) runs AES
    in counter mode for confidentiality and computes a GHASH authentication tag over the ciphertext and
    any associated data (AAD). It is an AEAD scheme: decryption either returns the exact original
    plaintext or fails — a single flipped bit anywhere is detected. GCM is the mode used by TLS 1.3.

Why a new random nonce every call?
    GCM's security collapses if the same (key, nonce) pair is used twice: the two keystreams are equal
    (XOR of the ciphertexts = XOR of the plaintexts) and the authentication key can be recovered,
    allowing forgeries. We draw a fresh 96-bit nonce from the OS CSPRNG for every encryption; with
    random 96-bit nonces the collision probability stays negligible far beyond our message volumes.

This is one of the three modules allowed to import pycryptodome (crypto isolation rule).
"""
from __future__ import annotations

import queue
import threading
from pathlib import Path
from typing import Any, NamedTuple

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

from .exceptions import IntegrityError

NONCE_SIZE = 12  # 96-bit nonce: the size GCM is designed for (no extra GHASH step)
TAG_SIZE = 16  # full 128-bit tag
FILE_MAGIC = b"SCS1"
VALID_KEY_BITS = (128, 192, 256)


def generate_key(bits: int = 256) -> bytes:
    """Return a fresh random AES key of ``bits`` bits (128/192/256) from the OS CSPRNG."""
    if bits not in VALID_KEY_BITS:
        raise ValueError(f"AES key size must be one of {VALID_KEY_BITS} bits")
    return get_random_bytes(bits // 8)


def _check_key(key: bytes) -> None:
    if not isinstance(key, (bytes, bytearray)) or len(key) * 8 not in VALID_KEY_BITS:
        raise ValueError("AES key must be 16, 24 or 32 bytes")


def encrypt(plaintext: bytes, key: bytes, aad: bytes = b"") -> dict[str, bytes]:
    """Encrypt ``plaintext`` with AES-GCM and return ``{"nonce", "ciphertext", "tag"}``.

    ``aad`` (associated data) is authenticated but not encrypted: the receiver must supply the same
    value, which binds the ciphertext to its context (e.g. sender/recipient, frame number).
    A new cipher object and a new random nonce are created on every call.
    """
    _check_key(key)
    if not isinstance(plaintext, (bytes, bytearray)):
        raise TypeError("plaintext must be bytes")
    nonce = get_random_bytes(NONCE_SIZE)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=TAG_SIZE)
    cipher.update(aad)
    ciphertext, tag = cipher.encrypt_and_digest(bytes(plaintext))
    return {"nonce": nonce, "ciphertext": ciphertext, "tag": tag}


def decrypt(blob: dict[str, bytes], key: bytes, aad: bytes = b"") -> bytes:
    """Decrypt a blob produced by :func:`encrypt`; raise :class:`IntegrityError` if anything was altered.

    ``decrypt_and_verify`` checks the tag *before* returning any plaintext, so modified data is never
    released to the caller. A wrong key, nonce, tag, ciphertext or AAD all fail the same way.
    """
    _check_key(key)
    try:
        cipher = AES.new(key, AES.MODE_GCM, nonce=blob["nonce"], mac_len=TAG_SIZE)
        cipher.update(aad)
        return cipher.decrypt_and_verify(blob["ciphertext"], blob["tag"])
    except (ValueError, KeyError, TypeError) as exc:
        raise IntegrityError("AES-GCM authentication failed: data was modified or the key is wrong") from exc


def encrypt_file(path: str | Path, key: bytes, out_path: str | Path | None = None) -> Path:
    """Encrypt a file into the ``SCS1`` format: magic(4) | nonce(12) | tag(16) | ciphertext.

    The magic bytes are used as AAD so that the header itself is authenticated. Returns the output
    path (default: ``<path>.scs``).
    """
    src = Path(path)
    dst = Path(out_path) if out_path else src.with_name(src.name + ".scs")
    blob = encrypt(src.read_bytes(), key, aad=FILE_MAGIC)
    dst.write_bytes(FILE_MAGIC + blob["nonce"] + blob["tag"] + blob["ciphertext"])
    return dst


def decrypt_file(path: str | Path, key: bytes, out_path: str | Path | None = None,
                 overwrite: bool = False) -> Path:
    """Decrypt an ``SCS1`` file; raise :class:`IntegrityError` on a bad header or failed tag check.

    Returns the output path (default: input path without ``.scs``, or with ``.dec`` appended).
    An existing output file is never replaced unless ``overwrite=True`` (``FileExistsError``).
    """
    src = Path(path)
    raw = src.read_bytes()
    header = len(FILE_MAGIC) + NONCE_SIZE + TAG_SIZE
    if len(raw) < header or raw[:4] != FILE_MAGIC:
        raise IntegrityError(f"{src.name} is not an SCS1 encrypted file")
    nonce = raw[4:4 + NONCE_SIZE]
    tag = raw[4 + NONCE_SIZE:header]
    plaintext = decrypt({"nonce": nonce, "tag": tag, "ciphertext": raw[header:]}, key, aad=FILE_MAGIC)
    if out_path:
        dst = Path(out_path)
    elif src.suffix == ".scs":
        dst = src.with_suffix("")
    else:
        dst = src.with_name(src.name + ".dec")
    if dst.exists() and not overwrite:
        raise FileExistsError(f"{dst} already exists; pass overwrite=True to replace it")
    dst.write_bytes(plaintext)
    return dst


class WorkResult(NamedTuple):
    """One output of :class:`EncryptionWorker`: everything the consumer needs to decrypt the item.

    ``error`` is ``None`` on success; on failure the crypto fields are empty and ``error`` holds a
    short description, so one bad item never kills the worker or blocks the consumer.
    """

    item_id: Any
    nonce: bytes
    ciphertext: bytes
    tag: bytes
    error: str | None = None


class EncryptionWorker(threading.Thread):
    """Thread that encrypts items from ``in_queue`` and puts :class:`WorkResult` on ``out_queue``.

    This is the component from the provided skeleton, kept with the same name and queue-based design
    but with its bugs fixed (see ``docs/reviews/skeleton-review.md``):

    1. a **new cipher object and nonce per item** (the skeleton reused one EAX object → nonce reuse,
       and pycryptodome refuses a second ``encrypt_and_digest`` anyway);
    2. the **nonce is output** together with ciphertext and tag;
    3. the **key is supplied by the caller** (``key`` argument, or per item) instead of being a
       random value private to the thread, so the consumer can decrypt;
    4. ``queue`` is imported and **every item is wrapped in try/except**, producing an error result;
    5. **GCM instead of EAX**, consistent with the rest of the suite.

    Input items are tuples ``(item_id, plaintext)``, ``(item_id, plaintext, key)`` or
    ``(item_id, plaintext, key, aad)``; a per-item key overrides the worker's default key.
    Put ``None`` on the input queue once per worker to stop it.

    Usage::

        plaintext_queue: queue.Queue = queue.Queue()
        ciphertext_queue: queue.Queue = queue.Queue()
        worker = EncryptionWorker(plaintext_queue, ciphertext_queue, key=generate_key())
        worker.start()
        plaintext_queue.put(("msg-1", b"hello"))
        plaintext_queue.put(None)
        worker.join()
        result = ciphertext_queue.get()   # WorkResult(item_id, nonce, ciphertext, tag, error)
    """

    def __init__(self, plaintext_queue: queue.Queue, ciphertext_queue: queue.Queue,
                 key: bytes | None = None) -> None:
        super().__init__(daemon=True)
        if key is not None:
            _check_key(key)
        self.plaintext_queue = plaintext_queue
        self.ciphertext_queue = ciphertext_queue
        self.key = key

    def run(self) -> None:
        while True:
            item = self.plaintext_queue.get()
            if item is None:
                break
            item_id: Any = None
            try:
                item_id = item[0]
                plaintext = item[1]
                key = item[2] if len(item) > 2 and item[2] is not None else self.key
                aad = item[3] if len(item) > 3 else b""
                if key is None:
                    raise ValueError("no key supplied for this item")
                blob = encrypt(plaintext, key, aad=aad)  # fresh cipher object + fresh nonce
                self.ciphertext_queue.put(
                    WorkResult(item_id, blob["nonce"], blob["ciphertext"], blob["tag"]))
            except Exception as exc:  # noqa: BLE001 - report every failure to the consumer
                self.ciphertext_queue.put(
                    WorkResult(item_id, b"", b"", b"", f"{type(exc).__name__}: {exc}"))
