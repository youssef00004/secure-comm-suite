"""Timing table: AES-256-GCM vs RSA-2048-OAEP vs SHA-256 (and hybrid RSA+AES) on 1 KB / 1 MB / 10 MB.

    python scripts/benchmark.py

RSA-OAEP can encrypt at most 190 bytes per operation with a 2048-bit key and SHA-256, so "RSA-OAEP
only" encrypts the data in 190-byte chunks: this is exactly why real systems use hybrid encryption
(RSA wraps one AES key, AES encrypts the data). Results are the best of N runs, in milliseconds.
"""
from __future__ import annotations

import os
import platform
import sys
import time
from pathlib import Path
from typing import Callable

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scs import block_cipher, hashing, public_key as pk  # noqa: E402

SIZES = [("1 KB", 1024), ("1 MB", 1024 ** 2), ("10 MB", 10 * 1024 ** 2)]
OAEP_CHUNK = 190  # 256 - 2*32 - 2 bytes for RSA-2048 with SHA-256


def best_ms(fn: Callable[[], object], runs: int) -> float:
    best = float("inf")
    for _ in range(runs):
        t = time.perf_counter()
        fn()
        best = min(best, time.perf_counter() - t)
    return best * 1000


def main() -> None:
    key = block_cipher.generate_key()
    priv, pub = pk.generate_keypair()
    rows = []
    for label, size in SIZES:
        data = os.urandom(size)
        runs = 5 if size <= 1024 ** 2 else 3
        aes = best_ms(lambda: block_cipher.encrypt(data, key), runs)
        sha = best_ms(lambda: hashing.sha256_bytes(data), runs)
        hyb = best_ms(lambda: pk.hybrid_encrypt(data, pub), runs)
        chunks = [data[i:i + OAEP_CHUNK] for i in range(0, size, OAEP_CHUNK)]
        rsa = best_ms(lambda: [pk.wrap_key(c, pub) for c in chunks], 1 if size > 1024 else runs)
        rows.append((label, aes, rsa, sha, hyb, len(chunks)))

    sign = best_ms(lambda: pk.sign(b"x" * 1024, priv), 5)
    unwrap_blob = pk.wrap_key(key, pub)
    unwrap = best_ms(lambda: pk.unwrap_key(unwrap_blob, priv), 5)
    keygen = best_ms(lambda: pk.generate_keypair(), 3)

    print(f"Machine: {platform.processor() or platform.machine()} | {platform.system()} {platform.release()} | "
          f"Python {platform.python_version()}")
    print()
    print("| Data size | AES-256-GCM encrypt | RSA-2048-OAEP encrypt (190-byte chunks) | SHA-256 | "
          "Hybrid RSA+AES encrypt |")
    print("|---|---|---|---|---|")
    for label, aes, rsa, sha, hyb, n in rows:
        print(f"| {label} | {aes:.3f} ms | {rsa:.1f} ms ({n} RSA ops) | {sha:.3f} ms | {hyb:.3f} ms |")
    print()
    print("| Single RSA-2048 operation | Time |")
    print("|---|---|")
    print(f"| OAEP unwrap (private key) | {unwrap:.2f} ms |")
    print(f"| PSS sign 1 KB (private key) | {sign:.2f} ms |")
    print(f"| Key pair generation | {keygen:.0f} ms |")


if __name__ == "__main__":
    main()
