"""Key management module: KeyStore with password-protected private keys, fingerprints, rotation, TOFU trust.

What this module guarantees
    * **Generation** — RSA-2048 key pairs from the OS CSPRNG (via ``public_key.generate_keypair``).
    * **Storage** — the private key is written only as encrypted PKCS#8 (scrypt-derived key +
      AES-256-CBC). An attacker with the file must recover the password or otherwise obtain the key.
    * **Distribution** — only the public key leaves the machine (uploaded to the server directory).
      Contacts' keys are checked with *trust on first use* (TOFU): the first fingerprint seen for a
      user is remembered in ``trusted_keys.json``; if the server later hands out a different key for
      that user (a compromised or malicious server swapping keys), we refuse it until the user
      re-trusts it explicitly after checking the fingerprint out of band.
    * **Rotation** — an encrypted journal stages the new pair before publication; the old files are archived with a
      timestamp as ``*.revoked.pem`` (used automatically to recover old messages and vault files).
    * **Session keys** are never stored: every message and file gets a fresh AES-256 key that only
      exists wrapped with RSA (see ``protocol.build_envelope`` and ``vault``).

This module does no cryptography itself (crypto isolation rule): it only calls ``public_key``.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path

from . import public_key as pk
from .exceptions import AuthenticationError, ProtocolError, UntrustedKeyError

PRIVATE_FILE = "private.pem"
PUBLIC_FILE = "public.pem"
TRUST_FILE = "trusted_keys.json"


def _atomic_write(path: Path, data: bytes) -> None:
    """Write via a temporary file + ``os.replace`` so a crash never leaves a half-written key file."""
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


class KeyStore:
    """Per-user key directory ``<base_dir>/<username>/``."""

    def __init__(self, base_dir: str | Path, username: str) -> None:
        self.username = username
        self.base_dir = Path(base_dir)
        self.dir = self.base_dir / username
        self.private_path = self.dir / PRIVATE_FILE
        self.public_path = self.dir / PUBLIC_FILE
        self.trust_path = self.dir / TRUST_FILE
        self.pending_path = self.dir / "pending_rotation.json"

    # ------------------------------------------------------------------ own keys
    def exists(self) -> bool:
        return self.private_path.exists() and self.public_path.exists()

    def create(self, password: str, bits: int = pk.DEFAULT_BITS) -> str:
        """Generate and store a new key pair protected by ``password``; return its fingerprint.

        Refuses to overwrite an existing key pair (use :meth:`rotate`).
        """
        if self.exists():
            raise FileExistsError(f"a key pair already exists for {self.username}; use rotate()")
        self._write_pair(password, bits)
        return self.fingerprint()

    def _write_pair(self, password: str, bits: int) -> None:
        private, public = pk.generate_keypair(bits)
        self.dir.mkdir(parents=True, exist_ok=True)
        _atomic_write(self.private_path, private.to_pem(password))
        _atomic_write(self.public_path, public.to_pem())

    def remove_new_pair(self) -> None:
        """Only for keys newly created during a definitively rejected registration."""
        self.private_path.unlink(missing_ok=True)
        self.public_path.unlink(missing_ok=True)

    def load_private(self, password: str) -> pk.RSAPrivateKey:
        """Decrypt the private key; raise :class:`AuthenticationError` on a wrong password."""
        return pk.RSAPrivateKey.from_pem(self.private_path.read_bytes(), password)

    def public_key(self) -> pk.RSAPublicKey:
        return pk.RSAPublicKey.from_pem(self.public_path.read_bytes())

    def public_pem(self) -> str:
        return self.public_path.read_text(encoding="ascii")

    def fingerprint(self) -> str:
        return pk.fingerprint(self.public_key())

    def stage_rotation(self, password: str, bits: int = pk.DEFAULT_BITS) -> dict[str, str]:
        """Save an encrypted recovery journal without changing the active pair."""
        if self.pending_path.exists():
            raise ProtocolError("pending key rotation; log in again to reconcile it")
        old = self.load_private(password)
        if old.public_key() != self.public_key():