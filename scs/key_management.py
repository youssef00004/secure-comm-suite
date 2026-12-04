"""Key management module: KeyStore with password-protected private keys, fingerprints, rotation, TOFU trust.

What this module guarantees
    * **Generation** — RSA-2048 key pairs from the OS CSPRNG (via ``public_key.generate_keypair``).
    * **Storage** — the private key is written only as encrypted PKCS#8 (scrypt-derived key +
      AES-256-CBC). A stolen laptop or backup does not reveal it without the password.
    * **Distribution** — only the public key leaves the machine (uploaded to the server directory).
      Contacts' keys are checked with *trust on first use* (TOFU): the first fingerprint seen for a
      user is remembered in ``trusted_keys.json``; if the server later hands out a different key for
      that user (a compromised or malicious server swapping keys), we refuse it until the user
      re-trusts it explicitly after checking the fingerprint out of band.
    * **Rotation** — a new key pair replaces the old one; the old files are archived with a
      timestamp as ``*.revoked.pem`` (kept so old vault files can still be recovered manually).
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
from .exceptions import UntrustedKeyError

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

    def load_private(self, password: str) -> pk.RSAPrivateKey:
        """Decrypt the private key; raise :class:`AuthenticationError` on a wrong password."""
        return pk.RSAPrivateKey.from_pem(self.private_path.read_bytes(), password)

    def public_key(self) -> pk.RSAPublicKey:
        return pk.RSAPublicKey.from_pem(self.public_path.read_bytes())

    def public_pem(self) -> str:
        return self.public_path.read_text(encoding="ascii")

    def fingerprint(self) -> str:
        return pk.fingerprint(self.public_key())

    def rotate(self, password: str, bits: int = pk.DEFAULT_BITS) -> str:
        """Replace the key pair after checking ``password``; archive the old files; return the new fingerprint.

        The old files are renamed ``private.<UTC timestamp>.revoked.pem`` / ``public.<...>.revoked.pem``.
        """
        self.load_private(password)  # proves the caller knows the password before anything changes
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        old_private = self.dir / f"private.{stamp}.revoked.pem"
        old_public = self.dir / f"public.{stamp}.revoked.pem"
        os.replace(self.private_path, old_private)
        os.replace(self.public_path, old_public)
        try:
            self._write_pair(password, bits)
        except BaseException:
            # never leave the user without a key: put the old pair back
            os.replace(old_private, self.private_path)
            os.replace(old_public, self.public_path)
            raise
        return self.fingerprint()

    def revoked_keys(self) -> list[Path]:
        return sorted(self.dir.glob("*.revoked.pem"))

    # ------------------------------------------------------------------ TOFU trust store
    def _load_trust(self) -> dict[str, str]:
        if not self.trust_path.exists():
            return {}
        return json.loads(self.trust_path.read_text(encoding="utf-8"))

    def _save_trust(self, trust: dict[str, str]) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        _atomic_write(self.trust_path, json.dumps(trust, indent=2, sort_keys=True).encode())

    def trusted_keys(self) -> dict[str, str]:
        """Return ``{username: fingerprint}`` of all trusted contacts."""
        return self._load_trust()

    def trusted_fingerprint(self, username: str) -> str | None:
        return self._load_trust().get(username)

    def check_trust(self, username: str, public_key: pk.RSAPublicKey) -> str:
        """Apply trust on first use to a contact's key.

        Returns ``"new"`` if this is the first key seen for ``username`` (it is now trusted) or
        ``"trusted"`` if it matches. Raises :class:`UntrustedKeyError` if the fingerprint changed.
        """
        fp = pk.fingerprint(public_key)
        trust = self._load_trust()
        known = trust.get(username)
        if known is None:
            trust[username] = fp
            self._save_trust(trust)
            return "new"
        if known != fp:
            raise UntrustedKeyError(
                f"WARNING: the public key of '{username}' changed!\n"
                f"  trusted : {known}\n  received: {fp}\n"
                "Verify the new fingerprint with the contact before re-trusting it.")
        return "trusted"

    def retrust(self, username: str, public_key: pk.RSAPublicKey) -> str:
        """Explicitly trust a (new) key for ``username``; return its fingerprint."""
        trust = self._load_trust()
        trust[username] = pk.fingerprint(public_key)
        self._save_trust(trust)
        return trust[username]
