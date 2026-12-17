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
            raise AuthenticationError("local public/private keys do not match")
        new, public = pk.generate_keypair(bits)
        pending = {
            "stamp": datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ"),
            "old_private": self.private_path.read_text(encoding="ascii"),
            "old_public": self.public_pem(),
            "new_private": new.to_pem(password).decode("ascii"),
            "new_public": public.to_pem().decode("ascii"),
        }
        _atomic_write(self.pending_path, json.dumps(pending).encode())
        return pending

    def pending_rotation(self) -> dict[str, str] | None:
        if not self.pending_path.exists():
            return None
        return json.loads(self.pending_path.read_text(encoding="utf-8"))

    def finish_rotation(self, published_pem: str, password: str) -> str:
        """Reconcile with the server's actual public key; journal survives interrupted writes."""
        pending = self.pending_rotation()
        if pending is None:
            return self.fingerprint()
        published = pk.RSAPublicKey.from_pem(published_pem)
        old = pk.RSAPublicKey.from_pem(pending["old_public"])
        new = pk.RSAPublicKey.from_pem(pending["new_public"])
        if published not in (old, new):
            raise ProtocolError("server key matches neither pending key; manual recovery required")
        prefix = "new" if published == new else "old"
        private = pk.RSAPrivateKey.from_pem(pending[prefix + "_private"], password)
        if private.public_key() != published:
            raise AuthenticationError("rotation journal key mismatch")
        if published == new:
            stamp = pending["stamp"]
            for name in ("private", "public"):
                _atomic_write(self.dir / f"{name}.{stamp}.revoked.pem", pending["old_" + name].encode("ascii"))
        _atomic_write(self.private_path, pending[prefix + "_private"].encode("ascii"))
        _atomic_write(self.public_path, pending[prefix + "_public"].encode("ascii"))
        self.pending_path.unlink()
        return pk.fingerprint(published)

    def rotate(self, password: str, bits: int = pk.DEFAULT_BITS) -> str:
        """Local-only rotation (network clients use stage/finish with server reconciliation)."""
        pending = self.stage_rotation(password, bits)
        return self.finish_rotation(pending["new_public"], password)

    def load_archived_privates(self, password: str) -> list[pk.RSAPrivateKey]:
        keys = []
        for path in reversed(self.revoked_keys()):
            if path.name.startswith("private."):
                try:
                    keys.append(pk.RSAPrivateKey.from_pem(path.read_bytes(), password))
                except (AuthenticationError, ValueError):
                    continue
        return keys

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
