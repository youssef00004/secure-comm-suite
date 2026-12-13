"""Public key module: RSA-2048 key generation, OAEP key wrapping, PSS signatures, hybrid encryption.

Role in the suite
    Symmetric AES is fast but both sides need the same key. RSA solves the *key distribution*
    problem: anyone can encrypt ("wrap") a fresh AES key with a recipient's public key, and only the
    recipient's private key can unwrap it. RSA is also used in reverse for *digital signatures*:
    only the private-key holder can sign, everybody can verify with the public key, which
    authenticates the origin of a message and protects its integrity.

Padding choices
    * **OAEP with SHA-256** for encryption. Textbook RSA is deterministic and malleable, and the old
      PKCS#1 v1.5 encryption padding is vulnerable to Bleichenbacher's padding-oracle attack. OAEP is
      randomised and provably secure (IND-CCA2) in the random-oracle model.
    * **PSS with SHA-256** for signatures — randomised, with a tight security proof; the modern
      recommendation over PKCS#1 v1.5 signatures.

Hybrid encryption = RSA-OAEP(public key, random AES-256 key) + AES-256-GCM(data). RSA can only
encrypt ~190 bytes with a 2048-bit key and is slow, so it only ever protects the short AES key.

Crypto isolation rule: this is one of the three modules allowed to import pycryptodome, and RSA keys
leave it only wrapped in :class:`RSAPublicKey` / :class:`RSAPrivateKey`.
"""
from __future__ import annotations

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pss

from . import block_cipher, hashing
from .exceptions import AuthenticationError, IntegrityError

DEFAULT_BITS = 2048


class RSAPublicKey:
    """An RSA public key. Opaque outside this module; serialise with :meth:`to_pem`."""

    def __init__(self, _key: RSA.RsaKey) -> None:
        if _key.has_private():
            _key = _key.publickey()
        if _key.size_in_bits() < DEFAULT_BITS:
            raise ValueError("RSA keys shorter than 2048 bits are not allowed")
        self._key = _key

    @property
    def bits(self) -> int:
        return self._key.size_in_bits()

    def to_pem(self) -> bytes:
        """Return the SubjectPublicKeyInfo PEM encoding."""
        return self._key.export_key(format="PEM")

    def to_der(self) -> bytes:
        return self._key.export_key(format="DER")

    @classmethod
    def from_pem(cls, pem: bytes | str) -> "RSAPublicKey":
        """Parse a public key PEM; raise ``ValueError`` if it is not a valid RSA public key.

        A PEM that contains a *private* key is refused rather than silently reduced to its public
        half: accepting it would let a buggy client upload its private key to the server directory.
        """
        key = RSA.import_key(pem)
        if key.has_private():
            raise ValueError("expected a public key but got a private key")
        return cls(key)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, RSAPublicKey) and self.to_der() == other.to_der()

    def __hash__(self) -> int:
        return hash(self.to_der())

    def __repr__(self) -> str:
        return f"RSAPublicKey({self.bits} bits, {fingerprint(self)})"


class RSAPrivateKey:
    """An RSA private key. Never serialised without a password."""

    def __init__(self, _key: RSA.RsaKey) -> None:
        if not _key.has_private():
            raise ValueError("not a private key")
        if _key.size_in_bits() < DEFAULT_BITS:
            raise ValueError("RSA keys shorter than 2048 bits are not allowed")
        self._key = _key

    def public_key(self) -> RSAPublicKey:
        return RSAPublicKey(self._key.publickey())

    def to_pem(self, password: str) -> bytes:
        """Return an encrypted PKCS#8 PEM.

        The password is stretched with scrypt and the key encrypted with AES-256-CBC
        (pycryptodome's ``scryptAndAES256-CBC`` protection), so a stolen key file is useless without
        the password and resistant to brute force.
        """
        if not password:
            raise ValueError("a password is required to export a private key")
        return self._key.export_key(format="PEM", passphrase=password, pkcs=8,
                                    protection="scryptAndAES256-CBC")

    @classmethod
    def from_pem(cls, pem: bytes | str, password: str) -> "RSAPrivateKey":
        """Decrypt and parse a private key PEM; raise :class:`AuthenticationError` on a wrong password."""
        try:
            key = RSA.import_key(pem, passphrase=password)
        except (ValueError, IndexError, TypeError) as exc:
            raise AuthenticationError("cannot unlock private key: wrong password or corrupt file") from exc
        return cls(key)

    def __repr__(self) -> str:  # never print key material
        return f"RSAPrivateKey({self._key.size_in_bits()} bits)"


def generate_keypair(bits: int = DEFAULT_BITS) -> tuple[RSAPrivateKey, RSAPublicKey]:
    """Generate a fresh RSA key pair (default 2048 bits, public exponent 65537)."""
    if bits < 2048:
        raise ValueError("RSA keys shorter than 2048 bits are not allowed")
    key = RSA.generate(bits)
    private = RSAPrivateKey(key)
    return private, private.public_key()


def wrap_key(aes_key: bytes, public_key: RSAPublicKey) -> bytes:
    """Encrypt a symmetric key for ``public_key`` with RSA-OAEP (SHA-256)."""
    return PKCS1_OAEP.new(public_key._key, hashAlgo=SHA256).encrypt(aes_key)


def unwrap_key(wrapped: bytes, private_key: RSAPrivateKey) -> bytes:
    """Recover a key wrapped by :func:`wrap_key`; raise :class:`IntegrityError` if it does not decrypt."""
    try:
        return PKCS1_OAEP.new(private_key._key, hashAlgo=SHA256).decrypt(wrapped)
    except (ValueError, TypeError) as exc:
        raise IntegrityError("RSA-OAEP unwrap failed: wrong private key or modified data") from exc


def sign(data: bytes, private_key: RSAPrivateKey) -> bytes:
    """Return an RSA-PSS (SHA-256) signature over ``data``."""
    return pss.new(private_key._key).sign(SHA256.new(data))


def verify(data: bytes, signature: bytes, public_key: RSAPublicKey) -> bool:
    """Return ``True`` iff ``signature`` is a valid RSA-PSS (SHA-256) signature of ``data``."""
    try:
        pss.new(public_key._key).verify(SHA256.new(data), signature)
        return True
    except (ValueError, TypeError):
        return False


def hybrid_encrypt(plaintext: bytes, public_key: RSAPublicKey, aad: bytes = b"") -> dict[str, bytes]:
    """Encrypt data of any size for ``public_key``: fresh AES-256-GCM key wrapped with RSA-OAEP.

    Returns ``{"wrapped_key", "nonce", "ciphertext", "tag"}``.
    """
    aes_key = block_cipher.generate_key(256)
    blob = block_cipher.encrypt(plaintext, aes_key, aad=aad)
    return {"wrapped_key": wrap_key(aes_key, public_key), **blob}


def hybrid_decrypt(blob: dict[str, bytes], private_key: RSAPrivateKey, aad: bytes = b"") -> bytes:
    """Reverse :func:`hybrid_encrypt`; raise :class:`IntegrityError` on any failure."""
    aes_key = unwrap_key(blob["wrapped_key"], private_key)
    return block_cipher.decrypt(blob, aes_key, aad=aad)


def fingerprint(public_key: RSAPublicKey) -> str:
    """Return the key's fingerprint: SHA-256 of its DER encoding, first 16 bytes as ``AB:CD:...``.

    Humans compare fingerprints (e.g. read aloud over the phone) to check they hold the right key.
    """
    digest = hashing.sha256_bytes(public_key.to_der())[:32].upper()
    return ":".join(digest[i:i + 2] for i in range(0, 32, 2))
