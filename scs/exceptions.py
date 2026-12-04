"""Exception hierarchy shared by all SCS modules.

Every security check raises its *own* exception type so that callers (and the CLI) can say exactly
which protection fired: a bad tag is not the same event as a bad signature or a replay.
"""
from __future__ import annotations


class SCSError(Exception):
    """Base class for every error raised by the suite."""


class IntegrityError(SCSError):
    """Ciphertext, tag, associated data or digest did not verify: the data was modified or the key is wrong."""


class SignatureError(IntegrityError):
    """An RSA-PSS signature did not verify against the sender's trusted public key."""


class AuthenticationError(SCSError):
    """Wrong credentials (password, private-key passphrase) or invalid/expired session token."""


class AccountLockedError(AuthenticationError):
    """Too many failed login attempts; the account is temporarily locked."""


class RegistrationError(SCSError):
    """Registration refused: invalid username, weak password or duplicate account."""


class ReplayError(SCSError):
    """A message or frame was seen before, arrived out of order, or is outside the freshness window."""


class KeyPinningError(SCSError):
    """The server presented a public key whose fingerprint differs from the pinned one (possible MITM)."""


class UntrustedKeyError(SCSError):
    """A contact's public key changed since it was first trusted (TOFU); the user must re-trust explicitly."""


class ProtocolError(SCSError):
    """Malformed frame, oversized frame, unexpected message type or a server-side error response."""
