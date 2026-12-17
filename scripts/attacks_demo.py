"""Attack demonstration: runs thirteen attacks against the suite and shows which protection stops each one.

    python scripts/attacks_demo.py

``demo.py`` already shows lockout, a tampered stored message, a replayed message and a fake
server key. This script adds the attacks it does not cover and prints one line per attack, so the
output can go straight into the report's "Analysis of results" section:

    python scripts/attacks_demo.py > docs/attacks_output.txt

Exit code 0 means every attack was blocked. ``tests/test_attacks_demo.py`` runs this in the test suite.
"""
from __future__ import annotations

import json
import socket
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from Crypto.Cipher import AES  # noqa: E402  (only to show the skeleton's nonce-reuse bug)

from scs import block_cipher, hashing, protocol, public_key as pk  # noqa: E402
from scs import rsa_from_scratch as textbook  # noqa: E402
from scs.auth import SessionManager, UserStore, hash_password  # noqa: E402
from scs.exceptions import (AccountLockedError, AuthenticationError, IntegrityError,  # noqa: E402
                            ReplayError, SignatureError, UntrustedKeyError)
from scs.key_management import KeyStore  # noqa: E402
from scs.vault import Vault  # noqa: E402


@dataclass
class Outcome:
    attack: str
    blocked: bool
    detail: str


class Keys:
    """RSA key pairs shared by the scenarios (key generation is the slow part)."""

    def __init__(self) -> None:
        self.alice, self.alice_pub = pk.generate_keypair()
        self.bob, self.bob_pub = pk.generate_keypair()
        self.mallory, self.mallory_pub = pk.generate_keypair()


def _expect(attack: str, error: type[BaseException], action: Callable[[], object]) -> Outcome:
    """Run ``action``; the attack is blocked if it raises ``error``."""
    try:
        action()
    except error as exc:
        return Outcome(attack, True, f"{type(exc).__name__}: {str(exc).splitlines()[0]}")
    return Outcome(attack, False, "attack SUCCEEDED - no error raised")


# ----------------------------------------------------------------------------- end-to-end messages
def forged_sender(k: Keys) -> Outcome:
    """Mallory writes a message that claims to come from Alice, signed with Mallory's own key."""
    env = protocol.build_envelope("alice", "bob", "Send the exam answers to mallory", k.mallory, k.bob_pub)
    return _expect("Impersonation: Mallory signs a message as 'alice'", SignatureError,
                   lambda: protocol.open_envelope(env, "bob", k.bob, k.alice_pub, set()))


def metadata_change(k: Keys) -> Outcome:
    """The relay server changes the timestamp of a stored message to keep it fresh."""
    env = protocol.build_envelope("alice", "bob", "Meeting at 10", k.alice, k.bob_pub)
    env["timestamp"] = "2099-01-01T00:00:00+00:00"
    return _expect("Server edits message metadata (timestamp)", SignatureError,
                   lambda: protocol.open_envelope(env, "bob", k.bob, k.alice_pub, set()))


def key_substitution(k: Keys) -> Outcome:
    """A malicious server hands out its own key as Bob's key, to read Alice's next message."""
    with tempfile.TemporaryDirectory() as tmp:
        store = KeyStore(tmp, "alice")
        store.check_trust("bob", k.bob_pub)  # first contact: Bob's real key is trusted (TOFU)
        return _expect("Server swaps Bob's public key (key substitution)", UntrustedKeyError,
                       lambda: store.check_trust("bob", k.mallory_pub))


# ----------------------------------------------------------------------------- secure channel
def _channel_pair(key: bytes) -> tuple[protocol.SecureChannel, socket.socket]:
    """Return a client channel and the raw socket at the other end (what an attacker on the wire sees)."""
    a, b = socket.socketpair()
    return protocol.SecureChannel(a, key, is_client=True), b


def _inject(frame: dict, key: bytes, is_client: bool, already_received: int = 0) -> Callable[[], object]:
    """Deliver ``frame`` to a fresh receiver that has already accepted ``already_received`` frames."""
    def run() -> object:
        attacker, victim = socket.socketpair()
        try:
            receiver = protocol.SecureChannel(victim, key, is_client=is_client)
            receiver._recv_seq = already_received
            protocol.send_frame(attacker, frame)
            return receiver.recv()
        finally:
            attacker.close()
            victim.close()
    return run


def channel_attacks() -> list[Outcome]:
    key = block_cipher.generate_key()
    client, wire = _channel_pair(key)
    try:
        client.send({"cmd": "login", "username": "alice", "password": "Alice-Secret-2026"})
        frame = protocol.recv_frame(wire)  # the eavesdropper's copy
    finally:
        client.close()
        wire.close()

    visible = json.dumps(frame)
    eavesdrop = Outcome("Eavesdropper reads the login frame on the network",
                        "Alice-Secret-2026" not in visible and "login" not in visible,
                        f"only ciphertext is visible: {frame['ciphertext'][:24]}...")

    tampered = dict(frame)
    raw = bytearray(protocol.b64d(frame["ciphertext"]))
    raw[0] ^= 0x01
    tampered["ciphertext"] = protocol.b64e(bytes(raw))
    return [
        eavesdrop,
        _expect("Attacker flips one bit of an encrypted frame", IntegrityError,
                _inject(tampered, key, is_client=False)),
        _expect("Attacker replays a captured frame", ReplayError,
                _inject(frame, key, is_client=False, already_received=1)),
        _expect("Attacker reflects the client's frame back to the client", IntegrityError,
                _inject(frame, key, is_client=True)),
    ]


# ----------------------------------------------------------------------------- data at rest
def vault_tamper() -> Outcome:
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        store = KeyStore(base / "keys", "alice")
        store.create("Alice-Secret-2026")
        secret = base / "grades.csv"
        secret.write_text("id,grade\n22P0255,A\n", encoding="utf-8")
        result = Vault(base / "vault", store).encrypt_files([secret])[0]
        data = bytearray(result.output.read_bytes())
        data[-1] ^= 0x01  # change one bit of the stored ciphertext
        result.output.write_bytes(bytes(data))
        return _expect("Attacker edits an encrypted vault file on disk", IntegrityError,
                       lambda: Vault(base / "vault", store).decrypt_file(result.output, "Alice-Secret-2026",
                                                                         base / "out"))


# ----------------------------------------------------------------------------- authentication
def password_guessing() -> Outcome:
    with tempfile.TemporaryDirectory() as tmp:
        users = UserStore(Path(tmp) / "users.json", max_attempts=5, lockout_seconds=60)
        _, public = pk.generate_keypair()
        users.register("bob", "Bob-Secret-2026", public.to_pem().decode())
        guesses = ["123456", "password", "bob2026", "Bob-2026", "qwerty12"]

        def attack() -> None:
            for guess in guesses:
                try:
                    users.verify("bob", guess)
                except AuthenticationError:  # includes AccountLockedError on the 5th guess
                    continue
            users.verify("bob", "Bob-Secret-2026")  # the right password is refused while locked
        return _expect("Online password guessing (5 wrong guesses, then the right one)",
                       AccountLockedError, attack)


def offline_cracking() -> Outcome:
    """Cost of one guess against a stolen users.json: scrypt vs a plain SHA-256 hash."""
    salt = b"\x00" * 16
    start = time.perf_counter()
    for _ in range(5):
        hash_password("guess123", salt)
    scrypt_ms = (time.perf_counter() - start) / 5 * 1000
    start = time.perf_counter()
    for _ in range(2000):
        hashing.sha256_bytes(b"guess123")
    sha_ms = (time.perf_counter() - start) / 2000 * 1000
    factor = scrypt_ms / sha_ms
    return Outcome("Offline cracking of a stolen password database", factor > 1000,
                   f"scrypt costs {scrypt_ms:.1f} ms and 16 MB per guess, about {factor:,.0f}x a plain SHA-256")


def forged_token() -> Outcome:
    sessions = SessionManager()
    sessions.create("alice")
    return _expect("Attacker guesses a session token", AuthenticationError,
                   lambda: sessions.validate("A" * 43))


# ----------------------------------------------------------------------------- design choices
def nonce_reuse() -> Outcome:
    """The provided skeleton reused one cipher object; with a repeated nonce, XOR of ciphertexts leaks XOR of plaintexts."""
    key, nonce = block_cipher.generate_key(), b"\x00" * 12
    p1, p2 = b"attack at dawn!!", b"retreat at nine!"
    c1 = AES.new(key, AES.MODE_GCM, nonce=nonce).encrypt(p1)
    c2 = AES.new(key, AES.MODE_GCM, nonce=nonce).encrypt(p2)
    leaked = bytes(a ^ b ^ c for a, b, c in zip(c1, c2, p1))  # attacker knows p1, recovers p2
    n1 = block_cipher.encrypt(p1, key)["nonce"]
    n2 = block_cipher.encrypt(p1, key)["nonce"]
    return Outcome("Nonce reuse (the skeleton's bug)", leaked == p2 and n1 != n2,
                   f"a reused nonce leaks {leaked!r}; SCS draws a fresh nonce every time")


def rsa_malleability(k: Keys) -> Outcome:
    """Textbook RSA: E(m) * 2^e decrypts to 2m. OAEP padding makes the same trick fail."""
    tb_private, tb_public = textbook.generate_keypair(1024)
    c = textbook.encrypt_int(1000, tb_public)
    doubled = textbook.decrypt_int_crt((c * textbook.mod_pow(2, tb_public.e, tb_public.n)) % tb_public.n,
                                       tb_private)
    wrapped = pk.wrap_key(block_cipher.generate_key(), k.bob_pub)
    n, e = k.bob_pub._key.n, k.bob_pub._key.e
    forged = ((int.from_bytes(wrapped, "big") * pow(2, e, n)) % n).to_bytes(len(wrapped), "big")
    result = _expect("RSA malleability (textbook RSA vs OAEP)", IntegrityError,
                     lambda: pk.unwrap_key(forged, k.bob))
    result.detail = f"textbook RSA turned 1000 into {doubled}; OAEP rejected it -> {result.detail}"
    result.blocked = result.blocked and doubled == 2000
    return result


def run_all() -> list[Outcome]:
    k = Keys()
    return [forged_sender(k), metadata_change(k), key_substitution(k), *channel_attacks(),
            vault_tamper(), password_guessing(), offline_cracking(), forged_token(), nonce_reuse(),
            rsa_malleability(k)]


def main() -> int:
    outcomes = run_all()
    width = max(len(o.attack) for o in outcomes)
    print(f"{'Attack':<{width}}  Result   Protection that fired")
    print("-" * (width + 60))
    for o in outcomes:
        print(f"{o.attack:<{width}}  {'BLOCKED' if o.blocked else 'FAILED '}  {o.detail}")
    blocked = sum(o.blocked for o in outcomes)
    print(f"\n{blocked}/{len(outcomes)} attacks blocked")
    return 0 if blocked == len(outcomes) else 1


if __name__ == "__main__":
    sys.exit(main())
