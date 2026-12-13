"""Scripted end-to-end demonstration of the Secure Communication Suite (no user input needed).

    python demo.py

Runs a real server on a free local port in a background thread with a fresh temporary data
directory, then walks through every feature and attack with clear headings. Output is plain ASCII
so it can be saved with `python demo.py > docs/demo_output.txt`.
"""
from __future__ import annotations

import json
import logging
import shutil
import tempfile
import time
from pathlib import Path

from scs import hashing
from scs.client import Client, ReceivedMessage
from scs.exceptions import AccountLockedError, AuthenticationError, KeyPinningError
from scs.protocol import b64d, b64e
from scs.server import start_in_thread
from secrets import token_urlsafe
from scs.vault import Vault

ALICE_PW = "Alice-Secret-2026"
BOB_PW = "Bob-Secret-2026"
_step = 0


def heading(title: str) -> None:
    global _step
    _step += 1
    print(f"\n{'=' * 72}\n STEP {_step}: {title}\n{'=' * 72}")


def show(msg: ReceivedMessage) -> None:
    r = msg.report
    print(f"  from      : {msg.sender}   sent {msg.timestamp}")
    if msg.ok:
        print(f"  body      : {msg.body!r}")
    else:
        print(f"  REJECTED  : {msg.error_type}: {msg.error}")
    print(f"  report    : signature_ok={r['signature_ok']}  integrity_ok={r['integrity_ok']}  "
          f"fresh={r['fresh']}")
    if msg.key_note:
        print(f"  key note  : {msg.key_note}")


def main() -> None:
    logging.getLogger("scs.server").setLevel(logging.CRITICAL)  # keep the demo output clean
    work = Path(tempfile.mkdtemp(prefix="scs-demo-"))
    data = work / "data"
    try:
        heading("Start the server")
        server, _ = start_in_thread(host="127.0.0.1", port=0, data_dir=data / "server", passphrase=token_urlsafe(32))
        print(f"  listening on 127.0.0.1:{server.port}")
        print(f"  server RSA-2048 key fingerprint: {server.fingerprint}")
        print("  (private key stored encrypted: PKCS#8 + scrypt + AES-256)")

        heading("Alice and Bob register (RSA-2048 key pairs generated locally)")
        alice = Client("127.0.0.1", server.port, "alice", data)
        bob = Client("127.0.0.1", server.port, "bob", data)
        print(f"  alice fingerprint: {alice.register(ALICE_PW)}")
        print(f"  bob   fingerprint: {bob.register(BOB_PW)}")
        print(f"  server key pinned by alice on first connection: {alice.pin_path.read_text().strip()}")
        record = json.loads(server.users.path.read_text())["alice"]
        print(f"  server stores for alice: salt={record['salt']} scrypt_hash={record['hash'][:32]}...")
        print(f"  private key file begins: {alice.keystore.private_path.read_text().splitlines()[0]}")

        heading("Login (scrypt check, session token issued)")
        alice.login(ALICE_PW)
        bob.login(BOB_PW)
        print("  alice and bob authenticated (256-bit session tokens, expire in 30 min)")
        print(f"  users on server: {alice.list_users()}")

        heading("Attacker guesses Bob's password -> account lockout")
        attacker = Client("127.0.0.1", server.port, "bob", work / "attacker")
        for guess in ("123456ab", "password1", "bob2026xx", "qwerty123", "letmein99"):
            try:
                attacker.login(guess)
            except AccountLockedError as exc:
                print(f"  guess {guess!r:<13} -> LOCKED: {exc}")
            except AuthenticationError as exc:
                print(f"  guess {guess!r:<13} -> refused: {exc}")
        try:
            attacker.login(BOB_PW)
        except AccountLockedError as exc:
            print(f"  even the correct password is refused while locked: {exc}")
        attacker.close()
        print(f"  Bob's existing session still works: users={bob.list_users()}")

        heading("Alice sends Bob an end-to-end encrypted, signed message")
        text = "Hi Bob, the meeting moved to 15:00 in room B204."
        msg_id = alice.send_message("bob", text)
        stored = json.loads(server.inbox_path("bob").read_text())[0]
        print(f"  message id: {msg_id}")
        print("  what the SERVER stores (ciphertext only):")
        for k in ("from", "to", "timestamp"):
            print(f"    {k:<11}: {stored[k]}")
        for k in ("wrapped_key", "ciphertext", "tag", "signature"):
            print(f"    {k:<11}: {stored[k][:48]}...")
        print(f"  plaintext visible on server? {'meeting' in json.dumps(stored)}")

        heading("Bob opens the message and sees the verification report")
        for m in bob.fetch_messages():
            show(m)

        heading("Attacker with access to the server tampers with a stored message")
        alice.send_message("bob", "Please transfer 100 EUR to account DE00 1234.")
        path = server.inbox_path("bob")
        inbox = json.loads(path.read_text())
        ct = bytearray(b64d(inbox[0]["ciphertext"]))
        ct[10] ^= 0x01  # flip a single bit
        inbox[0]["ciphertext"] = b64e(bytes(ct))
        path.write_text(json.dumps(inbox))
        print("  one bit of the stored ciphertext was flipped")
        for m in bob.fetch_messages():
            show(m)

        heading("Replay attack: an old valid message is re-injected")
        alice.send_message("bob", "Door code for today: 4711")
        captured = server.inbox_path("bob").read_text()  # attacker copies the envelope
        print("  Bob receives the original:")
        for m in bob.fetch_messages():
            show(m)
        server.inbox_path("bob").write_text(captured)  # ... and re-injects it later
        print("  attacker re-injects the same envelope:")
        for m in bob.fetch_messages():
            show(m)

        heading("Man-in-the-middle: a different server key is detected (key pinning)")
        impostor, _ = start_in_thread(host="127.0.0.1", port=0, data_dir=work / "impostor", passphrase=token_urlsafe(32))
        print(f"  impostor server fingerprint: {impostor.fingerprint}")
        try:
            Client("127.0.0.1", impostor.port, "alice", data).login(ALICE_PW)
        except KeyPinningError as exc:
            print("  KeyPinningError: " + str(exc).replace("\n", "\n    "))
        impostor.shutdown()
        impostor.server_close()

        heading("Encrypted vault: batch-encrypt files with 4 EncryptionWorker threads")
        src = work / "documents"
        src.mkdir()
        files = []
        for i, name in enumerate(["grades.csv", "thesis.txt", "photo.raw", "notes.md", "budget.csv",
                                  "contract.txt"]):
            f = src / name
            f.write_bytes((f"{name} line {i}\n" * (2000 * (i + 1))).encode())
            files.append(f)
        vault = Vault(alice.dir / "vault", alice.keystore)
        start = time.perf_counter()
        results = vault.encrypt_files(files, workers=4)
        print(f"  encrypted {sum(r.ok for r in results)}/{len(files)} files in "
              f"{(time.perf_counter() - start) * 1000:.0f} ms (one AES-256 key per file, RSA-wrapped)")
        decrypted = {d.output.name: d for d in vault.decrypt_all(ALICE_PW, work / "restored")}
        print(f"  {'file':<14}{'size':>9}  {'sha256 original':<20}{'sha256 decrypted':<20}match")
        for r in results:
            d = decrypted[r.source.name]
            print(f"  {r.source.name:<14}{r.source.stat().st_size:>9}  {r.sha256[:16]:<20}"
                  f"{d.sha256[:16]:<20}{'YES' if d.sha256 == hashing.sha256_file(r.source) else 'NO'}")
        try:
            vault.decrypt_file(results[0].output, "wrong-password-1", work / "x")
        except AuthenticationError as exc:
            print(f"  decrypt with wrong password -> {type(exc).__name__}: {exc}")

        heading("Key rotation: Alice replaces her key pair")
        old_fp = alice.keystore.fingerprint()
        new_fp = alice.rotate_keys(ALICE_PW)
        print(f"  old fingerprint: {old_fp}")
        print(f"  new fingerprint: {new_fp}")
        print(f"  archived: {[p.name for p in alice.keystore.revoked_keys()]}")
        alice.send_message("bob", "This message is signed with my NEW key.")
        for m in bob.fetch_messages():
            show(m)
        print(f"  Bob now trusts: {bob.keystore.trusted_fingerprint('alice')}")
        bob.send_message("alice", "Got it - replying to your new key.")
        for m in alice.fetch_messages():
            show(m)

        print(f"\n{'=' * 72}\n DEMO COMPLETE - all steps ran successfully\n{'=' * 72}")
        alice.close()
        bob.close()
        server.shutdown()
        server.server_close()
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
