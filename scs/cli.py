"""Interactive command-line interface: `python -m scs.cli server` / `python -m scs.cli client --user alice`.

Plain ``input()`` menus, passwords via ``getpass``. Output lines are kept short with clear
[OK] / [FAIL] / [WARN] prefixes so they read well in screenshots.
"""
from __future__ import annotations

import argparse
import getpass
import logging
import os
import math
import sys
from pathlib import Path

from . import hashing, protocol, sha256_from_scratch
from .client import Client
from .exceptions import SCSError, UntrustedKeyError
from .server import DEFAULT_HOST, DEFAULT_PORT, SCSServer
from .vault import Vault

MENU = """
=== Secure Communication Suite - {user} ===
 1 Register            2 Login              3 Send message
 4 Inbox               5 Fingerprints       6 Hash a file
 7 Encrypt files to vault                  8 Decrypt vault file
 9 Rotate my keys      10 Logout            0 Quit"""


def ok(msg: str) -> None:
    print(f"[OK]   {msg}")


def fail(msg: str) -> None:
    print(f"[FAIL] {msg}")


def warn(msg: str) -> None:
    print(f"[WARN] {msg}")


def _ask_yes(prompt: str) -> bool:
    return input(f"{prompt} (yes/no): ").strip().lower() in ("y", "yes")


# --------------------------------------------------------------------------- client actions
def do_register(c: Client) -> None:
    pw = getpass.getpass("Choose a password (>= 8 chars, letters and digits): ")
    if pw != getpass.getpass("Repeat password: "):
        fail("passwords do not match")
        return
    fp = c.register(pw)
    ok(f"registered '{c.username}'. Your key fingerprint: {fp}")
    if c.server_fingerprint:
        print(f"       server fingerprint (pinned): {c.server_fingerprint}")


def do_login(c: Client) -> None:
    c.login(getpass.getpass("Password: "))
    ok(f"logged in as '{c.username}' (session valid 30 min)")


def do_send(c: Client) -> None:
    users = [u for u in c.list_users() if u != c.username]
    print("Users: " + (", ".join(users) or "(none)"))
    to = input("To: ").strip()
    text = input("Message: ")
    try:
        msg_id = c.send_message(to, text)
    except UntrustedKeyError as exc:
        warn(str(exc))
        if _ask_yes(f"Did you verify the new fingerprint with {to} and want to trust it?"):
            c.retrust_contact(to)
            msg_id = c.send_message(to, text)
        else:
            fail("message not sent")
            return
    ok(f"message {msg_id[:8]} encrypted for {to}, signed and sent")


def do_inbox(c: Client) -> None:
    messages = c.fetch_messages(max_age=c.message_max_age)
    if c.more_messages:
        warn("more messages are queued; open Inbox again")
    if c.inbox_ack_failed:
        warn("inbox processing/acknowledgement interrupted; reconnect and open Inbox again")
    if not messages and not c.inbox_ack_failed:
        print("Inbox empty.")
    for m in messages:
        r = m.report
        flags = (f"signature_ok={r.get('signature_ok')} integrity_ok={r.get('integrity_ok')} "
                 f"fresh={r.get('fresh')}")
        if m.ok:
            print(f"\n--- from {m.sender} at {m.timestamp} ---\n{m.body}")
            ok(flags)
            if m.key_note:
                print(f"       note: {m.key_note}")
        else:
            print(f"\n--- from {m.sender} at {m.timestamp} --- REJECTED")
            fail(f"{m.error_type}: {m.error}")
            print(f"       {flags}")


def do_fingerprints(c: Client) -> None:
    print(f"My key ({c.username}): {c.keystore.fingerprint()}")
    if c.pin_path.exists():
        print(f"Server (pinned):  {c.pin_path.read_text().strip()}")
    trusted = c.keystore.trusted_keys()
    if c.token:
        for user in c.list_users():
            if user == c.username:
                continue
            info = c.contact_fingerprint(user)
            state = ("trusted" if info["trusted"] == info["server"] else
                     "not yet trusted" if info["trusted"] is None else "CHANGED!")
            print(f"  {user:<20} {info['server']}  [{state}]")
    else:
        for user, fp in trusted.items():
            print(f"  {user:<20} {fp}  [trusted]")


SCRATCH_HASH_LIMIT = 1024 * 1024  # the pure-Python SHA-256 is slow, so only cross-check files up to 1 MB


def do_hash(_c: Client) -> None:
    path = Path(input("File to hash: ").strip().strip('"'))
    digest = hashing.sha256_file(path)
    print(f"SHA-256: {digest}")
    if path.stat().st_size <= SCRATCH_HASH_LIMIT:
        own = sha256_from_scratch.sha256_hex(path.read_bytes())
        print(f"SHA-256 (from scratch): {own}  [{'matches' if own == digest else 'MISMATCH'}]")
    print(f"MD5    : {hashing.md5_insecure(path.read_bytes())}  (insecure, shown for comparison only)")


def _vault(c: Client) -> Vault:
    return Vault(c.dir / "vault", c.keystore)


def do_vault_encrypt(c: Client) -> None:
    raw = input("Files to encrypt (separate with ';'): ")
    paths = [Path(p.strip().strip('"')) for p in raw.split(";") if p.strip()]
    warn("Encrypted copies are created. Original plaintext files are not removed.")
    for r in _vault(c).encrypt_files(paths, workers=4):
        if r.ok:
            ok(f"{r.source.name} -> {r.output}  sha256={r.sha256[:16]}...")
        else:
            fail(f"{r.source.name}: {r.error}")


def do_vault_decrypt(c: Client) -> None:
    vault = _vault(c)
    files = vault.list_files()
    for i, f in enumerate(files, 1):
        print(f"  {i}. {f.name}")
    if not files:
        print("Vault is empty.")
        return
    choice = input("Number (or 'all'): ").strip()
    pw = getpass.getpass("Password: ")
    if choice == "all":
        results = vault.decrypt_all(pw)
    else:
        results = [vault.decrypt_file(files[int(choice) - 1], pw)]
    warn("Decrypted exports are readable plaintext; protect them separately.")
    for r in results:
        if r.ok:
            ok(f"{r.source.name} -> {r.output}  sha256={r.sha256[:16]}...")
        else:
            fail(f"{r.source.name}: {r.error}")


def do_rotate(c: Client) -> None:
    old = c.keystore.fingerprint()
    new = c.rotate_keys(getpass.getpass("Password: "))
    ok(f"keys rotated\n       old: {old}\n       new: {new}")


def do_logout(c: Client) -> None:
    c.logout()
    ok("logged out")


ACTIONS = {"1": do_register, "2": do_login, "3": do_send, "4": do_inbox, "5": do_fingerprints,
           "6": do_hash, "7": do_vault_encrypt, "8": do_vault_decrypt, "9": do_rotate, "10": do_logout}


def run_client(args: argparse.Namespace) -> None:
    try:
        c = Client(args.host, args.port, args.user, args.data)
    except SCSError as exc:
        fail(str(exc))
        return
    c.message_max_age = args.message_max_age
    try:
        while True:
            print(MENU.format(user=args.user))
            choice = input("> ").strip()
            if choice == "0":
                break
            action = ACTIONS.get(choice)
            if action is None:
                print("Unknown option.")
                continue
            try:
                action(c)
            except SCSError as exc:
                fail(f"{type(exc).__name__}: {exc}")
            except (OSError, ValueError, IndexError) as exc:
                fail(str(exc))
    except (KeyboardInterrupt, EOFError):
        print()
    finally:
        try:
            c.logout()
        except (OSError, SCSError):
            warn("server logout could not be confirmed; token expires automatically")
        finally:
            c.close()


def run_server(args: argparse.Namespace) -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    passphrase = os.environ.get("SCS_SERVER_PASSPHRASE") or getpass.getpass("Server key passphrase: ")
    if not passphrase:
        fail("a server passphrase is required")
        return
    try:
        srv = SCSServer(args.host, args.port, Path(args.data) / "server", passphrase=passphrase)
    except (ValueError, OSError, SCSError) as exc:
        fail(str(exc))
        return
    print(f"SCS server listening on {args.host}:{srv.port}")
    print(f"Server key fingerprint: {srv.fingerprint}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nshutting down")
    finally:
        srv.server_close()


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m scs.cli", description="Secure Communication Suite")
    sub = parser.add_subparsers(dest="mode", required=True)
    for name in ("server", "client"):
        p = sub.add_parser(name)
        p.add_argument("--host", default=DEFAULT_HOST)
        p.add_argument("--port", type=int, default=DEFAULT_PORT)
        p.add_argument("--data", default="data", help="data directory (default: ./data)")
        if name == "client":
            p.add_argument("--user", required=True)
            p.add_argument("--message-max-age", type=float, default=protocol.DEFAULT_MAX_AGE,
                           help="maximum message age in seconds (default: 7 days)")
    args = parser.parse_args(argv)
    if args.mode == "client" and (not math.isfinite(args.message_max_age) or args.message_max_age <= 0):
        parser.error("--message-max-age must be a positive finite number")
    (run_server if args.mode == "server" else run_client)(args)


if __name__ == "__main__":
    main(sys.argv[1:])
