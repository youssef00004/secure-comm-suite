# Secure Communication Suite

A university cryptography project in Python. It is a TCP relay server and command-line clients that
exchange **end-to-end encrypted, signed messages** over an **encrypted, server-authenticated channel**.
It also has an **encrypted file vault** that encrypts files in parallel with worker threads.

- AES-256-GCM, RSA-2048 (OAEP / PSS), SHA-256 / HMAC, scrypt
- Password authentication with lockout and expiring session tokens
- Key generation, encrypted private-key storage, fingerprints, TOFU trust, key rotation
- AES-128 (encrypt and decrypt), SHA-256 and RSA also written from scratch for learning, and checked
  against the official test vectors and the library
- An attack demo that runs 13 attacks and shows which protection stops each one
- 184 automated pytest tests in 15 files, including scripted tests of every CLI menu option

## Requirements

- Python 3.10 or newer (tested on 3.12, Windows 11). Pure Python + `pycryptodome`, so it runs on Windows, macOS and Linux.

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate      macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
```

## Running

**Server** (first run creates the server RSA key in `data/server/`):

```bash
python -m scs.cli server                    # 127.0.0.1:5050
python -m scs.cli server --port 6000 --host 0.0.0.0
```

The server private key is encrypted with a passphrase from the `SCS_SERVER_PASSPHRASE` environment
variable. If the variable is not set, the CLI prompts for it without echoing. There is no automatic
known default. Use the same passphrase for existing server keys; migrate any old development key
carefully or use a fresh demo data directory.

**Two clients**, each in its own terminal:

```bash
python -m scs.cli client --user alice
python -m scs.cli client --user bob
```

```
=== Secure Communication Suite - alice ===
 1 Register            2 Login              3 Send message
 4 Inbox               5 Fingerprints       6 Hash a file
 7 Encrypt files to vault                  8 Decrypt vault file
 9 Rotate my keys      10 Logout            0 Quit
```

Typical session: both users choose **1 Register**, then **2 Login**. Alice chooses **3 Send message**
to bob. Bob chooses **4 Inbox** and sees the message with `signature_ok / integrity_ok / fresh`.
Each client keeps its keys in `data/clients/<user>/` and its vault in `data/clients/<user>/vault/`.
The default message age is seven days; override it with `--message-max-age SECONDS`. Inbox fetches
are bounded; open Inbox again if more messages remain. Encrypted copies do not remove original
plaintext. If a rotation is interrupted, log in again to reconcile the encrypted recovery journal.

**Demo** (no input needed; starts its own server on a free port and uses a temporary directory):

```bash
python demo.py
```

**Attack demo** (13 attacks, prints BLOCKED and the protection that fired for each):

```bash
python scripts/attacks_demo.py
```

**Tests:**

```bash
pytest                                                          # all tests
pytest --cov=scs --cov-report=term-missing --junitxml=docs/test_results.xml
```

**Benchmark:** `python scripts/benchmark.py` (library timings, then from-scratch vs library) ·
**Rebuild architecture.md:** `python scripts/build_docs.py`

**Submission zip:** `python scripts/make_submission.py` writes `dist/secure-comm-suite.zip` without
`.venv`, `data/` (private keys), caches or coverage files.

**Refresh every recorded result before submitting** (Windows PowerShell):

```powershell
python -m pytest --cov=scs --cov-report=term-missing --junitxml=docs/test_results.xml | Tee-Object docs/test_results.txt
python demo.py | Tee-Object docs/demo_output.txt
python scripts/attacks_demo.py | Tee-Object docs/attacks_output.txt
python scripts/benchmark.py | Tee-Object docs/benchmark_latest.txt
```

## Project layout

```
scs/block_cipher.py      AES-256-GCM bytes/files + fixed EncryptionWorker thread
scs/aes_from_scratch.py  educational AES-128 encrypt + decrypt (FIPS-197 verified)
scs/sha256_from_scratch.py educational SHA-256 (FIPS 180-4 / NIST vectors verified)
scs/rsa_from_scratch.py  educational textbook RSA: Miller-Rabin, keygen, CRT, sign/verify
scs/public_key.py        RSA keygen, OAEP wrap, PSS sign, hybrid encryption, fingerprints
scs/hashing.py           SHA-256, HMAC-SHA256, md5_insecure (comparison only)
scs/key_management.py    KeyStore: encrypted private key, rotation, TOFU trust store
scs/auth.py              UserStore (scrypt, policy, lockout) + SessionManager (tokens)
scs/protocol.py          framing, SecureChannel handshake, E2E envelopes
scs/server.py            ThreadingTCPServer relay
scs/client.py            Client API
scs/vault.py             encrypted files at rest
scs/cli.py               interactive menus
legacy/skeleton_original.py  the provided skeleton, unchanged (see docs/reviews/skeleton-review.md)
scripts/attacks_demo.py  13 attacks and the protection that stops each one
scripts/benchmark.py     timing tables (library, and from-scratch vs library)
scripts/make_submission.py  builds the clean submission zip
```

Only `block_cipher.py`, `public_key.py` and `hashing.py` import pycryptodome. `tests/test_isolation.py`
enforces this. The three `*_from_scratch.py` modules use only the Python standard library and are
never used for real traffic: they show how the algorithms inside the library work.

## Features → requirements

| Feature (assignment module) | Implementation | Requirements | User story |
|---|---|---|---|
| Block cipher | AES-256-GCM (`block_cipher.encrypt/decrypt/encrypt_file`), AES-128 from scratch | FR-1 – FR-5 | US-1 |
| Public key | RSA-2048 OAEP key wrap, PSS signatures, hybrid encryption, textbook RSA from scratch | FR-6 – FR-8, FR-26 | US-2, US-3 |
| Hashing | SHA-256 of messages/files, HMAC-SHA256, constant-time compare, SHA-256 from scratch | FR-9, FR-25 | US-3 |
| Key management | `KeyStore`: encrypted PKCS#8, fingerprints, rotation, TOFU, per-message session keys | FR-10 – FR-13 | US-4 |
| Authentication | scrypt + salt, password policy, lockout, session tokens, PSS message origin | FR-14 – FR-17 | US-5 |
| Internet services | SecureChannel (pinned RSA handshake + AES-GCM frames), E2E envelopes, encrypted vault | FR-18 – FR-22 | US-6 |
| Skeleton code | `EncryptionWorker` fixed and used by the vault | FR-4 | US-6 |
| CLI / demo | `scs/cli.py`, `demo.py`, `scripts/attacks_demo.py` | FR-23, FR-24, FR-27 | all |

## Documentation

- `docs/HANDOFF.md`: full project summary for the report (phase questions, traceability, results)
- `docs/architecture.md`: diagrams (Mermaid) and design · `docs/requirements.md`: FR / NFR / user stories
- `docs/reviews/`: code review of every phase and of the skeleton
- `docs/test_results.txt`, `docs/demo_output.txt`, `docs/attacks_output.txt`, `docs/benchmark_latest.txt`:
  recorded outputs (refresh them with the commands above before submitting).
