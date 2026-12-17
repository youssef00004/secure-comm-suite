# HANDOFF — Secure Communication Suite

This is the source document for the final Word report and the four phase presentations. It
describes the final revision (branch `khm`, December 2026). The phase 1-4 work is on the phase
branches and tags; the later fixes and additions are listed in section 9. Every number comes from a
real run on the development machine (Windows 11, Intel 64-bit, Python 3.13.2). The files in `docs/`
(`test_results.txt`, `demo_output.txt`, `attacks_output.txt`, `benchmark_latest.txt`) hold the
latest recorded output.

---

## 1. Project summary and technology choices

The Secure Communication Suite (SCS) is a Python command-line system for secure messaging and secure
file storage. A threaded TCP **relay server** keeps user accounts (salted scrypt password hashes and
public keys) and per-user inboxes. **Clients** register with an RSA-2048 key pair, log in to get a
session token, and send each other messages that are **encrypted and signed end to end**: the server
only ever stores ciphertext. Every client↔server connection runs inside a **SecureChannel**. The
server's RSA key is pinned on first use, an AES-256 session key is exchanged with RSA-OAEP, and every
frame is AES-GCM with sequence numbers. An **encrypted vault** protects files at rest, encrypting
batches of files in parallel with the fixed `EncryptionWorker` thread from the provided skeleton. The
project was built in four phases on separate git branches, each finished with a written code review.

| Choice | Justification |
|---|---|
| Python 3.10+ / pycryptodome | Portable (Windows/macOS/Linux) and readable for a course. pycryptodome provides vetted AES-GCM, RSA-OAEP/PSS and SHA-2 implementations. |
| AES-256-GCM | Authenticated encryption (confidentiality + integrity in one primitive), the AEAD used by TLS 1.3, hardware-accelerated. |
| RSA-2048 OAEP (SHA-256) | Randomised, CCA-secure key transport. Avoids PKCS#1 v1.5 padding-oracle attacks. |
| RSA-2048 PSS (SHA-256) | Modern randomised signature scheme with a tight security proof. |
| SHA-256 / HMAC-SHA256 | Collision-resistant standard hash. MD5 is included only as a labelled insecure comparison. |
| scrypt (N=2^14, r=8, p=1) + 16-byte salt | Memory-hard password hashing that slows GPU/ASIC brute force of a stolen database. Available in the standard library. |
| PKCS#8 + scrypt + AES-256-CBC for private keys | Standard encrypted key container, so a stolen key file is useless without the password. |
| TOFU fingerprints + server key pinning | Simple MITM defence without running a certificate authority. |
| `socketserver.ThreadingTCPServer`, JSON frames | Standard library only, easy to inspect and test. |
| pytest + pytest-cov | Concise tests, fixtures for temporary directories, coverage measurement. |

---

## 2. Answers to the phase questions

### Phase 1 — Design & planning

#### P1.1 What are the key components of the Secure Communication Suite?

The suite has three layers (see `docs/architecture.md`, component diagram). The **crypto primitives
layer** is `scs/block_cipher.py` (AES-256-GCM and the fixed `EncryptionWorker`),
`scs/public_key.py` (RSA-2048 with the `RSAPublicKey`/`RSAPrivateKey` wrappers),
`scs/hashing.py` (SHA-256/HMAC) and three educational modules written from scratch with only the
standard library: `scs/aes_from_scratch.py`, `scs/sha256_from_scratch.py` and `scs/rsa_from_scratch.py`. The **security
services layer** is `scs/key_management.py` (`KeyStore`), `scs/auth.py` (`UserStore`,
`SessionManager`), `scs/protocol.py` (framing, `SecureChannel`, envelopes) and `scs/vault.py`
(`Vault`). The **application layer** is `scs/server.py` (`SCSServer`), `scs/client.py` (`Client`),
`scs/cli.py` (menus), `demo.py` and `scripts/attacks_demo.py`. Errors are shared through `scs/exceptions.py`. A design rule
("crypto isolation") lets only the three primitive modules import pycryptodome, and
`tests/test_isolation.py` enforces it. This keeps the cryptography in one replaceable place.

#### P1.2 Which cryptographic techniques are used?

Symmetric encryption uses **AES-256-GCM** with a fresh random 96-bit nonce for each encryption
(`block_cipher.encrypt`), and **AES-128** is also implemented by hand for teaching
(`aes_from_scratch.aes128_encrypt_block` / `aes128_decrypt_block`). **SHA-256** and **textbook RSA**
(Miller-Rabin primes, square-and-multiply, CRT decryption) are implemented by hand too
(`sha256_from_scratch`, `rsa_from_scratch`). Public-key cryptography uses **RSA-2048**: **OAEP-SHA256**
to wrap AES keys (`public_key.wrap_key`) and **PSS-SHA256** for signatures (`public_key.sign`). The two
are combined into **hybrid encryption** (`public_key.hybrid_encrypt`). Integrity uses **SHA-256**
(`hashing.sha256_bytes`/`sha256_file`) and **HMAC-SHA256** with constant-time comparison
(`hashing.verify_hmac`). Passwords are stored with **scrypt** and a per-user salt
(`auth.hash_password`), and private keys are stored as **PKCS#8 encrypted with scrypt + AES-256**
(`RSAPrivateKey.to_pem`). Public keys are identified by **SHA-256 fingerprints**
(`public_key.fingerprint`). Session tokens come from **`secrets.token_urlsafe(32)`**.

#### P1.3 What are the main functions of each module?

`block_cipher`: `generate_key`, `encrypt`, `decrypt`, `encrypt_file`, `decrypt_file`,
`EncryptionWorker`. `public_key`: `generate_keypair`, `wrap_key`/`unwrap_key`, `sign`/`verify`,
`hybrid_encrypt`/`hybrid_decrypt`, `fingerprint`. `hashing`: `sha256_bytes`, `sha256_file`,
`hmac_sha256`, `verify_hmac`, `md5_insecure`. `key_management.KeyStore`: `create`, `load_private`,
`public_key`, `fingerprint`, `rotate`, `check_trust`, `retrust`. `auth.UserStore`: `register`,
`verify`, `get_public_key`, `set_public_key`. `auth.SessionManager`: `create`, `validate`,
`revoke`. `protocol`: `send_frame`/`recv_frame`, `client_handshake`/`server_handshake`,
`SecureChannel.send/recv`, `build_envelope`, `open_envelope`. `server.SCSServer.handle_command`
dispatches `register`, `login`, `get_public_key`, `list_users`, `send`, `fetch`,
`update_public_key` and `logout`. `client.Client` exposes `register`, `login`, `send_message`,
`fetch_messages`, `rotate_keys` and `contact_fingerprint`. `vault.Vault` provides
`encrypt_files`, `decrypt_file` and `decrypt_all`. The full API is in section 4.

### Phase 2 — Crypto modules

#### P2.1 How does the block cipher module work?

`block_cipher.encrypt(plaintext, key, aad)` creates a **new** AES-GCM cipher object with a fresh
12-byte nonce from the OS CSPRNG. It authenticates the associated data and returns `{nonce,
ciphertext, tag}` (16-byte tag). `decrypt` rebuilds the cipher with the stored nonce and calls
`decrypt_and_verify`. That call checks the tag before any plaintext is released, and any failure
(wrong key, modified ciphertext, tag, nonce or AAD) is turned into `IntegrityError`. Files use the
`SCS1` format (`magic | nonce | tag | ciphertext`), and the magic bytes are also authenticated as AAD.
The skeleton's `EncryptionWorker` is kept as a queue-consuming thread but fixed: it uses a new
nonce per item, outputs `WorkResult(item_id, nonce, ciphertext, tag, error)`, takes the key from the
caller (or per item), and catches every per-item exception (see section 8). Internally AES runs the
SubBytes / ShiftRows / MixColumns / AddRoundKey rounds that `aes_from_scratch.py` implements
step by step, together with the inverse cipher (InvShiftRows, InvSubBytes, InvMixColumns, round keys
in reverse). Both directions match the FIPS-197 example and pycryptodome on 50 random blocks.

#### P2.2 What is the role of the public key module?

`public_key.py` solves key distribution and gives message origin authentication. A sender never
shares a secret in advance. For each message it generates a fresh AES-256 key, wraps it with the
recipient's public key using RSA-OAEP (`wrap_key`), and only the recipient's private key can unwrap
it (`unwrap_key`). The same module signs data with RSA-PSS (`sign`). Anyone holding the sender's
public key can check that the data came from the sender and was not changed (`verify`, which returns
a bool). `hybrid_encrypt` combines the two directions of use (RSA for the key, AES-GCM for the data),
which the benchmark shows is about 900× faster than RSA alone on 10 MB. The module also generates
2048-bit key pairs, refuses shorter ones, computes fingerprints, and keeps keys inside the
`RSAPublicKey` / `RSAPrivateKey` wrappers. A private key is only exported with a password.

To show what happens inside RSA, `rsa_from_scratch.py` implements it by hand: random primes tested
with Miller-Rabin, `n = p*q`, `d = e^-1 mod phi(n)` with the extended Euclidean algorithm,
square-and-multiply exponentiation, and decryption with the Chinese Remainder Theorem (about 3x
faster). It reproduces the classic worked example (p = 61, q = 53, m = 65 → c = 2790) and gives the
same results as pycryptodome's keys. It is *textbook* RSA, so `scripts/attacks_demo.py` uses it to
show the malleability attack (multiplying a ciphertext by 2^e doubles the plaintext). The same attack
fails against the OAEP padding used by the real module.

#### P2.3 How does hashing ensure data integrity?

SHA-256 maps any input to a 256-bit digest. Changing even one bit of the input changes the digest
unpredictably, and finding two inputs with the same digest is infeasible. Before encrypting a
message, `build_envelope` puts `sha256(body)` into the payload. After decrypting, `open_envelope`
recomputes the digest and compares it with `hashing.digests_equal` (constant time), raising
`IntegrityError` on a mismatch (`test_sha256_mismatch_detected`). The vault and the CLI report the
SHA-256 of the original and the decrypted file, so users can see they are identical
(`test_batch_encrypt_10_files_4_workers_and_decrypt`, demo step 10). A bare hash can be recomputed by
an attacker, so in SCS digests are always protected by a key: inside AES-GCM ciphertext, under an
RSA-PSS signature (which hashes with SHA-256 internally), or as an HMAC (`hmac_sha256`). MD5 is
only offered as `md5_insecure`, with documented collision attacks.

`sha256_from_scratch.py` implements SHA-256 by hand (padding, the 64-word message schedule and the
64 compression rounds, with the constants derived from the cube and square roots of the first
primes). It matches the NIST example vectors and `hashlib` on every padding boundary, and a test
shows the avalanche effect (one flipped input bit changes about half of the 256 output bits). CLI
menu 6 prints the library digest and the from-scratch digest side by side.

### Phase 3 — Key management & authentication

#### P3.1 How does the key management module secure key distribution and storage?

**Storage:** `KeyStore.create` writes the private key only as encrypted PKCS#8 (scrypt-derived key,
AES-256-CBC). `load_private` raises `AuthenticationError` on a wrong password, and a test checks
that no plaintext PEM header is ever written (`test_private_key_file_is_not_plaintext_pem`). Files
are written atomically. **Distribution:** only public keys leave the machine (uploaded at
registration). Contacts' keys come from the server directory but are checked with **TOFU**:
`check_trust` remembers the first fingerprint per contact in `trusted_keys.json` and raises
`UntrustedKeyError` if a different key appears, until the user calls `retrust` after verifying the
fingerprint out of band (`test_tofu_detects_changed_key`, `test_unvouched_key_change_is_refused`).
The server key is pinned the same way (`server_fingerprint.txt`). **Session keys** are never stored:
each message and each vault file gets a new AES-256 key that only exists wrapped with RSA.
**Rotation:** the client first writes an encrypted recovery journal holding the old and the new pair
(`stage_rotation`), publishes the new key, and only then installs it (`finish_rotation`), archiving
the old pair as `*.revoked.pem`. If the update is interrupted, the next login compares the journal
with the key the server actually holds and finishes or undoes the rotation. The client publishes the new key with a statement
signed by both the old and the new key, so contacts move their trust automatically and messages that
were already in flight remain readable.

#### P3.2 Which authentication mechanisms are implemented?

1. **Password authentication** (`auth.UserStore`): username regex `^[a-z0-9_]{3,20}$`, password policy (at least 8 characters, a letter and a digit), and scrypt with a 16-byte random salt and stored parameters. Verification uses `hmac.compare_digest`.
2. **Brute-force protection:** 5 consecutive failures lock the account for 60 seconds (`AccountLockedError`). Unknown users and wrong passwords give the same message, and both pay for a scrypt computation.
3. **Session tokens** (`auth.SessionManager`): 256-bit random tokens with a 30-minute lifetime, required by every command except register/login and revocable through `logout`.
4. **Re-authentication** for sensitive actions: `update_public_key` needs the password again, not just the token.
5. **Server authentication:** the client verifies the pinned RSA key, and the server proves it holds the private key by sending the first encrypted frame (`handshake_ok`).
6. **Message origin authentication:** every envelope carries an RSA-PSS signature that is checked against the sender's trusted key.

#### P3.3 How are user identities verified?

Identity is checked at three levels. At login, the server checks the password against the salted
scrypt hash and issues a token. From then on the token identifies the user, and the server refuses an
envelope whose `from` field differs from the token's user (`test_cannot_send_as_someone_else`).
Between users, identity is the RSA key pair: the recipient verifies the PSS signature with the
sender's public key and only accepts that key if its fingerprint matches the one trusted on first
contact. A forged message signed with another key is therefore rejected even if the server is
malicious (`test_forged_rotation_proof_is_rejected`). Users can compare fingerprints in the CLI
(menu 5) and over another channel such as a phone call. The server is identified by its pinned
fingerprint. A different key raises `KeyPinningError` before any password is sent
(`test_changed_server_key_triggers_pinning_error`, demo step 9).

### Phase 4 — Integration & testing

#### P4.1 How are the modules integrated?

`client.Client` is the integration point. `register` creates the `KeyStore` and sends the public key
through `protocol.client_handshake` → `SecureChannel` to `server.SCSServer`, which validates it with
`auth.UserStore.register`. `send_message` gets the recipient's key (`get_public_key`), applies
TOFU (`KeyStore.check_trust`), builds the envelope with `protocol.build_envelope` (which uses
`block_cipher`, `public_key` and `hashing`) and sends it with a token checked by
`SessionManager.validate`. `fetch_messages` runs `protocol.open_envelope` for each stored envelope
and returns the verification report. `vault.Vault` combines `KeyStore` (owner key),
`public_key.wrap_key` (per-file key) and a pool of `block_cipher.EncryptionWorker` threads. Above
everything, `cli.py` and `demo.py` only call the `Client`/`Vault` APIs. Integration is tested with a
real server on an ephemeral port (`tests/test_integration.py`).

#### P4.2 What tests were conducted?

There are 184 automated pytest tests in 15 files, all passing (coverage 93%). **Unit tests** check every primitive against known vectors (FIPS-197
C.1/B, SHA-256 "abc", RFC 4231 HMAC). They also check security properties: tampering with ciphertext,
tag, nonce or AAD is detected; 1000 nonces are unique; wrong keys fail; signatures fail on modified
data; private keys are refused as public keys; files are not overwritten; lockout and token expiry
work with an injected clock. **Protocol tests** cover framing limits, pinning, and replayed, tampered
and reflected frames, plus tampering with every envelope field, stale/future timestamps and a body
digest mismatch. **Integration tests** cover two-way messaging; a wire capture proving that no
plaintext, password or token crosses the network; inbox tampering; replay (also after a client
restart); an impostor server; missing or forged tokens; sender spoofing; lockout over the network;
key rotation with in-flight messages; forged rotation proofs; and server limits. **Vault tests**
encrypt 10 files with 4 workers and compare hashes. An isolation test enforces the crypto layering.
**Regression tests** cover the fixes made after the phase reviews (registration validation,
interrupted rotation, archived vault keys, fetch limits, minimum key size). **From-scratch tests**
check AES-128, SHA-256 and RSA against FIPS-197, NIST and textbook vectors and against the library.
**CLI tests** drive every menu option through scripted input. **Attack tests** run
`scripts/attacks_demo.py` and require all 13 attacks to be blocked. Beyond pytest, `demo.py` was
run and a benchmark was taken.

#### P4.3 How does the suite secure internet services?

For **data in transit**, all client↔server traffic runs in a SecureChannel. The server's pinned RSA
key stops MITM. The RSA-OAEP exchange gives a fresh AES-256 session key per connection. AES-GCM frames
with `direction|seq` AAD stop eavesdropping, tampering, replay, reordering and reflection. The wire
capture test confirms nothing readable is sent. On top of that, messages are **end-to-end** encrypted
for the recipient and signed by the sender, so even the relay server cannot read or forge them. For
**data at rest**, the server stores only ciphertext envelopes and scrypt hashes
(`test_server_stores_only_ciphertext_and_hashes`), private keys are encrypted with the user's
password, and the vault encrypts files with per-file AES-256-GCM keys wrapped with RSA. For
**availability and abuse**, there is account lockout, token expiry, a 16 MB frame limit, a 1 MB
envelope limit, a 1000-message inbox limit and a 300-second idle timeout.

---

## 3. Traceability matrix

| User story | Requirements | Module / function | Tests |
|---|---|---|---|
| US-1 Encrypt messages with a block cipher | FR-1, FR-2, FR-3, FR-5 | `block_cipher.encrypt/decrypt/encrypt_file/decrypt_file`, `aes_from_scratch.aes128_encrypt_block` | `test_round_trip`, `test_same_plaintext_twice_differs`, `test_nonces_unique_over_many_calls`, `test_tampering_detected[*]`, `test_wrong_aad_detected`, `test_wrong_key_fails`, `test_file_round_trip`, `test_fips197_appendix_c1`, `test_50_random_blocks_match_pycryptodome` |
| US-2 Share keys using public key crypto | FR-6, FR-8, FR-18, FR-19 | `public_key.wrap_key/unwrap_key/hybrid_encrypt`, `protocol.build_envelope`, `protocol.client_handshake` | `test_oaep_round_trip`, `test_oaep_is_randomised`, `test_unwrap_with_wrong_key_fails`, `test_hybrid_round_trip`, `test_handshake_pins_and_encrypts`, `test_envelope_round_trip` |
| US-3 Verify integrity of received messages | FR-7, FR-9, FR-20 | `public_key.sign/verify`, `hashing.sha256_bytes/verify_hmac`, `protocol.open_envelope`, `Client.fetch_messages` | `test_sign_verify`, `test_modified_data_or_signature_fails`, `test_envelope_tampering_detected[*]`, `test_sha256_mismatch_detected`, `test_message_tampered_in_server_inbox_is_rejected`, `test_replayed_envelope_is_rejected_even_after_restart`, `test_hmac_verify_ok_and_fail` |
| US-4 Manage keys securely | FR-10 – FR-13 | `KeyStore.create/load_private/fingerprint/rotate/check_trust/retrust`, `public_key.fingerprint`, `Client.rotate_keys` | `test_wrong_password_cannot_load`, `test_private_key_file_is_not_plaintext_pem`, `test_fingerprint_stable`, `test_rotation_changes_fingerprint_and_archives`, `test_failed_rotation_restores_old_key`, `test_tofu_detects_changed_key`, `test_key_rotation_then_new_message_works`, `test_messages_in_flight_during_rotation_are_accepted`, `test_forged_rotation_proof_is_rejected` |
| US-5 Authenticate to the system | FR-14 – FR-17 | `UserStore.register/verify`, `SessionManager.create/validate`, `SCSServer.handle_command` | `test_duplicate_rejected`, `test_weak_password_rejected[*]`, `test_same_password_different_hashes`, `test_unknown_user_same_error_as_wrong_password`, `test_lockout_after_5_failures_and_unlock`, `test_session_token_valid_and_expires`, `test_requests_without_valid_token_refused`, `test_lockout_over_network`, `test_logout_invalidates_token` |
| US-6 Secure internet services | FR-18, FR-19, FR-21, FR-22, FR-4, NFR-4 | `protocol.SecureChannel`, `server.SCSServer`, `client.Client`, `vault.Vault`, `block_cipher.EncryptionWorker` | `test_wire_never_contains_plaintext`, `test_changed_server_key_triggers_pinning_error`, `test_replayed_and_tampered_frames_rejected`, `test_reflected_frame_rejected`, `test_server_stores_only_ciphertext_and_hashes`, `test_batch_encrypt_10_files_4_workers_and_decrypt`, `test_wrong_password_fails` (vault), `test_encryption_worker_many_items_several_threads` |

Functional requirement IDs (FR-x) and non-functional ones (NFR-x) are defined in `docs/requirements.md`.

---

## 4. Public API

### `scs.block_cipher`
| Signature | Description |
|---|---|
| `generate_key(bits: int = 256) -> bytes` | Random AES key (128/192/256 bits). |
| `encrypt(plaintext: bytes, key: bytes, aad: bytes = b"") -> dict` | AES-GCM with a fresh 12-byte nonce → `{nonce, ciphertext, tag}`. |
| `decrypt(blob: dict, key: bytes, aad: bytes = b"") -> bytes` | Verify the tag and decrypt; `IntegrityError` on failure. |
| `encrypt_file(path, key, out_path=None) -> Path` | Write the `SCS1` file (`magic|nonce|tag|ct`). |
| `decrypt_file(path, key, out_path=None, overwrite=False) -> Path` | Decrypt an `SCS1` file; never overwrites by default. |
| `class EncryptionWorker(threading.Thread)(plaintext_queue, ciphertext_queue, key=None)` | Fixed skeleton worker: items `(id, data[, key[, aad]])` → `WorkResult`. |
| `class WorkResult(NamedTuple)` | `(item_id, nonce, ciphertext, tag, error)`. |

### `scs.aes_from_scratch`
| Signature | Description |
|---|---|
| `aes128_encrypt_block(block16: bytes, key16: bytes) -> bytes` | Educational AES-128 single-block encryption. |
| `key_expansion(key16) -> list[list[int]]` | 44-word key schedule. |
| `sub_bytes`, `shift_rows`, `mix_columns`, `add_round_key` | Individual round steps on the 4×4 state. |
| `aes128_decrypt_block(block16, key16) -> bytes` | Inverse cipher; `inv_sub_bytes`, `inv_shift_rows`, `inv_mix_columns`. |

### `scs.sha256_from_scratch`
| Signature | Description |
|---|---|
| `sha256(data) -> bytes` / `sha256_hex(data) -> str` | Educational SHA-256 (FIPS 180-4). |
| `class SHA256(data=b"")` | Incremental `update` / `digest` / `hexdigest`, like `hashlib`. |
| `pad(message) -> bytes`, `compress(state, block) -> list[int]`, `K`, `H0` | Padding, one compression call, constants. |

### `scs.rsa_from_scratch`
| Signature | Description |
|---|---|
| `generate_keypair(bits=2048) -> (PrivateKey, PublicKey)` | Miller-Rabin primes, e = 65537. |
| `mod_pow`, `egcd`, `mod_inverse`, `is_probable_prime`, `generate_prime` | Number theory building blocks. |
| `encrypt_int` / `decrypt_int` / `decrypt_int_crt` | Textbook RSA; CRT decryption. |
| `encrypt_bytes` / `decrypt_bytes`, `sign` / `verify` | Short messages; hash-then-sign with the from-scratch SHA-256. |

### `scs.public_key`
| Signature | Description |
|---|---|
| `generate_keypair(bits: int = 2048) -> (RSAPrivateKey, RSAPublicKey)` | New RSA key pair (≥ 2048 bits). |
| `wrap_key(aes_key, public_key) -> bytes` / `unwrap_key(wrapped, private_key) -> bytes` | RSA-OAEP-SHA256. |
| `sign(data, private_key) -> bytes` / `verify(data, signature, public_key) -> bool` | RSA-PSS-SHA256. |
| `hybrid_encrypt(plaintext, public_key, aad=b"") -> dict` / `hybrid_decrypt(blob, private_key, aad=b"") -> bytes` | RSA-wrapped AES-256-GCM. |
| `fingerprint(public_key) -> str` | SHA-256 of DER, first 16 bytes as `AB:CD:...`. |
| `RSAPublicKey.to_pem() / from_pem(pem) / to_der()` | Public key wrapper (refuses private key material). |
| `RSAPrivateKey.to_pem(password) / from_pem(pem, password) / public_key()` | Private key wrapper, always exported encrypted. |

### `scs.hashing`
| Signature | Description |
|---|---|
| `sha256_bytes(data) -> str` / `sha256_file(path) -> str` | Hex SHA-256 (file read in 64 KB chunks). |
| `hmac_sha256(key, data) -> bytes` / `verify_hmac(key, data, tag) -> bool` | HMAC with constant-time verification. |
| `digests_equal(a, b) -> bool` | Constant-time digest comparison. |
| `md5_insecure(data) -> str` | MD5, for comparison only (broken). |

### `scs.key_management`
| Signature | Description |
|---|---|
| `KeyStore(base_dir, username)` | Key directory `<base_dir>/<username>/`. |
| `create(password, bits=2048) -> str` | Generate and store a key pair; returns its fingerprint. |
| `load_private(password) -> RSAPrivateKey` | `AuthenticationError` on a wrong password. |
| `public_key()`, `public_pem()`, `fingerprint()`, `exists()` | Own public key information. |
| `rotate(password) -> str` | New pair; old pair archived as `*.revoked.pem`. |
| `check_trust(user, key) -> "new"/"trusted"`, `retrust(user, key)`, `trusted_keys()`, `trusted_fingerprint(user)` | TOFU trust store. |

### `scs.auth`
| Signature | Description |
|---|---|
| `UserStore(path, max_attempts=5, lockout_seconds=60, clock=time.time)` | JSON user database. |
| `register(username, password, public_key_pem)` | Validate and store a new account. |
| `verify(username, password)` | Check a password; `AuthenticationError` / `AccountLockedError`. |
| `get_public_key(u)`, `set_public_key(u, pem, rotation=None)`, `get_rotation(u)`, `list_users()`, `exists(u)` | Public key directory. |
| `SessionManager(ttl=1800, clock=time.time)`: `create(u) -> token`, `validate(token) -> u`, `revoke(token)` | Expiring session tokens. |
| `check_password_policy(pw)`, `hash_password(pw, salt, params)` | Helpers. |

### `scs.protocol`
| Signature | Description |
|---|---|
| `send_frame(sock, obj)` / `recv_frame(sock) -> dict` | 4-byte big-endian length + JSON, 16 MB maximum. |
| `client_handshake(sock, pin_path) -> SecureChannel` / `server_handshake(sock, server_private) -> SecureChannel` | RSA-OAEP key exchange, pinning, key confirmation. |
| `SecureChannel.send(obj)` / `.recv() -> dict` | AES-GCM frames with sequence-number AAD. |
| `build_envelope(sender, recipient, body, sender_private, recipient_public) -> dict` | Encrypted and signed E2E envelope. |
| `open_envelope(env, recipient, recipient_private(s), sender_public(s), seen_ids, max_age=300) -> OpenedMessage` | Signature → unwrap → GCM → SHA-256 → replay/freshness checks. |
| `rotation_statement(user, old_pem, new_pem) -> bytes` | Canonical bytes signed during key rotation. |

### `scs.server`
| Signature | Description |
|---|---|
| `SCSServer(host, port, data_dir, passphrase=None, session_ttl=1800, lockout_seconds=60, idle_timeout=300)` | Threaded relay server. |
| `handle_command(req, peer) -> dict` | Dispatch one command. |
| `start_in_thread(**kwargs) -> (SCSServer, Thread)` | Background server (tests, demo). |

### `scs.client`
| Signature | Description |
|---|---|
| `Client(host, port, username, data_dir="data")` | One user's client. |
| `register(password) -> str`, `login(password) -> str`, `logout()` | Account operations. |
| `send_message(to, text) -> str` | Send an E2E envelope; returns the msg_id. |
| `fetch_messages(max_age=300) -> list[ReceivedMessage]` | Open the inbox with a verification report per message. |
| `rotate_keys(password) -> str` | Rotate and publish the dual-signed proof. |
| `contact_fingerprint(user) -> dict`, `retrust_contact(user)`, `list_users()` | Contacts. |

### `scs.vault`
| Signature | Description |
|---|---|
| `Vault(directory, keystore)` | Vault owned by a KeyStore. |
| `encrypt_files(paths, workers=4) -> list[VaultResult]` | Parallel encryption with EncryptionWorker threads. |
| `decrypt_file(path, password, out_dir=None) -> VaultResult` / `decrypt_all(password, out_dir=None)` | Decrypt and report SHA-256. |

### `scs.cli`
`python -m scs.cli server [--host --port --data]` · `python -m scs.cli client --user NAME [--host --port --data --message-max-age SECONDS]`

---

## 5. Test summary (real run)

Command: `pytest --cov=scs --cov-report=term-missing --junitxml=docs/test_results.xml`.
Full output: `docs/test_results.txt`. JUnit XML: `docs/test_results.xml`.

| Test file | Tests | What it covers |
|---|---|---|
| `tests/test_aes_from_scratch.py` | 11 | FIPS-197 vectors both directions, S-box and inverse, 50 random blocks vs library |
| `tests/test_attacks_demo.py` | 2 | All 13 attacks in `scripts/attacks_demo.py` are blocked |
| `tests/test_auth.py` | 29 | Registration rules, scrypt hashes, lockout, tokens |
| `tests/test_block_cipher.py` | 18 | AES-GCM round trip, tampering, nonces, files, EncryptionWorker |
| `tests/test_cli.py` | 3 | Every CLI menu option through scripted input, error reporting |
| `tests/test_hashing.py` | 8 | SHA-256 vectors, files, HMAC (RFC 4231) |
| `tests/test_integration.py` | 19 | Real server: messaging, wire capture, tampering, replay, pinning, rotation |
| `tests/test_isolation.py` | 2 | Only the three primitive modules import pycryptodome |
| `tests/test_key_management.py` | 9 | Encrypted key storage, rotation, TOFU |
| `tests/test_protocol.py` | 23 | Framing, handshake, envelopes, replay and freshness |
| `tests/test_public_key.py` | 14 | OAEP, PSS, hybrid encryption, key wrappers |
| `tests/test_regressions.py` | 13 | Fixes made after the phase reviews |
| `tests/test_rsa_from_scratch.py` | 9 | Worked example, Miller-Rabin, CRT, signatures, malleability, library keys |
| `tests/test_sha256_from_scratch.py` | 19 | NIST vectors, constants, padding boundaries, avalanche effect |
| `tests/test_vault.py` | 5 | Parallel vault encryption and decryption |
| **Total** | **184** | **184 passed, 0 failed** |

Line coverage of `scs/` (now including `cli.py`) is printed at the end of `docs/test_results.txt`.
The earlier run of the 146 tests that existed before the from-scratch, CLI and attack tests were
added gave 94 % coverage with `cli.py` excluded. Most remaining missed lines are defensive error
branches (socket errors, malformed frames from a misbehaving peer).

---

## 6. Benchmark (`scripts/benchmark.py`)

Machine: Intel64 Family 6 Model 183 · Windows 11 · Python 3.13.2 (13 December 2026,
`docs/benchmark_latest.txt`). Best of 3–5 runs, encryption only.

| Data size | AES-256-GCM encrypt | RSA-2048-OAEP encrypt (190-byte chunks) | SHA-256 | Hybrid RSA+AES encrypt |
|---|---|---|---|---|
| 1 KB | 0.033 ms | 0.3 ms (6 RSA ops) | 0.004 ms | 0.096 ms |
| 1 MB | 0.415 ms | 336.1 ms (5519 RSA ops) | 0.461 ms | 0.480 ms |
| 10 MB | 3.592 ms | 3406.8 ms (55189 RSA ops) | 4.142 ms | 3.587 ms |

| Single RSA-2048 operation | Time |
|---|---|
| OAEP unwrap (private key) | 0.48 ms |
| PSS sign 1 KB (private key) | 0.56 ms |
| Key pair generation | 145 ms (varies a lot between runs, since it depends on prime search) |

The benchmark also prints a second table comparing the from-scratch modules with the library
(AES-128 block, SHA-256 of 64 KB, RSA-2048 exponentiation and key generation) and the CRT speed-up.
Pure Python is hundreds to thousands of times slower than the C library for AES and SHA-256, which
is why the from-scratch code is for learning only.

**Interpretation:** AES-GCM runs at about 2.7 GB/s (AES-NI). RSA alone would take about 3.4 s for 10 MB
and can only process 190 bytes per operation. Hybrid encryption costs one RSA operation plus AES,
so it is only slightly slower than AES for large data. This is why SCS wraps a per-message AES key with RSA.

---

## 7. Security analysis

### Threats and countermeasures

| Threat | Mechanism that stops it | Evidence |
|---|---|---|
| **Eavesdropping** on the network | SecureChannel: AES-256-GCM frames under a per-connection key exchanged with RSA-OAEP. Messages are also E2E encrypted for the recipient. | `test_wire_never_contains_plaintext`, demo step 5 |
| **Tampering** with traffic or stored messages | GCM tags on frames and envelopes, the RSA-PSS signature over every envelope field, and the SHA-256 body digest | `test_tampered_frame_rejected`, `test_envelope_tampering_detected[*]`, `test_message_tampered_in_server_inbox_is_rejected`, demo step 7 |
| **Replay** | Frame sequence numbers + direction in the AAD; envelope `msg_id` persisted in `seen_ids.json`; 7-day freshness window (configurable) | `test_replayed_and_tampered_frames_rejected`, `test_reflected_frame_rejected`, `test_replayed_envelope_is_rejected_even_after_restart`, `test_stale_and_future_messages_rejected`, demo step 8 |
| **Man-in-the-middle** | Server key pinned on first use (`KeyPinningError`) plus key confirmation. Contact keys checked with TOFU; rotation accepted only with a dual-signed proof | `test_pinning_detects_different_server_key`, `test_changed_server_key_triggers_pinning_error`, `test_unvouched_key_change_is_refused`, `test_forged_rotation_proof_is_rejected`, demo step 9 |
| **Online password guessing** | Lockout after 5 failures for 60 s; identical errors and timing for unknown users; password policy | `test_lockout_after_5_failures_and_unlock`, `test_lockout_over_network`, demo step 4 |
| **Stolen server database** | Only salted scrypt hashes (memory-hard) and E2E ciphertext are stored. The server key file is encrypted. No private user keys on the server. | `test_password_not_stored_in_clear`, `test_server_stores_only_ciphertext_and_hashes` |
| **Stolen laptop** | Private key encrypted (PKCS#8 + scrypt + AES-256); vault files encrypted with RSA-wrapped AES-256-GCM keys; tokens only in memory | `test_private_key_file_is_not_plaintext_pem`, `test_wrong_password_cannot_load`, vault `test_wrong_password_fails` |
| Sender spoofing by a logged-in user | Server checks `envelope.from` against the token's user; recipient checks the PSS signature | `test_cannot_send_as_someone_else`, `test_wrong_sender_key_fails_signature` |
| Session hijacking / missing auth | 256-bit random tokens, 30-minute TTL, logout, token required for every command except register/login | `test_requests_without_valid_token_refused`, `test_session_token_valid_and_expires`, `test_logout_invalidates_token` |
| Weak cryptographic constructions (nonce reuse, unpadded RSA) | Fresh random nonce for every GCM encryption; RSA only with OAEP and PSS padding | `scripts/attacks_demo.py` (nonce reuse leaks the second plaintext, textbook RSA is malleable, OAEP rejects the same trick), `test_textbook_rsa_is_malleable` |
| Resource exhaustion | 16 MB frame limit, 1 MB envelope limit, 1000-message inbox limit, 300 s idle timeout, scrypt outside the global lock | `test_oversized_and_malformed_frames_rejected`, `test_oversized_envelope_refused`, `test_idle_connection_is_dropped` |

### Honest limitations

- **TOFU instead of a certificate authority.** The first contact with a user or server is trusted blindly. An attacker present during that first connection could substitute keys. Mitigation: compare fingerprints out of band (CLI menu 5).
- **No forward secrecy.** Session keys are wrapped with the server's long-term RSA key, and message keys with the recipient's long-term key. If a private key and recorded traffic are both stolen later, old traffic can be decrypted. Ephemeral (EC)DH as in TLS 1.3 or the Signal double ratchet would fix this.
- **Single server**, JSON files instead of a database, and no horizontal scaling. Messages leave the inbox only after the client acknowledges them; a message redelivered after a crash is reported as a replay.
- **CLI only**, with no GUI. Passwords are typed with `getpass`.
- Lockout reveals that an account exists after 5 attempts. Usernames are visible to logged-in users.
- Metadata (who talks to whom, and when) is visible to the server.
- `trusted_keys.json` and `seen_ids.json` are not integrity-protected against local malware.
- Files are processed fully in memory (fine for tens of MB). There is no streaming encryption.
- The educational AES-128, SHA-256 and RSA modules are not constant-time and are never used for real data.

### Future work

Ephemeral ECDH (X25519) for forward secrecy and Ed25519 signatures; a small CA or a key transparency
log instead of TOFU; acknowledged delivery and offline queues in SQLite; streaming chunked AEAD
for large files; pruning of seen message IDs; multi-device support; a GUI or web client; replacing the
pycryptodome internals with the hand-written modules (already isolated in three modules).

---

## 8. Skeleton bugs and fixes (summary of `docs/reviews/skeleton-review.md`)

The original `legacy/skeleton_original.py` crashed on the second item with
`TypeError: encrypt() can only be called after initialization or an update()`, and its single output
could not be decrypted.

| # | Bug | Fix |
|---|---|---|
| 1 | One EAX cipher object reused for all items: nonce reuse (pycryptodome refuses it) | New cipher object + random nonce per item (`block_cipher.encrypt`) |
| 2 | Nonce never output | Output `WorkResult(item_id, nonce, ciphertext, tag, error)` |
| 3 | Random key private to each thread: nothing decryptable | Key passed in by the caller or per item (the vault uses one RSA-wrapped key per file) |
| 4 | `queue` not imported; no error handling, so one bad item silently kills the thread | Import added; try/except produces an error result per item |
| 5 | EAX, inconsistent with the suite; results not tied to inputs | AES-GCM via the shared helper; `item_id` and optional AAD |

The class name, `threading.Thread` subclassing, two-queue design and `None` sentinel are unchanged.
Fixed in commit `18c3cb7`, tested by `test_encryption_worker_*`, and used by `Vault.encrypt_files`.

---

## 9. Git history and tags

See the end of this document (appended after the final merge so that it is complete).

---

## 10. Code reviews

- [Phase 1 review — design](reviews/phase-1-review.md)
- [Phase 2 review — crypto modules](reviews/phase-2-review.md)
- [Skeleton review — EncryptionWorker](reviews/skeleton-review.md)
- [Phase 3 review — key management & authentication](reviews/phase-3-review.md)
- [Phase 4 review — integration & testing](reviews/phase-4-review.md)

Other artifacts: `docs/architecture.md`, `docs/requirements.md`, `docs/diagrams/*.mmd`,
`docs/demo_output.txt`, `docs/attacks_output.txt`, `docs/test_results.txt`, `docs/test_results.xml`,
`docs/benchmark_latest.txt`.

---

## Appendix — Git history (section 9)

Output of `git log --oneline --graph --all`, taken right after the final merge. The commit that
adds this appendix is tagged `v1.0`.

```
*   b68ed10 Merge branch 'phase-4-integration'
|\  
| * 4360623 docs: add HANDOFF document for report and presentations
| * e0bbcf5 docs: save demo output and test results with coverage
| * cd7b775 docs: add phase 4 code review
| * bbbb19c docs: document key rotation proof in architecture
| * 9a8040d docs: write README with setup, usage and feature table
| * 70e5a1c fix: drop idle connections and cap envelope size on the server
| * 8c491f6 feat: add benchmark script comparing AES-GCM, RSA-OAEP and SHA-256
| * daa46c4 feat: add scripted end-to-end demo with attack scenarios
| * d1795db fix: accept messages in flight across key rotation (dual-signed rotation proof, keep revoked keys)
| * efe7e23 feat: add interactive CLI for server and client
| * 2ba07cf test: add end-to-end integration tests (wire capture, tamper, replay, pinning, rotation)
| * f238a98 feat: implement encrypted vault using EncryptionWorker thread pool
| * 78056bb feat: implement client API with TOFU, rotation following and persistent replay cache
| * 68770bc feat: implement threaded relay server with token-protected commands
| * a67d0b5 feat: store signed key-rotation proofs in the user directory
| * 7b2eb17 feat: implement framing, SecureChannel handshake and signed E2E envelopes
|/  
*   50a4b2a Merge branch 'phase-3-keys-auth'
|\  
| * cf5f114 docs: add phase 3 code review
| * 52b396e fix: restore previous key pair if rotation fails midway
| * 2839742 fix: validate credential types and run scrypt outside the user-store lock
| * 01be864 test: cover registration rules, salted hashes, lockout and token expiry
| * 0172b51 feat: implement UserStore (scrypt, policy, lockout) and SessionManager
| * 666b4ba test: cover key storage, wrong password, rotation and TOFU
| * a94c4dd feat: implement KeyStore with encrypted private keys, rotation and TOFU trust
|/  
*   f1c610d Merge branch 'phase-2-crypto-modules'
|\  
| * 2201a63 docs: add skeleton review and phase 2 code review
| * fa8cd3d fix: never overwrite an existing file when decrypting
| * 0a2705f fix: refuse private key material in RSAPublicKey.from_pem
| * be0b80c chore: add pyproject with pytest and coverage configuration
| * 9ce8a1b test: enforce crypto isolation rule
| * cc6bd2c feat: implement RSA-2048 OAEP/PSS/hybrid public key module with key wrappers
| * 852a539 feat: add educational from-scratch AES-128 verified against FIPS-197
| * 4ea03dd test: cover AES-GCM tampering, nonce uniqueness, files and EncryptionWorker
| * 18c3cb7 fix: rewrite skeleton EncryptionWorker (per-item nonce, output nonce, caller key, error results, GCM)
| * 5020f71 feat: implement hashing module (SHA-256, HMAC, insecure MD5)
| * 710d302 feat: add exception hierarchy
|/  
*   9157749 Merge branch 'phase-1-design'
|\  
| * 9ebdb12 docs: add phase 1 code review
| * 251a0b6 fix: persist seen message IDs and make freshness window configurable
| * f1e55b5 fix: add explicit key confirmation to handshake and define canonical JSON for signatures
| * 8c11b78 fix: normalise line endings with .gitattributes for cross-platform checkouts
| * abafff3 docs: add functional/non-functional requirements and user stories
| * e3f7bbd docs: add architecture document with embedded diagrams
| * ef5d6df docs: add Mermaid component, class and sequence diagrams
| * 678ae49 feat: add package skeleton with module responsibilities
|/  
* e0fee55 chore: initial repository setup with provided skeleton code
```

Tags:

| Tag | Meaning |
|---|---|
| `v0.1-phase1` | Phase 1: design and planning (`9157749`) |
| `v0.2-phase2` | Phase 2: crypto modules (`f1c610d`) |
| `v0.3-phase3` | Phase 3: key management and authentication (`50a4b2a`) |
| `v1.0` | Release 1.0: all four phases complete (this commit) |

Branches: `main`, `phase-1-design`, `phase-2-crypto-modules`, `phase-3-keys-auth`, `phase-4-integration`. Each was merged with `--no-ff`.

### Revision after the phase reviews (branch `khm`)

After release 1.0 the team audited the code again and made the following commits on the `khm`
branch (oldest first, from `git log --oneline main..khm`):

```
e2a840d added validation for registeration inputs before generating keys
4d65074 added a a recoverable rotation mechanism using an encrypted recovery journal
b9ab80f fixed indentation errors
4b554ee added fixes to vault file
376e11c removed hardcoded passphrase
2794abf now user store maintains the most recent 32 rotation statements.
4f9eeea fix : Minimum RSA key-size validation is now enforced by both public-key and private-key wrappers.
13d5581 increased the time for offline users from 5 minutes to 7 days
d33ac5f added logout function in the cli
b5ef12a demo nowgenerate temporary random passphrases and avoid printing session-token fragments.
586acf9 improved tests and added test regressions
318c501 all tests work
41e9230 updated all .md files
```

Later commits add the from-scratch SHA-256 and RSA modules, AES-128 decryption, the CLI tests,
the attack demo and the submission script. Run `git log --oneline --graph --all` for the full,
current history.
