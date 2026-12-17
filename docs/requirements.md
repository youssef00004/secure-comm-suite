# Requirements — Secure Communication Suite

## 1. Functional requirements

| ID | Requirement | Module |
|---|---|---|
| FR-1 | Encrypt and decrypt arbitrary byte strings with AES-256-GCM, using a fresh random 96-bit nonce for every encryption, with optional associated data. | `block_cipher` |
| FR-2 | Detect any modification of ciphertext, tag, nonce or associated data and raise `IntegrityError`. | `block_cipher` |
| FR-3 | Encrypt/decrypt files using the `SCS1` file format (magic, nonce, tag, ciphertext). | `block_cipher` |
| FR-4 | Encrypt many items in parallel with the (fixed) `EncryptionWorker` thread; per-item failures are reported, not swallowed. | `block_cipher`, `vault` |
| FR-5 | Provide an educational from-scratch AES-128 block encryption and decryption that matches FIPS-197. | `aes_from_scratch` |
| FR-6 | Generate RSA-2048 key pairs; wrap/unwrap AES keys with RSA-OAEP (SHA-256). | `public_key` |
| FR-7 | Sign and verify data with RSA-PSS (SHA-256). | `public_key` |
| FR-8 | Hybrid-encrypt arbitrary data for an RSA public key. | `public_key` |
| FR-9 | Compute SHA-256 of bytes and of files (streamed, 64 KB chunks) and HMAC-SHA256 with constant-time verification. | `hashing` |
| FR-10 | Show public-key fingerprints (SHA-256 of DER, `AB:CD:..` format). | `public_key`, `key_management` |
| FR-11 | Store each user's private key encrypted with their password (PKCS#8 + scrypt + AES-256). | `key_management` |
| FR-12 | Stage an encrypted rotation journal, publish with dual signatures and expected old key, reconcile interrupted updates, and archive the old pair as `*.revoked.pem`. | `key_management`, `client`, `server` |
| FR-13 | Remember contacts' key fingerprints on first use (TOFU) and refuse a changed key until explicitly re-trusted or validated by a continuous dual-signed rotation chain of up to 32 recent links. | `key_management` |
| FR-14 | Register users with username rules (`^[a-z0-9_]{3,20}$`) and a password policy (≥ 8 chars, ≥ 1 letter, ≥ 1 digit); reject duplicates. | `auth` |
| FR-15 | Store passwords only as salted scrypt hashes; verify in constant time. | `auth` |
| FR-16 | Lock an account for 60 s after 5 consecutive failed logins. | `auth` |
| FR-17 | Issue random session tokens valid for 30 minutes; all commands except register/login require a valid token. | `auth`, `server` |
| FR-18 | Protect every client↔server connection with a SecureChannel: server key pinned on first use, RSA-OAEP session key, AES-GCM frames with sequence numbers. | `protocol` |
| FR-19 | Send end-to-end encrypted, signed message envelopes that the server cannot read. | `protocol`, `client` |
| FR-20 | On receipt, verify signature, decrypt, check SHA-256 of the body, reject replays (seen `msg_id`) and stale messages (default > 7 days, configurable); require a timezone-aware timestamp and report the result. | `protocol`, `client` |
| FR-21 | Server provides a public-key directory, user list and per-user inbox (bounded fetch, authenticated acknowledgement removes processed envelopes). | `server` |
| FR-22 | Encrypt files into a vault: per-file AES key wrapped with the owner's RSA public key; decrypt with the owner's password using current or archived private keys; show matching SHA-256 hashes; keep original plaintext copies. | `vault` |
| FR-23 | CLI menu exposing all of the above; passwords read with `getpass`. | `cli` |
| FR-24 | Scripted, non-interactive demo of the full scenario including attacks. | `demo.py` |
| FR-25 | Provide an educational from-scratch SHA-256 that matches the NIST example vectors and `hashlib`. | `sha256_from_scratch` |
| FR-26 | Provide educational from-scratch textbook RSA: Miller-Rabin prime generation, key generation, CRT decryption, signing and verification. | `rsa_from_scratch` |
| FR-27 | Demonstrate attacks (impersonation, key substitution, eavesdropping, frame tampering/replay/reflection, vault tampering, password guessing, offline cracking, token guessing, nonce reuse, RSA malleability) and show that each is blocked. | `scripts/attacks_demo.py` |

## 2. Non-functional requirements

| ID | Category | Requirement |
|---|---|---|
| NFR-1 | Security | Use only vetted modern primitives for real traffic (AES-GCM, RSA-OAEP/PSS, SHA-256, scrypt). No ECB, no MD5, no unsalted hashes for passwords; use fresh random 96-bit nonces with negligible collision risk at project volumes. |
| NFR-2 | Security | Do not log passwords, private keys, full session tokens or message plaintext in normal server operation. |
| NFR-3 | Security | Ordinary unknown-user and wrong-password login failures share an error; registration, directory and lockout can reveal account existence. |
| NFR-4 | Security | Honest clients send encrypted message bodies; the server does not receive user private keys. Metadata remains visible. |
| NFR-5 | Maintainability | Only `block_cipher`, `public_key`, `hashing` import the crypto library (enforced by a test). |
| NFR-6 | Performance | Encrypting a 10 MB file with AES-GCM takes well under 1 s on a laptop; the vault encrypts files in parallel. |
| NFR-7 | Portability | Designed for Windows, macOS and Linux with Python 3.10+; the original test evidence is from Windows. |
| NFR-8 | Usability | Short, clear success/failure lines in the CLI; fingerprints displayed in a readable format. |
| NFR-9 | Quality | Automated pytest suite including scripted CLI tests, ≥ 85 % line coverage of `scs/`. |
| NFR-10 | Process | Git with one branch per phase, `--no-ff` merges, tags and a written code review per phase; later fixes on the `khm` revision branch. |

## 3. User stories and acceptance criteria

### US-1 — Encrypt messages with a block cipher
*As a user, I want my messages encrypted with a strong block cipher so that nobody else can read them.*
- AC1: Encrypting the same plaintext twice gives different ciphertexts (fresh nonce).
- AC2: Decryption with the right key returns the original plaintext; any modification raises `IntegrityError`.
- AC3: Files can be encrypted and decrypted round-trip.
- AC4: The from-scratch AES-128 encrypts and decrypts the FIPS-197 example correctly.
- Requirements: FR-1, FR-2, FR-3, FR-5.

### US-2 — Share keys using public key cryptography
*As a user, I want session keys to be exchanged with public key cryptography so that we never share a secret in advance.*
- AC1: Each message uses a fresh AES-256 key wrapped with the recipient's RSA public key (OAEP).
- AC2: Only the holder of the matching private key can unwrap it.
- Requirements: FR-6, FR-8, FR-18, FR-19.

### US-3 — Verify the integrity of received messages
*As a recipient, I want to know that a message was not altered and really comes from the sender.*
- AC1: The CLI shows `signature_ok`, `integrity_ok`, `fresh` for each message.
- AC2: A message modified on the server is rejected.
- AC3: A replayed message is rejected.
- Requirements: FR-7, FR-9, FR-20.

### US-4 — Manage keys securely
*As a user, I want my keys generated, stored and rotated safely.*
- AC1: The private key file is encrypted; a wrong password cannot load it.
- AC2: I can display my own and my contacts' fingerprints.
- AC3: After rotation my fingerprint changes, the old key is archived, and messaging keeps working.
- AC4: A changed contact key is refused unless dual-signed continuity is verified or the user explicitly re-trusts it.
- Requirements: FR-10 – FR-13.

### US-5 — Authenticate to the system
*As a user, I want to log in with a password so that only I can use my account.*
- AC1: Weak passwords and duplicate usernames are refused at registration.
- AC2: Wrong password and unknown user give the same error.
- AC3: After 5 failures the account is locked for 60 seconds.
- AC4: Session tokens expire; requests without a valid token are refused.
- Requirements: FR-14 – FR-17.

### US-6 — Secure internet services
*As a user, I want communication with the server and my stored files to be protected.*
- AC1: The raw bytes on the network never contain the message plaintext.
- AC2: A different server key is detected (`KeyPinningError`).
- AC3: The server stores encrypted message bodies and salted password hashes, plus readable metadata and public keys.
- AC4: Vault files decrypt to byte-identical originals (matching SHA-256).
- Requirements: FR-18, FR-19, FR-21, FR-22, NFR-4.
