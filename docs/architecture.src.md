# Architecture — Secure Communication Suite

## 1. Overview

The Secure Communication Suite (SCS) is a Python 3.10+ command-line application made of a TCP relay
server and any number of clients. Users register with a password and an RSA key pair, log in to get a
session token, and exchange messages that are **end-to-end encrypted and signed**: the server only
relays and stores ciphertext. Every client↔server connection is additionally protected by a
**SecureChannel** (RSA-OAEP key exchange with a pinned server key, then AES-256-GCM frames with
sequence numbers). Files can be stored in an **encrypted vault** (data at rest) that encrypts several
files in parallel with the fixed `EncryptionWorker` thread from the provided skeleton.

## 2. Layering and the crypto isolation rule

```
cli.py / demo.py
      │
client.py ── server.py           (application / services)
      │          │
key_management.py  auth.py  vault.py  protocol.py   (security services)
      │
block_cipher.py  public_key.py  hashing.py           (crypto primitives — the ONLY modules that import pycryptodome)
```

Only `block_cipher.py`, `public_key.py` and `hashing.py` import `Crypto`. RSA keys leave
`public_key.py` only as `RSAPublicKey` / `RSAPrivateKey` wrapper objects. This means the library
internals can later be replaced by hand-written AES/RSA/SHA-256 by touching three files only. A test
(`tests/test_isolation.py`) enforces the rule. `auth.py` uses `hashlib.scrypt` from the standard
library, and any module may use `secrets` for randomness.

## 3. Component diagram

{{component.mmd}}

## 4. Class diagram

{{class.mmd}}

## 5. Cryptographic techniques

| Purpose | Technique | Where |
|---|---|---|
| Confidentiality + integrity of data | AES-256-GCM (AEAD), 96-bit random nonce per encryption | `block_cipher.py` |
| Teaching the block cipher internals | AES-128 encryption and decryption from scratch, checked against FIPS-197 | `aes_from_scratch.py` |
| Teaching the hash internals | SHA-256 from scratch, checked against the NIST vectors and `hashlib` | `sha256_from_scratch.py` |
| Teaching the public key internals | Textbook RSA from scratch: Miller-Rabin, extended Euclid, CRT | `rsa_from_scratch.py` |
| Key transport | RSA-2048 OAEP with SHA-256 | `public_key.wrap_key` |
| Origin authentication / non-repudiation | RSA-PSS with SHA-256 | `public_key.sign` / `verify` |
| Integrity digests | SHA-256, HMAC-SHA256 | `hashing.py` |
| Password storage | scrypt (N=2^14, r=8, p=1), 16-byte salt, constant-time compare | `auth.UserStore` |
| Private key at rest | PKCS#8, scrypt + AES-256-CBC (pycryptodome `scryptAndAES256-CBC`) | `public_key.RSAPrivateKey.to_pem` |
| Key identity | SHA-256 fingerprint of DER public key, TOFU trust store | `public_key.fingerprint`, `KeyStore` |
| Transport security | RSA-OAEP handshake, pinned server key, AES-GCM frames, sequence-number AAD | `protocol.SecureChannel` |
| Replay protection | message IDs + 7-day configurable freshness window; frame sequence numbers | `protocol.open_envelope`, `SecureChannel` |

## 6. Handshake (data in transit)

The server proves possession of the pinned private key by sending the first encrypted frame
(`handshake_ok`): only the holder of the private key could have unwrapped the session key. The AAD
of each frame contains the direction (`c2s`/`s2c`) as well as the sequence number so that a frame
cannot be reflected back to its sender (both directions start counting at 0).

{{handshake.mmd}}

## 7. Sending and receiving a message (end-to-end)

Envelope format:

```
{ "msg_id": uuid4, "from": "alice", "to": "bob", "timestamp": ISO-8601 UTC,
  "wrapped_key": RSA-OAEP(bob_pub, aes_key),
  "nonce", "ciphertext", "tag",            # AES-GCM of payload, AAD = msg_id|from|to|timestamp
  "signature": RSA-PSS(alice_priv, canonical JSON of all fields above) }
payload = JSON {"body": "...", "sha256": sha256(body)}
```

*Canonical JSON* means `json.dumps(fields, sort_keys=True, separators=(",", ":"))` over every field
except `signature`, with bytes base64-encoded. Both sides must produce byte-identical input to the
signature, independent of dictionary order.

{{send_receive.mmd}}

**Replay and freshness.** Replay protection does not rely on the clock alone: every client keeps the
IDs of messages it has opened in `data/clients/<user>/seen_ids.json`, so a replayed envelope is
rejected even after the client restarts. The default freshness window is seven days (`max_age`, default 604800 s), configurable from the CLI with `--message-max-age`. A future timestamp more than 60 seconds ahead or a timezone-less timestamp is refused. The server returns bounded batches (4 MiB of JSON before channel encryption) without removing them. The client acknowledges processed envelopes by SHA-256 of their canonical JSON; the server deletes only matching envelopes for that authenticated recipient. Interrupted fetches remain queued. A crash after replay-cache persistence but before presentation is still a limitation; this is not exactly-once delivery.

**Key rotation.** The client stages an encrypted journal containing both pairs, then submits a dual-signed rotation statement with the expected old public key. The server verifies both signatures and conditionally updates the directory. Only after a confirmed update does the client archive the old pair and install the new one. If the reply is lost or local installation is interrupted, the journal remains and the next login reconciles against the server's published key. Contacts verify a chain of up to 32 recent rotation statements from their trusted key; changes beyond that require manual re-trust. Old encrypted private keys remain available to decrypt pending messages and existing vault files. This assumes a single active client process per local account and does not provide secure revocation of compromised historical signing keys.

The normal server requires an explicit passphrase (environment variable or CLI prompt). Vault encryption creates copies; plaintext originals and decrypted exports remain readable.

## 8. Registration and login

{{register_login.mmd}}

## 9. Data at rest

| Location | Content | Protection |
|---|---|---|
| `data/server/server_private.pem` | server RSA key | PKCS#8 encrypted with a required server passphrase |
| `data/server/users.json` | users, salts, scrypt hashes, public keys | no plaintext passwords |
| `data/server/inbox/<user>.json` | pending envelopes | encrypted message body; routing metadata readable |
| `data/clients/<user>/private.pem` | user RSA key | PKCS#8 + scrypt + AES-256 |
| `data/clients/<user>/trusted_keys.json` | contact fingerprints (TOFU) | integrity-relevant, not secret |
| `data/clients/<user>/server_fingerprint.txt` | pinned server key | MITM defence |
| `data/clients/<user>/seen_ids.json` | IDs of opened messages | replay defence across restarts |
| `data/clients/<user>/pending_rotation.json` | encrypted old/new private PEMs and public keys | recovery journal, removed after reconciliation |
| `*.scs` vault files | `SCSV` header + RSA-wrapped per-file key + AES-GCM ciphertext | AES-256-GCM |

## 10. Concurrency

* `server.py` uses `socketserver.ThreadingTCPServer` — one thread per connection; a single
  `threading.Lock` guards inbox files; the user store has its own `RLock`.
* `vault.py` uses a pool of `EncryptionWorker` threads fed through a `queue.Queue`; a `None`
  sentinel per worker stops the pool.
