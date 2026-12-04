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
| Teaching the block cipher internals | AES-128 from scratch, checked against FIPS-197 | `aes_from_scratch.py` |
| Key transport | RSA-2048 OAEP with SHA-256 | `public_key.wrap_key` |
| Origin authentication / non-repudiation | RSA-PSS with SHA-256 | `public_key.sign` / `verify` |
| Integrity digests | SHA-256, HMAC-SHA256 | `hashing.py` |
| Password storage | scrypt (N=2^14, r=8, p=1), 16-byte salt, constant-time compare | `auth.UserStore` |
| Private key at rest | PKCS#8, scrypt + AES-256-CBC (pycryptodome `scryptAndAES256-CBC`) | `public_key.RSAPrivateKey.to_pem` |
| Key identity | SHA-256 fingerprint of DER public key, TOFU trust store | `public_key.fingerprint`, `KeyStore` |
| Transport security | RSA-OAEP handshake, pinned server key, AES-GCM frames, sequence-number AAD | `protocol.SecureChannel` |
| Replay protection | message IDs + 5-minute freshness window; frame sequence numbers | `protocol.open_envelope`, `SecureChannel` |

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
rejected even after the client restarts. The 5-minute freshness window (`max_age`, default 300 s) is
a parameter of `open_envelope`, because a recipient who was offline for longer than the window would
otherwise lose legitimate messages. The demo and the tests use the default.

**Key rotation.** When a user rotates, the client signs
`{"type":"key_rotation","user","old_public_key","new_public_key"}` with **both** the old and the new
private key and uploads it with the new public key (`update_public_key`, which also requires the
password). The server copies `old_public_key` from its own records. A contact who trusted the old key
verifies both signatures and moves its trust to the new key automatically. A contact who already
trusts the new key also accepts messages that were signed with the old key just before the rotation.
The rotating user keeps the archived private keys loaded, so messages that were already encrypted to
the old key can still be read. A malicious server cannot produce the new-key signature, so it cannot
use this path to slip in a key of its own (`test_forged_rotation_proof_is_rejected`).

## 8. Registration and login

{{register_login.mmd}}

## 9. Data at rest

| Location | Content | Protection |
|---|---|---|
| `data/server/server_private.pem` | server RSA key | PKCS#8 encrypted with a server passphrase |
| `data/server/users.json` | users, salts, scrypt hashes, public keys | no plaintext passwords |
| `data/server/inbox/<user>.json` | pending envelopes | end-to-end ciphertext — server cannot read |
| `data/clients/<user>/private.pem` | user RSA key | PKCS#8 + scrypt + AES-256 |
| `data/clients/<user>/trusted_keys.json` | contact fingerprints (TOFU) | integrity-relevant, not secret |
| `data/clients/<user>/server_fingerprint.txt` | pinned server key | MITM defence |
| `data/clients/<user>/seen_ids.json` | IDs of opened messages | replay defence across restarts |
| `*.scs` vault files | `SCSV` header + RSA-wrapped per-file key + AES-GCM ciphertext | AES-256-GCM |

## 10. Concurrency

* `server.py` uses `socketserver.ThreadingTCPServer` — one thread per connection; a single
  `threading.Lock` guards the user store and inbox files.
* `vault.py` uses a pool of `EncryptionWorker` threads fed through a `queue.Queue`; a `None`
  sentinel per worker stops the pool.
