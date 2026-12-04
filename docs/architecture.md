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

```mermaid
flowchart TB
    subgraph Client["Client side (one per user)"]
        CLI["cli.py<br/>input() menu"]
        DEMO["demo.py"]
        CL["client.py<br/>Client API"]
        KS["key_management.py<br/>KeyStore + TOFU"]
        VA["vault.py<br/>encrypted files at rest"]
    end
    subgraph Server["Server side"]
        SV["server.py<br/>ThreadingTCPServer relay"]
        AU["auth.py<br/>UserStore + SessionManager"]
        INB[("data/server/inbox/*.json<br/>ciphertext only")]
        USR[("data/server/users.json<br/>scrypt hashes + public keys")]
    end
    subgraph Shared["Shared"]
        PR["protocol.py<br/>framing, SecureChannel, envelopes"]
        EX["exceptions.py"]
    end
    subgraph Crypto["Crypto primitives (only modules allowed to import pycryptodome)"]
        BC["block_cipher.py<br/>AES-256-GCM + EncryptionWorker"]
        PK["public_key.py<br/>RSA-2048 OAEP / PSS / hybrid"]
        HA["hashing.py<br/>SHA-256 / HMAC / MD5 (insecure)"]
        AFS["aes_from_scratch.py<br/>educational AES-128"]
    end
    CLI --> CL
    DEMO --> CL
    CLI --> VA
    CL --> KS
    CL --> PR
    VA --> BC
    VA --> KS
    KS --> PK
    PR --> BC
    PR --> PK
    PR --> HA
    CL <-->|"TCP, encrypted frames"| SV
    SV --> PR
    SV --> AU
    SV --> INB
    AU --> USR
```

Source: `docs/diagrams/component.mmd`

## 4. Class diagram

```mermaid
classDiagram
    class RSAPublicKey {
        +to_pem() bytes
        +from_pem(pem) RSAPublicKey$
        +to_der() bytes
    }
    class RSAPrivateKey {
        +public_key() RSAPublicKey
        +to_pem(password) bytes
        +from_pem(pem, password) RSAPrivateKey$
    }
    class EncryptionWorker {
        +in_queue: Queue
        +out_queue: Queue
        +key: bytes
        +run()
    }
    class KeyStore {
        +base_dir: Path
        +username: str
        +create(password)
        +exists() bool
        +load_private(password) RSAPrivateKey
        +public_key() RSAPublicKey
        +fingerprint() str
        +rotate(password) str
        +check_trust(user, key) str
        +retrust(user, key)
    }
    class UserStore {
        +path: Path
        +register(username, password, public_key_pem)
        +verify(username, password)
        +get_public_key(username) str
        +set_public_key(username, pem)
        +list_users() list
    }
    class SessionManager {
        +ttl: float
        +create(username) str
        +validate(token) str
        +revoke(token)
    }
    class SecureChannel {
        +sock: socket
        +session_key: bytes
        +client_handshake(sock, pin_path)$ SecureChannel
        +server_handshake(sock, server_key)$ SecureChannel
        +send(obj)
        +recv() dict
    }
    class Client {
        +register(password)
        +login(password)
        +send_message(to, text)
        +fetch_messages() list
        +rotate_keys(password)
        +contact_fingerprint(user) str
    }
    class SCSServer {
        +users: UserStore
        +sessions: SessionManager
        +handle_command(req) dict
    }
    class Vault {
        +encrypt_files(paths, workers) list
        +decrypt_file(path, password) Path
    }
    RSAPrivateKey --> RSAPublicKey
    KeyStore --> RSAPrivateKey
    KeyStore --> RSAPublicKey
    Client --> KeyStore
    Client --> SecureChannel
    SCSServer --> UserStore
    SCSServer --> SessionManager
    SCSServer --> SecureChannel
    Vault --> KeyStore
    Vault --> EncryptionWorker
```

Source: `docs/diagrams/class.mmd`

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

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant S as Server
    C->>S: TCP connect
    S->>C: hello {server_public_key PEM}
    C->>C: fp = SHA-256(DER(server key))
    alt first connection
        C->>C: pin fp in data/clients/<user>/server_fingerprint.txt
    else pinned fp differs
        C-->>S: close connection
        Note over C: raise KeyPinningError (possible MITM)
    end
    C->>C: K = random 256-bit session key
    C->>S: key_exchange {RSA-OAEP(server_pub, K)}
    S->>S: K = RSA-OAEP-decrypt(server_priv)
    Note over C,S: every later frame = AES-GCM(K, nonce, AAD = direction|seq)
    S->>C: frame seq=0 (s2c) {"type": "handshake_ok"}  (key confirmation)
    C->>C: decrypt OK => server holds the pinned private key
    C->>S: frame seq=0 (c2s) first command
    Note over C,S: receiver rejects repeated / out-of-order seq (ReplayError)
```

Source: `docs/diagrams/handshake.mmd`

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

```mermaid
sequenceDiagram
    autonumber
    participant A as Alice (client)
    participant S as Server
    participant B as Bob (client)
    A->>S: get_public_key("bob") [token]
    S->>A: bob public key PEM
    A->>A: TOFU check of bob fingerprint
    A->>A: payload = {body, sha256(body)}
    A->>A: K = fresh AES-256 key, wrapped = RSA-OAEP(bob_pub, K)
    A->>A: nonce, ct, tag = AES-GCM(K, payload, AAD = msg_id|from|to|ts)
    A->>A: signature = RSA-PSS(alice_priv, canonical JSON)
    A->>S: send(envelope) [token]
    S->>S: append to inbox/bob.json (ciphertext only)
    B->>S: fetch [token]
    S->>B: envelopes (inbox cleared)
    B->>S: get_public_key("alice")
    S->>B: alice public key PEM
    B->>B: TOFU check of alice fingerprint
    B->>B: 1 verify PSS signature
    B->>B: 2 unwrap K with bob_priv (OAEP)
    B->>B: 3 AES-GCM decrypt + tag check
    B->>B: 4 recompute SHA-256(body) and compare
    B->>B: 5 msg_id not seen, timestamp within 5 min
    B->>B: show body + report {signature_ok, integrity_ok, fresh}
```

Source: `docs/diagrams/send_receive.mmd`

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

```mermaid
sequenceDiagram
    autonumber
    participant U as User
    participant C as Client
    participant S as Server
    participant DB as UserStore (users.json)
    U->>C: register (password via getpass)
    C->>C: KeyStore.create(password): RSA keypair, private key PKCS#8 + scrypt + AES-256
    C->>S: register {username, password, public_key_pem} (inside SecureChannel)
    S->>DB: check username regex, password policy, duplicates
    S->>DB: salt = 16 random bytes, hash = scrypt(password, salt, N=2^14, r=8, p=1)
    S->>C: ok + server stores public key in directory
    U->>C: login (password)
    C->>S: login {username, password}
    S->>DB: locked_until > now?
    alt locked
        S->>C: error AccountLockedError
    else
        S->>DB: recompute scrypt, hmac.compare_digest
        alt match
            S->>DB: failed_attempts = 0
            S->>C: token = secrets.token_urlsafe(32) (30 min TTL)
        else mismatch or unknown user
            S->>DB: failed_attempts += 1 (5 -> lock 60 s)
            S->>C: "invalid username or password" (same message for both)
        end
    end
```

Source: `docs/diagrams/register_login.mmd`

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
