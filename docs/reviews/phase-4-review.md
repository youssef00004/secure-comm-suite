# Phase 4 code review — Integration & testing

**Branch:** `phase-4-integration` · **Scope:** `scs/protocol.py`, `scs/server.py`, `scs/client.py`,
`scs/vault.py`, `scs/cli.py`, `demo.py`, `scripts/benchmark.py`, `tests/test_protocol.py`,
`tests/test_integration.py`, `tests/test_vault.py`.

**Checklist:** correctness · crypto misuse (nonce reuse, ECB, unsalted hashes, non-constant-time
compares, secrets in logs) · error handling · test coverage · readability.

**Method:** read the diff, then ran the CLI end to end from a script (two users: register, send,
fingerprints, hash, vault, rotation, inbox). That manual run found finding 1.

## Findings

| # | Finding | Severity | File | Fix commit |
|---|---|---|---|---|
| 1 | **Messages in flight across a key rotation were rejected.** Alice sent Bob a message and then rotated her keys before Bob fetched it. Bob checked the signature against Alice's *new* key and got `SignatureError`. Likewise, messages already encrypted to a user's old key could not be unwrapped after that user rotated. The first design signed the rotation statement only with the old key, which cannot safely vouch for old-key messages to a contact who only knows the new key. | High | `scs/client.py`, `scs/protocol.py`, `scs/server.py` | `d1795db` — the rotation statement is signed by **both** old and new key. The server takes the old key from its own records. `open_envelope` accepts a list of sender keys and recipient keys. Clients keep their revoked private keys loaded. 3 new tests, including a forged-proof attack |
| 2 | No socket timeout on server connections. A client that connects and stays silent pins a server thread forever (slow-loris style exhaustion). | Medium | `scs/server.py` | `70e5a1c` — 300 s idle timeout (`idle_timeout` parameter). Test `test_idle_connection_is_dropped` |
| 3 | Envelope size was not checked on `send`. With `MAX_INBOX = 1000`, one user could fill the disk with 16 MB envelopes. | Low | `scs/server.py` | `70e5a1c` — 1 MB cap per envelope. Test `test_oversized_envelope_refused` |
| 4 | The failure report showed `signature_ok=True` for errors that happened *before* the signature check (e.g. a malformed envelope). | Low | `scs/client.py` | Fixed before the first commit of `client.py`. `_failure_report` derives the flags from the pipeline stage that failed |
| 5 | The CLI menu used a non-ASCII em dash, which shows as `�` on a cp1252 Windows console. | Low | `scs/cli.py` | Replaced with `-` in the first commit of `cli.py` |
| 6 | The vault header stores the original file name; a crafted name like `../../x` could be used for path traversal on decrypt. | Info | `scs/vault.py` | Already handled: `Path(name).name` drops every directory component, and the header is GCM-authenticated |
| 7 | `fetch` clears the inbox before the client has processed it, so a client crash mid-fetch loses those messages (at-most-once delivery). | Low | `scs/server.py` | Accepted for the project and listed under limitations. Future work: acknowledge-then-delete |
| 8 | `seen_ids.json` grows without bound. | Low | `scs/client.py` | Accepted (36 bytes per message). Future work: prune IDs older than the freshness window |
| 9 | Server log lines contain peer, command, username and result only. Checked that passwords, tokens, keys and envelope contents are never passed to the logger. | Info | `scs/server.py` | No change |

## Checklist result

- **Nonce reuse:** every frame and every envelope calls `block_cipher.encrypt` (fresh nonce). Session keys are per connection; message keys are per message.
- **Replay:** frames use direction + sequence numbers in the AAD. Envelopes use a persisted `msg_id` set plus a 5-minute window. Tested, including after a client restart.
- **MITM:** server key pinned on first use. The impostor-server test and the demo step both raise `KeyPinningError`.
- **Secrets on the wire:** `test_wire_never_contains_plaintext` records every byte and checks that message text, passwords, token and command names never appear.
- **Error handling:** the server turns every `SCSError` / bad input into `{"ok": false, "error_type": ...}`, and the client re-raises it as the same exception class. One bad envelope does not stop the others from being opened.
- **Coverage:** 96 % of `scs/` without `cli.py`. The CLI was exercised manually through a scripted run.
