# Phase 3 code review — Key management & authentication

**Branch:** `phase-3-keys-auth` · **Scope:** `scs/key_management.py`, `scs/auth.py`,
`tests/test_key_management.py`, `tests/test_auth.py`.

**Checklist:** correctness · crypto misuse (nonce reuse, ECB, unsalted hashes, non-constant-time
compares, secrets in logs) · error handling · test coverage · readability.

## Findings

| # | Finding | Severity | File | Fix commit |
|---|---|---|---|---|
| 1 | `UserStore.verify` held the store-wide lock **while running scrypt** (~50 ms and 16 MB per call). In the threaded server, one client spamming wrong passwords would queue every other user's login and every key lookup behind it (cheap denial of service). | Medium | `scs/auth.py` | `2839742` — the record is read under the lock, scrypt runs outside it, then counters are updated under the lock again |
| 2 | `verify` / `register` crashed with `AttributeError` / `TypeError` when the password was not a string (`null` or a number in the request JSON). From Phase 4 on these values come from the network. | Medium | `scs/auth.py` | `2839742` — type checks give the normal `invalid username or password` / `RegistrationError`. Parametrised test added |
| 3 | `KeyStore.rotate` archived the old pair **before** writing the new one. If generation or writing failed (disk full, crash), the user was left with no usable key. | Medium | `scs/key_management.py` | `52b396e` — the old pair is restored on any exception. A test uses monkeypatch to simulate a failure |
| 4 | `AccountLockedError` can only happen for existing accounts, so after 5 attempts an attacker learns that a username exists. | Low | `scs/auth.py` | Accepted trade-off: the user must be told why login is refused. The registration endpoint already reveals "username already taken", and the user list is visible to logged-in users. Documented |
| 5 | Unknown users go through a dummy scrypt so that response time is the same as for a wrong password. | Info | `scs/auth.py` | Already implemented. Verified by reading the code |
| 6 | `trusted_keys.json` is not integrity-protected; malware with write access to the profile could change trusted fingerprints. | Low | `scs/key_management.py` | Out of scope (an attacker who can write the user's files can also install a keylogger). Listed under limitations |
| 7 | Lock counter after expiry: without a reset, the first wrong password after a lock would lock the account again immediately. | Low | `scs/auth.py` | Handled in the first version (`failed_attempts` reset when an expired lock is seen). Test `test_failure_after_lock_expiry_starts_new_window` |

## Checklist result

- **Unsalted hashes:** none. 16-byte `secrets.token_bytes` salt per user, and the scrypt parameters are stored per record so they can be upgraded later.
- **Constant-time compares:** `hmac.compare_digest` for password hashes. Tokens are looked up in a dict by an unguessable 256-bit value.
- **Secrets in logs / errors:** no password, hash or token appears in any exception message. Private key `repr` hides the key material.
- **Private key at rest:** PKCS#8 + scrypt + AES-256-CBC. A test checks that no plaintext PEM header is present.
- **Tests:** lockout and token expiry use an injected `FakeClock`, so no test sleeps. Unknown-user and wrong-password errors are asserted to be identical in type and message.
- **Readability:** module docstrings explain *why* (memory-hard KDF, TOFU threat model).
