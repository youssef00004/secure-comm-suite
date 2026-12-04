# Phase 2 code review — Crypto modules

**Branch:** `phase-2-crypto-modules` · **Scope:** `scs/exceptions.py`, `scs/hashing.py`,
`scs/block_cipher.py`, `scs/aes_from_scratch.py`, `scs/public_key.py`, `tests/*`, `pyproject.toml`.
The skeleton fix is reviewed separately in [skeleton-review.md](skeleton-review.md).

**Checklist:** correctness · crypto misuse (nonce reuse, ECB, unsalted hashes, non-constant-time
compares, secrets in logs) · error handling · test coverage · readability.

## Findings

| # | Finding | Severity | File | Fix commit |
|---|---|---|---|---|
| 1 | `RSAPublicKey.from_pem` silently accepted an **unencrypted private key** PEM and stripped it to its public half. A buggy client could then upload private key material to the server's public-key directory without noticing. | Medium | `scs/public_key.py` | `0a2705f` — private keys refused with `ValueError`, plus a test |
| 2 | `decrypt_file` silently **overwrote** an existing file at the default output path (e.g. `report.txt` when decrypting `report.txt.scs`), so newer data could be lost. | Medium | `scs/block_cipher.py` | `fa8cd3d` — `FileExistsError` unless `overwrite=True`, plus a test |
| 3 | Skeleton `EncryptionWorker`: nonce reuse, nonce not output, private random key, missing import, no error handling, EAX. | Critical | `scs/block_cipher.py` | `18c3cb7` — see skeleton-review.md |
| 4 | `fingerprint()` shows only the first 128 bits of the SHA-256. | Info | `scs/public_key.py` | No change. 128 bits are still infeasible to second-preimage (2^128 work) and readable for humans. TOFU stores the same value consistently. |
| 5 | `encrypt_file` / `decrypt_file` load the whole file into memory. | Low | `scs/block_cipher.py` | No change for this project (files of tens of MB). Noted as future work: streaming GCM with chunked AEAD. |
| 6 | `aes_from_scratch` uses secret-indexed table lookups (cache-timing side channel) and is only ECB on a single block. | Info | `scs/aes_from_scratch.py` | By design. Marked **educational only** in the module docstring and never used for traffic. |
| 7 | Error messages from the worker include the exception text. Checked that none of the raised messages contain plaintext or key bytes. | Info | `scs/block_cipher.py` | No change |

## Checklist result

- **Nonce reuse:** new random 96-bit nonce per `encrypt()`. Tested with 1000 calls and with 200 items over 4 threads.
- **ECB:** not used for data. Only the AES oracle in `test_aes_from_scratch.py` uses ECB on single blocks.
- **Unsalted hashes / MD5:** MD5 exists only as `md5_insecure`, with a docstring that explains the collisions. Passwords are handled in Phase 3 with salted scrypt.
- **Constant-time compares:** `verify_hmac` and `digests_equal` use `hmac.compare_digest`. GCM tag and PSS checks are done inside pycryptodome.
- **Padding:** OAEP (SHA-256) and PSS (SHA-256) only. Keys below 2048 bits are refused.
- **Error handling:** every verification failure maps to `IntegrityError` or `AuthenticationError`. `verify()` returns `False` instead of raising.
- **Isolation rule:** `tests/test_isolation.py` passes. RSA keys leave `public_key.py` only as wrappers.
- **Tests:** 48 tests at the end of the phase, all passing. Known vectors: FIPS-197 C.1 and B, FIPS-180 SHA-256("abc"), RFC 4231 HMAC.
