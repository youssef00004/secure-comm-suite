# Post-audit repair — implementation notes

This is a proposed revision to the original Fall 2026 SCS project, not a claim that the original test results have been reproduced. The original baseline reports 133 tests and 96% line coverage (excluding CLI). Its `docs/HANDOFF.md` and recorded test/demo/benchmark results remain historical evidence. Run the complete revised suite before submission. The original source archive has no `.git` directory, so no team history or new commits are fabricated.

## Install as one coherent revision

Copy the replacement files into their exact relative paths in the repository root (or use the complete repaired project archive for a fresh working copy). Do not copy an entire replacement folder over `.git` or `data`. Stop all clients and the server, back up existing data securely, use a separate Git branch, and update server and clients together: the `ack` command and key rotation request have changed. For a clean demonstration use a separate `--data data_revised` directory for server and clients. Existing vault files retain the original SCSV format.

## Changes and rationale

| Priority | Files | Change |
|---|---|---|
| 1 | `scs/client.py`, `scs/key_management.py`, `scs/server.py`, `scs/auth.py` | Validate registration before key creation; discard newly generated keys only on explicit rejection; stage encrypted rotation journal, compare and set server directory, reconcile on fresh login, verify bounded rotation history. |
| 2 | `scs/vault.py` | Attempt archived private keys for older vault files; preserve encrypted copy format and avoid deleting originals. |
| 3 | `scs/server.py`, `scs/cli.py`, `demo.py`, `tests/conftest.py`, `scripts/reencrypt_server_key.py` | No default server passphrase; prompt or supply environment variable. Demo and tests provide fresh temporary secrets. Optional migration script preserves existing server fingerprint. |
| 4 | `scs/server.py`, `scs/client.py` | Fetch at most 4 MiB of JSON per batch before channel encryption; authenticated SHA-256 receipt acknowledgements remove matching processed envelopes. |
| 5 | `scs/public_key.py` | Enforce at least 2048-bit RSA in both wrappers, including imported keys. |
| 6 | `scs/protocol.py`, `scs/client.py`, `scs/cli.py` | Default age seven days, configurable via CLI; reject timezone-less timestamps and invalid AES-256 key length; persistent replay check retained. |
| 7 | `scs/client.py`, `scs/cli.py`, `demo.py` | Logout option 10; clear private key references, best-effort revocation on exit; avoid printing demo token fragments; warn that plaintext copies remain. |
| 8 | `tests/conftest.py`, `tests/test_protocol.py`, `tests/test_integration.py`, `tests/test_regressions.py` | Adapt existing tests and add 13 regression cases (12 test functions, one parametrized twice). Expected collection count is 146, pending actual collection. |
| 9 | `README.md`, `docs/requirements.md`, `docs/architecture.src.md`, `docs/architecture.md`, `docs/diagrams/{class,register_login,send_receive}.mmd`, `docs/HANDOFF.md` | Revise behavior, diagrams, claims and historical-test labels. |

## Run on Windows PowerShell

From repository root:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m compileall -q scs tests scripts demo.py
.\.venv\Scripts\python.exe -m pytest -q tests/test_regressions.py
.\.venv\Scripts\python.exe -m pytest --cov=scs --cov-report=term-missing --junitxml=docs/test_results.xml | Tee-Object docs/test_results.txt
.\.venv\Scripts\python.exe demo.py | Tee-Object docs/demo_output.txt
.\.venv\Scripts\python.exe scripts/benchmark.py | Tee-Object docs/benchmark_latest.txt
```

Check the exit code (`$LASTEXITCODE`) after each Python command. Preserve old evidence before overwriting it. Use real test counts, elapsed time, coverage and benchmark results in the report and slides. Do not use the planned count as a passing count.

For a fresh demo in three terminals (use the same Python path in each):

```powershell
.\.venv\Scripts\python.exe -m scs.cli server --data data_revised
.\.venv\Scripts\python.exe -m scs.cli client --user alice --data data_revised
.\.venv\Scripts\python.exe -m scs.cli client --user bob --data data_revised
```

The server prompts for its key passphrase, unless `SCS_SERVER_PASSPHRASE` is already set. Set a strong unique passphrase and keep it safe. A server created with the old development passphrase must initially be unlocked using its existing passphrase. To change it without replacing its public key, stop the server and run `python scripts/reencrypt_server_key.py --data data/server` with a protected backup. Enter the existing password and a new strong one when prompted. If a server key may already have been copied by an attacker, re-encrypting it does not undo compromise: rotate the server key and verify/re-pin the new fingerprint out of band. Never silently delete old private keys, trust files, vault files, or server data. Existing accounts damaged by the old registration bug may need recovery with the original private-key password, not deletion.

## Limits retained by this educational design

- Trust on first use is vulnerable at first contact; no forward secrecy; the custom channel is not TLS.
- Server metadata, public keys, and account identifiers remain readable; no protection from compromised endpoint or malicious relay denial of service. Password guessing timing is not guaranteed equal, and registration, directory listing and lockout reveal account existence. Encrypted copies are not secure deletion.
- Delivery acknowledges processed envelopes (including permanently rejected envelopes) rather than guaranteeing exactly-once presentation. Network failure before acknowledgement leaves unacknowledged data queued, but a crash after the client records a seen ID and before displaying the message can still lose the user-visible presentation; re-delivery can be classified as replay. Use a durable local inbox and transaction/ACK design for stronger delivery guarantees. Concurrent processes sharing one local account are unsupported.
- A rotation journal protects against interrupted updates in the assumed single-client workflow, not arbitrary disk corruption or a malicious server. Signed history is bounded to 32 links. Retaining old keys permits recovery but does not revoke compromised old signing keys. Pending rotation requires login reconciliation; a third unexpected server key requires manual recovery. Archive keys and journals still depend on a strong password.
- AES-GCM nonces are fresh random 96-bit values; no absolute collision-free guarantee. CLI coverage remains excluded in the existing coverage configuration. File encryption is still whole-file in memory; server storage is JSON.

## Validation status in the audit environment

Python source compilation: passed. `pytest --noconftest -q tests/test_isolation.py`: 2 passed. Hand-written AES standard vector: exact match. Full test collection/run and demo could not start because `Crypto` (PyCryptodome) is not installed and the package repository supplied no installation candidate. No revised passing-test or coverage claim is made. Run on your own machine before replacing the final report statistics.
