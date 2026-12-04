# Phase 1 code review — Design & planning

**Branch:** `phase-1-design` · **Scope:** `scs/*` skeleton stubs, `docs/architecture*.md`,
`docs/requirements.md`, `docs/diagrams/*.mmd`, `scripts/build_docs.py`, `.gitignore`.

**Checklist used:** correctness · crypto misuse (nonce reuse, ECB, unsalted hashes, non-constant-time
compares, secrets in logs) · error handling · test coverage · readability.

## Findings

| # | Finding | Severity | File | Fix commit |
|---|---|---|---|---|
| 1 | Freshness check of 5 minutes alone would make replay protection depend on the clock and lose messages for recipients who were offline longer than 5 minutes. Seen message IDs were only planned in memory, so replays would pass after a client restart. | High | `docs/architecture.src.md` | `251a0b6` — seen IDs persisted in `seen_ids.json`, `max_age` made a parameter (default 300 s) |
| 2 | Handshake had no explicit key confirmation: the client only learns that a MITM substituted the key when the first reply fails, with an unclear error. | Medium | `docs/diagrams/handshake.mmd` | `f1e55b5` — server sends an encrypted `handshake_ok` frame first |
| 3 | "Canonical JSON" for the signature was undefined; different key ordering between sender and receiver would make valid signatures fail. | Medium | `docs/architecture.src.md` | `f1e55b5` — defined as `sort_keys=True, separators=(",", ":")`, all fields except `signature` |
| 4 | Frame AAD must include direction, not only the sequence number; both directions start at 0, so a server frame could be reflected back to the server. | Medium | `docs/architecture.src.md` | Already in the design — documented explicitly in `f1e55b5` |
| 5 | Git on Windows converts LF→CRLF, which changes `.mmd` files and any test-vector files between OSes. | Low | repository | `8c11b78` — `.gitattributes` with `eol=lf` |
| 6 | Server private key storage was not specified by the brief. | Low | `docs/architecture.src.md` | Decision recorded: PKCS#8 encrypted with a server passphrase (`SCS_SERVER_PASSPHRASE`, dev default) |
| 7 | Envelope AAD `msg_id|from|to|timestamp` uses `|` as a separator. Safe because usernames are restricted to `[a-z0-9_]`, the UUID and ISO timestamp contain no `|`. | Info | design | No change; noted for Phase 4 |

## Checklist result

- **Correctness:** diagrams match the brief; review fixes 1–3 applied.
- **Crypto misuse:** none in the design — GCM with random nonces, OAEP/PSS, salted scrypt,
  `compare_digest`, no ECB except the explicitly educational single-block AES.
- **Error handling:** each verification step of `open_envelope` gets its own exception (planned in `exceptions.py`).
- **Test coverage:** not applicable yet; test plan is in the brief §5 and traced in `requirements.md`.
- **Readability:** module stubs carry one-line responsibilities; documentation builds from one source.
