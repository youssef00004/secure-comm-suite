# Code review — provided `EncryptionWorker` skeleton

**Original:** `legacy/skeleton_original.py` (kept unchanged for reference)
**Fixed version:** `scs/block_cipher.py` → `EncryptionWorker`, `WorkResult`
**Fix commit:** `18c3cb7` (phase-2-crypto-modules) · **Tests:** `tests/test_block_cipher.py::test_encryption_worker_*`

## The original code

```python
import threading
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

class EncryptionWorker(threading.Thread):
    def __init__(self, plaintext_queue, ciphertext_queue):
        threading.Thread.__init__(self)
        self.plaintext_queue = plaintext_queue
        self.ciphertext_queue = ciphertext_queue
        self.key = get_random_bytes(16)  # AES key must be either 16, 24, or 32 bytes long
        self.cipher = AES.new(self.key, AES.MODE_EAX)

    def run(self):
        while True:
            plaintext = self.plaintext_queue.get()
            if plaintext is None:
                break
            ciphertext, tag = self.cipher.encrypt_and_digest(plaintext)
            self.ciphertext_queue.put((ciphertext, tag))

# Usage:
# plaintext_queue = queue.Queue()
# ciphertext_queue = queue.Queue()
# worker = EncryptionWorker(plaintext_queue, ciphertext_queue)
# worker.start()
# ...
# worker.join()
```

## Reproducing the failure

Running the original with two items (Python 3.12, pycryptodome 3.x/4.x):

```
TypeError: encrypt() can only be called after initialization or an update()
outputs: 1 alive: False
first output fields: 2
```

The first item is encrypted, the second one crashes the thread, which dies silently. The consumer
receives only `(ciphertext, tag)`, with no nonce and no key, so even that one result cannot be decrypted.

## Findings and fixes

| # | Bug | Severity | Why it matters | Fix in `scs/block_cipher.py` |
|---|---|---|---|---|
| 1 | One `AES.new(..., MODE_EAX)` object is created in `__init__` and reused for every message. | **Critical** | A cipher object owns one nonce, so every message would use the same (key, nonce) pair. For a counter-based AEAD (EAX, GCM) that reveals the XOR of plaintexts and allows forgeries. pycryptodome blocks it: the second `encrypt_and_digest` raises `TypeError`. | `encrypt()` creates a **new cipher object with a new random 96-bit nonce** for every item. A test checks that 200 items from 4 threads have 200 distinct nonces. |
| 2 | The nonce (`self.cipher.nonce`) is never output. | **High** | Decryption needs the nonce, so nothing can ever be decrypted. | The output is `WorkResult(item_id, nonce, ciphertext, tag, error)`. |
| 3 | The key is `get_random_bytes(16)` created inside the thread and never exposed; each worker has a different key. | **High** | The consumer cannot decrypt. With several workers, results are encrypted under unknown, different keys. | The key is **passed in** (`key=` argument), or **per item** `(item_id, data, key[, aad])`. The vault uses per-item keys (one AES-256 key per file, wrapped with RSA). |
| 4 | `queue` is used in the usage comment but never imported. There is no exception handling, so one bad item kills the thread silently and the consumer waits forever. | Medium | Availability and debuggability: a single malformed input blocks the whole pipeline. | `import queue` (used in type hints and docs). Each item is processed inside `try/except`, and failures produce `WorkResult(..., error="TypeError: ...")`. A test sends a bad item between good ones. |
| 5 | EAX mode while the rest of the suite uses GCM. Results are also not linked to their input. | Low | Consistency, and GCM is the AEAD used by TLS 1.3. Without an id, results from several threads cannot be matched to inputs. | Switched to **AES-GCM** through the shared `encrypt()` helper. Each item carries an `item_id`, and optional AAD binds the ciphertext to its context (the vault puts the file header there). |
| 6 | AES-128 key (16 bytes). | Low | Fine today, but the suite standardises on AES-256. | Default keys come from `generate_key(256)`. |

## What was kept

The class name, the `threading.Thread` subclass, the two-queue design and the `None` sentinel are
unchanged, so it is clearly the same component. It is used by `scs/vault.py`, which feeds files to a
pool of workers (`Vault.encrypt_files(paths, workers=4)`).

## Fixed usage

```python
plaintext_queue: queue.Queue = queue.Queue()
ciphertext_queue: queue.Queue = queue.Queue()
worker = EncryptionWorker(plaintext_queue, ciphertext_queue, key=generate_key())
worker.start()
plaintext_queue.put(("msg-1", b"hello"))
plaintext_queue.put(None)                    # one sentinel per worker
worker.join()
r = ciphertext_queue.get()                   # WorkResult(item_id, nonce, ciphertext, tag, error)
plaintext = decrypt({"nonce": r.nonce, "ciphertext": r.ciphertext, "tag": r.tag}, key)
```
