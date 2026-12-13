"""Encrypted file vault (data at rest) that encrypts files in parallel with EncryptionWorker threads.

Every file gets its **own random AES-256 key**. That key is wrapped with the owner's RSA public key
(OAEP) and stored in the file header, so:

* encrypting needs only the *public* key (no password prompt for adding files);
* decrypting needs the private key, i.e. the owner's password;
* compromising one file key reveals nothing about other files.

``.scs`` vault file layout (all lengths big-endian)::

    b"SCSV" | u16 len(wrapped_key) | wrapped_key | u16 len(name) | name (UTF-8)   <- header (= AAD)
    nonce (12) | tag (16) | ciphertext

The header is authenticated as GCM associated data, so swapping the wrapped key or renaming the
original file inside the header is detected.

Batch encryption feeds ``(item_id, data, key, header)`` items into a queue consumed by a pool of the
(fixed) ``EncryptionWorker`` threads from the provided skeleton.
"""
from __future__ import annotations

import queue
import struct
from dataclasses import dataclass
from pathlib import Path

from . import block_cipher, hashing, public_key as pk
from .exceptions import IntegrityError, ProtocolError
from .key_management import KeyStore

MAGIC = b"SCSV"
_U16 = struct.Struct(">H")


@dataclass
class VaultResult:
    """Outcome for one file: where it went, its SHA-256, or the error."""

    source: Path
    output: Path | None
    sha256: str | None
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None


def _build_header(wrapped_key: bytes, name: str) -> bytes:
    name_b = name.encode("utf-8")
    return MAGIC + _U16.pack(len(wrapped_key)) + wrapped_key + _U16.pack(len(name_b)) + name_b


def _parse(raw: bytes) -> tuple[bytes, bytes, str, dict[str, bytes]]:
    """Split a vault file into (header, wrapped_key, original_name, gcm_blob)."""
    try:
        if raw[:4] != MAGIC:
            raise ValueError("bad magic")
        pos = 4
        (klen,) = _U16.unpack_from(raw, pos)
        pos += 2
        wrapped = raw[pos:pos + klen]
        pos += klen
        (nlen,) = _U16.unpack_from(raw, pos)
        pos += 2
        name = raw[pos:pos + nlen].decode("utf-8")
        pos += nlen
        header = raw[:pos]
        n, t = block_cipher.NONCE_SIZE, block_cipher.TAG_SIZE
        blob = {"nonce": raw[pos:pos + n], "tag": raw[pos + n:pos + n + t], "ciphertext": raw[pos + n + t:]}
        if len(wrapped) != klen or len(blob["nonce"]) != n or len(blob["tag"]) != t:
            raise ValueError("truncated")
    except (ValueError, struct.error, UnicodeDecodeError) as exc:
        raise IntegrityError("not a valid SCS vault file") from exc
    return header, wrapped, name, blob


class Vault:
    """A directory of ``.scs`` files owned by one KeyStore."""

    def __init__(self, directory: str | Path, keystore: KeyStore) -> None:
        self.dir = Path(directory)
        self.keystore = keystore

    def _unique_target(self, name: str, taken: set[Path]) -> Path:
        target = self.dir / f"{name}.scs"
        i = 1
        while target.exists() or target in taken:
            target = self.dir / f"{Path(name).stem}_{i}{Path(name).suffix}.scs"
            i += 1
        taken.add(target)
        return target

    def encrypt_files(self, paths: list[str | Path], workers: int = 4) -> list[VaultResult]:
        """Encrypt ``paths`` in parallel with ``workers`` EncryptionWorker threads.

        Returns one :class:`VaultResult` per input, in input order (with the SHA-256 of the original).
        Unreadable files produce an error result; the other files are still encrypted.
        """
        if self.keystore.pending_path.exists():
            raise ProtocolError("pending key rotation; log in again before encrypting files")
        self.dir.mkdir(parents=True, exist_ok=True)
        owner_key = self.keystore.public_key()
        in_q: queue.Queue = queue.Queue()
        out_q: queue.Queue = queue.Queue()
        pool = [block_cipher.EncryptionWorker(in_q, out_q) for _ in range(max(1, workers))]
        for w in pool:
            w.start()

        results: dict[int, VaultResult] = {}
        headers: dict[int, bytes] = {}
        taken: set[Path] = set()
        for idx, p in enumerate(paths):
            src = Path(p)
            try:
                data = src.read_bytes()
            except OSError as exc:
                results[idx] = VaultResult(src, None, None, f"cannot read: {exc.strerror or exc}")
                continue
            file_key = block_cipher.generate_key(256)
            headers[idx] = _build_header(pk.wrap_key(file_key, owner_key), src.name)
            results[idx] = VaultResult(src, self._unique_target(src.name, taken), hashing.sha256_bytes(data))
            in_q.put((idx, data, file_key, headers[idx]))
        for _ in pool:
            in_q.put(None)
        for w in pool:
            w.join()

        while not out_q.empty():
            res: block_cipher.WorkResult = out_q.get()
            entry = results[res.item_id]
            if res.error:
                entry.error, entry.output = res.error, None
                continue
            assert entry.output is not None
            entry.output.write_bytes(headers[res.item_id] + res.nonce + res.tag + res.ciphertext)
        return [results[i] for i in range(len(paths))]

    def decrypt_file(self, path: str | Path, password: str, out_dir: str | Path | None = None,
                     private_key: pk.RSAPrivateKey | None = None,
                     *, archived_keys: list[pk.RSAPrivateKey] | None = None) -> VaultResult:
        """Decrypt one vault file into ``out_dir`` (default ``<vault>/decrypted``).

        Raises :class:`AuthenticationError` for a wrong password and :class:`IntegrityError` if the file
        was modified. Existing files are never overwritten (``FileExistsError``).
        """
        src = Path(path)
        private = private_key or self.keystore.load_private(password)
        header, wrapped, name, blob = _parse(src.read_bytes())
        try:
            file_key = pk.unwrap_key(wrapped, private)
        except IntegrityError:
            for archived in (self.keystore.load_archived_privates(password)
                             if archived_keys is None else archived_keys):
                try:
                    file_key = pk.unwrap_key(wrapped, archived)
                    break
                except IntegrityError:
                    continue
            else:
                raise IntegrityError("file key cannot be unwrapped by current or archived keys")
        if len(file_key) != 32:
            raise IntegrityError("invalid vault AES-256 key")
        data = block_cipher.decrypt(blob, file_key, aad=header)
        target_dir = Path(out_dir) if out_dir else self.dir / "decrypted"
        target_dir.mkdir(parents=True, exist_ok=True)
        target = target_dir / Path(name).name  # never trust path components from the header
        if target.exists():
            raise FileExistsError(f"{target} already exists")
        target.write_bytes(data)
        return VaultResult(src, target, hashing.sha256_bytes(data))

    def decrypt_all(self, password: str, out_dir: str | Path | None = None) -> list[VaultResult]:
        """Decrypt every ``.scs`` file in the vault (password checked once)."""
        private = self.keystore.load_private(password)
        archived = self.keystore.load_archived_privates(password)
        out: list[VaultResult] = []
        for f in self.list_files():
            try:
                out.append(self.decrypt_file(f, password, out_dir, private_key=private, archived_keys=archived))
            except (IntegrityError, OSError) as exc:
                out.append(VaultResult(f, None, None, f"{type(exc).__name__}: {exc}"))
        return out

    def list_files(self) -> list[Path]:
        return sorted(self.dir.glob("*.scs"))
