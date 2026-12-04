"""Enforce the crypto isolation rule: only three modules may import pycryptodome (``Crypto``).

If the library internals are ever replaced by hand-written AES/RSA/SHA-256, only block_cipher.py,
public_key.py and hashing.py must change. This test fails as soon as any other scs/ module imports Crypto.
"""
import ast
from pathlib import Path

ALLOWED = {"block_cipher.py", "public_key.py", "hashing.py"}
SCS_DIR = Path(__file__).resolve().parent.parent / "scs"


def _imports_crypto(path: Path) -> bool:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import) and any(a.name.split(".")[0] == "Crypto" for a in node.names):
            return True
        if isinstance(node, ast.ImportFrom) and node.module and node.module.split(".")[0] == "Crypto":
            return True
    return False


def test_only_primitive_modules_import_crypto() -> None:
    offenders = [p.name for p in SCS_DIR.glob("*.py") if p.name not in ALLOWED and _imports_crypto(p)]
    assert offenders == [], f"modules importing Crypto outside the primitives layer: {offenders}"


def test_primitive_modules_do_import_crypto() -> None:
    # sanity check that the detector works
    assert all(_imports_crypto(SCS_DIR / name) for name in ALLOWED)
