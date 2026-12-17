"""Build the clean code zip for submission: dist/secure-comm-suite.zip

    python scripts/make_submission.py            # includes the .git history (version-control evidence)
    python scripts/make_submission.py --no-git   # source only

Leaves out everything that must not be handed in: the virtual environment, caches, coverage data,
runtime data (``data/`` holds real private keys and decrypted vault files), encrypted ``*.scs`` files
and editor settings. As a last safety check it refuses to build if any private key would be included.
"""
from __future__ import annotations

import argparse
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOP = "secure-comm-suite"

SKIP_DIRS = {".venv", "venv", "env", "data", "data_revised", "__pycache__", ".pytest_cache",
             "htmlcov", "dist", ".vscode", ".idea", ".mypy_cache", ".ruff_cache"}
SKIP_GIT_PARTS = {"codex"}  # tool checkpoint refs inside .git are not part of the project history
SKIP_SUFFIXES = {".pyc", ".pyo", ".scs", ".tmp", ".zip"}
SKIP_NAMES = {".coverage", "Thumbs.db", ".DS_Store"}


def wanted(rel: Path, include_git: bool) -> bool:
    parts = rel.parts
    if parts[0] == ".git":
        return include_git and not SKIP_GIT_PARTS.intersection(parts)
    if SKIP_DIRS.intersection(parts[:-1]) or parts[0] in SKIP_DIRS:
        return False
    return rel.suffix not in SKIP_SUFFIXES and rel.name not in SKIP_NAMES


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--no-git", action="store_true", help="leave out the .git folder")
    parser.add_argument("--out", default=str(ROOT / "dist" / f"{TOP}.zip"))
    args = parser.parse_args(argv)

    files = sorted(p for p in ROOT.rglob("*")
                   if p.is_file() and wanted(p.relative_to(ROOT), not args.no_git))
    leaks = [p for p in files if ".git" not in p.relative_to(ROOT).parts and p.suffix == ".pem"]
    if leaks:
        print("Refusing to build: key files would be included:", *leaks, sep="\n  ")
        return 1

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in files:
            zf.write(path, Path(TOP) / path.relative_to(ROOT))
    size_mb = out.stat().st_size / 1024 / 1024
    print(f"wrote {out} with {len(files)} files ({size_mb:.2f} MB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
