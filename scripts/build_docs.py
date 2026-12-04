"""Build docs/architecture.md from docs/architecture.src.md by inlining the .mmd diagrams.

Keeping the diagrams as separate .mmd files lets them be rendered with mermaid-cli (`mmdc`) when it
is installed; the markdown copy keeps them viewable on GitHub/VS Code. Run: `python scripts/build_docs.py`.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

DOCS = Path(__file__).resolve().parent.parent / "docs"


def main() -> None:
    src = (DOCS / "architecture.src.md").read_text(encoding="utf-8")

    def inline(match: re.Match[str]) -> str:
        diagram = (DOCS / "diagrams" / match.group(1)).read_text(encoding="utf-8").strip()
        return f"```mermaid\n{diagram}\n```\n\nSource: `docs/diagrams/{match.group(1)}`"

    out = re.sub(r"\{\{([\w.]+\.mmd)\}\}", inline, src)
    (DOCS / "architecture.md").write_text(out, encoding="utf-8", newline="\n")

    mmdc = shutil.which("mmdc")
    if mmdc:  # optional: render PNGs, skip silently if mermaid-cli is missing or fails
        for mmd in (DOCS / "diagrams").glob("*.mmd"):
            subprocess.run([mmdc, "-i", str(mmd), "-o", str(mmd.with_suffix(".png"))],
                           capture_output=True, check=False)


if __name__ == "__main__":
    main()
