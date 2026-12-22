#!/usr/bin/env python3
"""Combine every .md and .py file whose name contains 'cdp_tools_integrations'
into one output file, with a header before each file.

Usage:
    python combine_cdp.py [directory] [output_file]
Defaults: current directory, combined_cdp_tools_integrations.md
"""
import sys
from pathlib import Path

PATTERN = "cdp_tools_integrations"
EXTENSIONS = {".md", ".py"}


def main():
    root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(".")
    out_path = Path(sys.argv[2]) if len(sys.argv) > 2 else root / "combined_cdp_tools_integrations.md"

    files = sorted(
        p for p in root.rglob("*")
        if p.is_file()
        and p.suffix.lower() in EXTENSIONS
        and PATTERN in p.name.lower()
        and p.resolve() != out_path.resolve()
    )

    if not files:
        print(f"No matching files found under {root.resolve()}")
        return

    with out_path.open("w", encoding="utf-8") as out:
        for f in files:
            rel = f.relative_to(root)
            out.write(f"\n\n{'=' * 78}\n")
            out.write(f"FILE: {rel}\n")
            out.write(f"{'=' * 78}\n\n")
            text = f.read_text(encoding="utf-8", errors="replace")
            out.write(text)
            if not text.endswith("\n"):
                out.write("\n")

    print(f"Combined {len(files)} files into {out_path.resolve()}")
    for f in files:
        print(f"  - {f.relative_to(root)}")


if __name__ == "__main__":
    main()
