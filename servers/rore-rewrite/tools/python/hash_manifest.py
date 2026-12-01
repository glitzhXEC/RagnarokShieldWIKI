#!/usr/bin/env python3
"""Deterministic hash/size manifest for a RoRe client folder.

Read-only.  Writes `%TEMP%\\rore-tools\\hash-manifest.txt` by default (override
with `--out`); the wiki checkout is never touched.

Run:
  python hash_manifest.py [--game-dir <RoRe_v6>] [--out FILE]
"""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path

import _paths

# Files the shield binds to (hash-checked or load-order relevant).
FILES = (
    "rog_shield.dll",
    "RoRe_Client.exe",
    "rog_shield.grf",
    "retro_patch.grf",
    "retro_data.grf",
    "retro_costume.grf",
    "data.grf",
    "rore.dat",
    "cps.dll",
    "dinput.dll",
    "RoRe_Patcher.exe",
)

# Published build values (Patch 70 / b1da3292) kept for quick comparison.
KNOWN = {
    "rog_shield.dll": "b1da3292b3702286682bae8495411bf2f7911940108f38c18b42a193e402ae83",
    "RoRe_Client.exe": "c867872634ca3401cefed53531d515d264b8df166e1d6d594e527c62d913d730",
    "rog_shield.grf": "741f84fbd81a10508cf862afd2ead7aef593e8518d0264f29d7c0134531608a2",
}


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description="SHA-256/size manifest of a RoRe client folder")
    ap.add_argument("--game-dir", default=None,
                    help="folder to scan (default: auto-detect, or RORE_GAME_DIR)")
    ap.add_argument("--out", default=None,
                    help="output file (default: %%TEMP%%/rore-tools/hash-manifest.txt)")
    args = ap.parse_args()

    root = _paths.game_dir(args.game_dir)
    out = _paths.out_path("hash-manifest.txt", args.out)
    lines = [
        "# RoRe client hash manifest (SHA-256)",
        f"# root: {root}",
        "",
    ]
    for rel in FILES:
        p = root / rel
        if not p.exists():
            lines.append(f"MISSING  {rel}")
            continue
        digest = sha256(p)
        mark = ""
        if rel in KNOWN:
            mark = "MATCH" if digest == KNOWN[rel] else f"MISMATCH expected {KNOWN[rel]}"
        lines.append(f"{p.stat().st_size:>12}  {digest}  {rel}  {mark}")
    text = "\n".join(lines) + "\n"
    out.write_text(text, encoding="utf-8")
    print(text)
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
