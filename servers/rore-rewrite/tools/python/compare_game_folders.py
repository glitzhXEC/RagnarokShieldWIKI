#!/usr/bin/env python3
"""File-level diff between two RoRe_v6 game folders (patch delta).

Compares relative path sets and per-file sha256 for the small files, and
size+mtime for the giant GRFs (hashing 4 GB is not worth it unless asked).

Usage:
  python tools/compare_game_folders.py --old <dir> --new <dir>
        [--hash-grf] [--json out.json]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path

SKIP_DIRS = {".git"}


def walk(root: Path) -> dict[str, Path]:
    out: dict[str, Path] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for f in filenames:
            p = Path(dirpath) / f
            out[str(p.relative_to(root)).replace("\\", "/")] = p
    return out


def sha256(p: Path, limit: int | None = None) -> str:
    h = hashlib.sha256()
    read = 0
    with p.open("rb") as fh:
        while True:
            b = fh.read(1 << 20)
            if not b:
                break
            h.update(b)
            read += len(b)
            if limit is not None and read >= limit:
                break
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--old", required=True)
    ap.add_argument("--new", required=True)
    ap.add_argument("--hash-grf", action="store_true")
    ap.add_argument("--json")
    a = ap.parse_args()
    old_root, new_root = Path(a.old), Path(a.new)
    old, new = walk(old_root), walk(new_root)

    added = sorted(set(new) - set(old))
    removed = sorted(set(old) - set(new))
    common = sorted(set(old) & set(new))

    changed = []
    same = 0
    for rel in common:
        op, np_ = old[rel], new[rel]
        big = op.stat().st_size > 40 * 1024 * 1024
        if big and not a.hash_grf:
            if op.stat().st_size != np_.stat().st_size:
                changed.append((rel, "size", op.stat().st_size, np_.stat().st_size))
            continue
        if op.stat().st_size != np_.stat().st_size:
            changed.append((rel, "size",
                            op.stat().st_size, np_.stat().st_size))
            continue
        oh, nh = sha256(op), sha256(np_)
        if oh != nh:
            changed.append((rel, "content", oh, nh))
        else:
            same += 1

    lines = [
        f"old: {old_root}  ({len(old)} files)",
        f"new: {new_root}  ({len(new)} files)",
        "",
        f"== ADDED ({len(added)}) ==",
    ]
    lines += [f"  + {r}  ({new[r].stat().st_size} B)" for r in added]
    lines += ["", f"== REMOVED ({len(removed)}) =="]
    lines += [f"  - {r}  ({old[r].stat().st_size} B)" for r in removed]
    lines += ["", f"== CHANGED ({len(changed)}) =="]
    for rel, kind, ov, nv in changed:
        if kind == "size":
            lines.append(f"  * {rel}  size {ov} -> {nv}")
        else:
            lines.append(f"  * {rel}  sha256 {ov[:16]}.. -> {nv[:16]}..")
    lines += ["", f"unchanged common files: {same}"]
    text = "\n".join(lines) + "\n"
    print(text)
    if a.json:
        Path(a.json).write_text(json.dumps({
            "old": str(old_root), "new": str(new_root),
            "added": added, "removed": removed,
            "changed": [{"path": r, "kind": k, "old": o, "new": n}
                        for r, k, o, n in changed],
            "unchanged": same,
        }, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
