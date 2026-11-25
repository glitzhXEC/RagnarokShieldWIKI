#!/usr/bin/env python3
"""Verify RagnarokShieldWIKI integrity: broken links, orphan markdown files, and sanitization."""

import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]

LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
WEBHOOK_RE = re.compile(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]{20,}")
FORBIDDEN_EXTS = {".exe", ".dll", ".obj", ".pyc", ".pcapng", ".etl", ".grf"}
FORBIDDEN_NAMES = {"shield.log", ".env"}
SKIP_DIRS = {".git", ".agents", "__pycache__"}


def iter_wiki_md():
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            if fn.lower().endswith(".md"):
                yield Path(dirpath) / fn


def main() -> int:
    md_files = sorted(iter_wiki_md())
    md_set = {p.resolve() for p in md_files}
    referenced = set()
    broken = []
    warnings = []

    # Entry points are always considered reachable
    for entry in ("README.md", "INDEX.md", "SCHEMA.md", "LOG.md"):
        p = (ROOT / entry).resolve()
        if p in md_set:
            referenced.add(p)

    for md in md_files:
        text = md.read_text(encoding="utf-8", errors="replace")
        # Check webhook tokens
        if WEBHOOK_RE.search(text):
            warnings.append(f"Possible Discord webhook token in {md.relative_to(ROOT)}")

        # Check relative links
        for raw_target in LINK_RE.findall(text):
            target = raw_target.strip()
            if not target or target.startswith(("http://", "https://", "mailto:", "#", "file://")):
                continue
            target_path = target.split("#", 1)[0].split("?", 1)[0]
            if not target_path:
                continue
            resolved = (md.parent / target_path).resolve()
            if not resolved.exists():
                broken.append(f"{md.relative_to(ROOT)} -> {raw_target}")
            elif resolved in md_set:
                referenced.add(resolved)

    # Check forbidden files/extensions anywhere outside .git
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in {".git", "__pycache__"}]
        for fn in filenames:
            p = Path(dirpath) / fn
            if fn.lower() in FORBIDDEN_NAMES or p.suffix.lower() in FORBIDDEN_EXTS:
                warnings.append(f"Forbidden artifact in wiki: {p.relative_to(ROOT)}")

    orphans = sorted(md_set - referenced)

    print(f"TOTAL_MD={len(md_files)}")
    print(f"BROKEN_LINKS={len(broken)}")
    for b in broken:
        print(f"  [BROKEN] {b}")
    print(f"ORPHANS={len(orphans)}")
    for o in orphans:
        print(f"  [ORPHAN] {o.relative_to(ROOT)}")
    print(f"SANITIZATION_WARNINGS={len(warnings)}")
    for w in warnings:
        print(f"  [WARN] {w}")

    return 0 if (not broken and not orphans and not warnings) else 1


if __name__ == "__main__":
    sys.exit(main())
