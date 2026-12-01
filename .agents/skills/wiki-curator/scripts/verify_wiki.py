#!/usr/bin/env python3
"""Verify RagnarokShieldWIKI integrity: broken links/anchors, unreachable orphans, and sanitization."""

import os
import re
import sys
from collections import deque
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]

LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$", re.M)
FENCE_RE = re.compile(r"```.*?```", re.S)
WEBHOOK_RE = re.compile(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]{20,}")
USER_PATH_RE = re.compile(r"[A-Za-z]:[\\/]Users[\\/](?!<|[Uu]ser\b|YourName\b)[A-Za-z0-9._-]+[\\/]")
FORBIDDEN_EXTS = {".exe", ".dll", ".obj", ".pyc", ".pcapng", ".etl", ".grf"}
FORBIDDEN_NAMES = {"shield.log", ".env"}
SCAN_EXTS = {".md", ".py", ".pl", ".pm", ".c", ".h", ".cs", ".csproj", ".ps1", ".txt"}
SKIP_DIRS = {".git", ".agents", "__pycache__"}


def iter_wiki_md():
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            if fn.lower().endswith(".md"):
                yield Path(dirpath) / fn


def github_slug(heading: str) -> str:
    h = heading.replace("`", "")
    h = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", h)
    h = h.strip().lower()
    # GitHub strips punctuation except spaces, hyphens, and underscores, then replaces each space with '-'
    h = re.sub(r"[^\w\s\-]", "", h)
    h = h.replace(" ", "-")
    return h


def collect_anchors(text: str) -> set[str]:
    stripped = FENCE_RE.sub("", text)
    seen: dict[str, int] = {}
    anchors: set[str] = set()
    for _, heading in HEADING_RE.findall(stripped):
        slug = github_slug(heading)
        if slug in seen:
            seen[slug] += 1
            anchors.add(f"{slug}-{seen[slug]}")
        else:
            seen[slug] = 0
            anchors.add(slug)
    return anchors


def main() -> int:
    md_files = sorted(iter_wiki_md())
    md_set = {p.resolve() for p in md_files}
    anchors_by_file: dict[Path, set[str]] = {}
    graph: dict[Path, set[Path]] = {p.resolve(): set() for p in md_files}
    broken: list[str] = []
    warnings: list[str] = []

    texts: dict[Path, str] = {}
    for md in md_files:
        text = md.read_text(encoding="utf-8", errors="replace")
        texts[md.resolve()] = text
        anchors_by_file[md.resolve()] = collect_anchors(text)

    for md in md_files:
        src = md.resolve()
        stripped = FENCE_RE.sub("", texts[src])

        for raw_target in LINK_RE.findall(stripped):
            target = raw_target.strip()
            # Strip optional markdown link title: path "title"
            if " " in target and (target.endswith('"') or target.endswith("'")):
                target = target.split(None, 1)[0]
            if not target or target.startswith(("http://", "https://", "mailto:", "file://")):
                continue
            target_no_q = target.split("?", 1)[0]
            if "#" in target_no_q:
                target_path, frag = target_no_q.split("#", 1)
            else:
                target_path, frag = target_no_q, ""

            resolved = src if not target_path else (md.parent / target_path).resolve()
            if not resolved.exists():
                broken.append(f"{md.relative_to(ROOT)} -> {raw_target}")
                continue
            if resolved in md_set:
                graph[src].add(resolved)
                if frag and frag not in anchors_by_file[resolved]:
                    broken.append(f"{md.relative_to(ROOT)} -> {raw_target} (missing anchor #{frag})")

    # BFS reachability from root entry points
    reachable: set[Path] = set()
    q: deque[Path] = deque()
    for entry in ("README.md", "INDEX.md", "SCHEMA.md", "LOG.md"):
        p = (ROOT / entry).resolve()
        if p in md_set and p not in reachable:
            reachable.add(p)
            q.append(p)
    while q:
        cur = q.popleft()
        for nxt in graph.get(cur, ()):
            if nxt not in reachable:
                reachable.add(nxt)
                q.append(nxt)

    # Check forbidden files/extensions and text sanitization across repo
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in {".git", "__pycache__"}]
        rel_dir = Path(dirpath).relative_to(ROOT)
        in_agents = rel_dir.parts and rel_dir.parts[0] == ".agents"
        for fn in filenames:
            p = Path(dirpath) / fn
            if fn.lower() in FORBIDDEN_NAMES or p.suffix.lower() in FORBIDDEN_EXTS:
                warnings.append(f"Forbidden artifact in wiki: {p.relative_to(ROOT)}")
                continue
            if not in_agents and p.suffix.lower() in SCAN_EXTS and p.stat().st_size < 2_000_000:
                txt = p.read_text(encoding="utf-8", errors="replace")
                if WEBHOOK_RE.search(txt):
                    warnings.append(f"Possible Discord webhook token in {p.relative_to(ROOT)}")
                if USER_PATH_RE.search(txt):
                    warnings.append(f"Hardcoded user path in {p.relative_to(ROOT)}")

    orphans = sorted(md_set - reachable)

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
