#!/usr/bin/env python3
"""Shared path resolution for the curated RoRe tools.

The wiki ships **sources only** — the live client folder (`RoRe_v6`) and the
compiled probes (`*.exe`) are never committed.  Every tool therefore resolves
its inputs in this order:

  1. an explicit CLI / function argument
  2. an environment variable
       RORE_GAME_DIR    game folder (rog_shield.dll + RoRe_Client.exe + rog_shield.grf)
       RORE_DLL         explicit rog_shield.dll
       RORE_PROBE_DIR   folder holding compiled probe executables
       RORE_EVIDENCE_DIR  where generated evidence files are written
  3. the source-repo layout (scripts in `<root>/tools/python`, game in `<root>/RoRe_v6`)
  4. common local install locations (Desktop/RoRe_v6, Desktop/*/RoRe_v6, ...)

Generated output goes to `%TEMP%\\rore-tools` by default so the wiki checkout
stays clean.
"""
from __future__ import annotations

import os
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent      # .../tools/python
TOOLS = HERE.parent                         # .../tools
DLL_NAME = "rog_shield.dll"
EXE_NAME = "RoRe_Client.exe"
GRF_NAME = "rog_shield.grf"
GAME_NAMES = ("RoRe_v6", "RoRe_v6_patch70", "RoRe_v6_patch86")


def _repo_bases() -> list[Path]:
    """Candidate parents of a game folder (source layout and wiki layout)."""
    bases = [HERE, TOOLS]
    bases += list(TOOLS.parents)            # servers/rore-rewrite, servers, repo root, Desktop, ...
    return bases


def _candidate_game_dirs() -> list[Path]:
    out: list[Path] = []
    env = os.environ.get("RORE_GAME_DIR")
    if env:
        out.append(Path(env))
    for base in _repo_bases():
        for name in GAME_NAMES:
            out.append(base / name)
    # Desktop/<game> and Desktop/<one-level>/<game>
    desktop = Path.home() / "Desktop"
    for name in GAME_NAMES:
        out.append(desktop / name)
    try:
        children = sorted(p for p in desktop.iterdir() if p.is_dir())
    except OSError:
        children = []
    for child in children:
        for name in GAME_NAMES:
            out.append(child / name)
    # de-duplicate, keep order
    seen: set[str] = set()
    unique: list[Path] = []
    for p in out:
        key = str(p).lower()
        if key not in seen:
            seen.add(key)
            unique.append(p)
    return unique


def game_dir(explicit: str | Path | None = None) -> Path:
    """Return a folder that contains the client files, or raise a clear error."""
    if explicit:
        p = Path(explicit).expanduser()
        if p.is_dir():
            return p
        raise FileNotFoundError(f"game folder not found: {p}")
    tried: list[Path] = []
    for cand in _candidate_game_dirs():
        tried.append(cand)
        if (cand / DLL_NAME).exists() or (cand / EXE_NAME).exists():
            return cand
    listing = "\n  ".join(str(p) for p in tried[:12])
    raise FileNotFoundError(
        "RoRe client folder not found. Pass --game-dir <RoRe_v6> or set "
        f"RORE_GAME_DIR.\nTried:\n  {listing}"
    )


def dll_path(explicit: str | Path | None = None,
             game: str | Path | None = None) -> Path:
    """Return the rog_shield.dll to analyse."""
    env = os.environ.get("RORE_DLL")
    for cand in (explicit, env):
        if cand:
            p = Path(cand).expanduser()
            if p.is_file():
                return p
            raise FileNotFoundError(f"dll not found: {p}")
    if game:
        p = Path(game).expanduser() / DLL_NAME
        if p.is_file():
            return p
        raise FileNotFoundError(f"dll not found: {p}")
    tried: list[Path] = []
    for g in _candidate_game_dirs():
        p = g / DLL_NAME
        tried.append(p)
        if p.is_file():
            return p
    listing = "\n  ".join(str(p) for p in tried[:12])
    raise FileNotFoundError(
        "rog_shield.dll not found. Pass --dll <path> or set RORE_DLL / "
        f"RORE_GAME_DIR.\nTried:\n  {listing}"
    )


def host_exe(game: str | Path | None = None) -> Path:
    """Return RoRe_Client.exe (the host file the |q= helper hashes)."""
    g = Path(game) if game else game_dir()
    p = g / EXE_NAME
    if not p.is_file():
        raise FileNotFoundError(f"host executable not found: {p}")
    return p


def probe(name: str, explicit: str | Path | None = None) -> Path | None:
    """Locate a compiled probe executable (returns None when not built yet)."""
    env_dir = os.environ.get("RORE_PROBE_DIR")
    candidates = []
    if explicit:
        candidates.append(Path(explicit).expanduser())
    if env_dir:
        candidates.append(Path(env_dir) / name)
    candidates += [
        TOOLS / "bin" / name,
        TOOLS / "c-probes" / "bin" / name,
        TOOLS / "c-probes" / name,
        TOOLS / name,
        HERE / name,
    ]
    for p in candidates:
        if p.is_file():
            return p
    return None


def evidence_dir() -> Path:
    """Writable folder for generated evidence (outside the wiki checkout)."""
    env = os.environ.get("RORE_EVIDENCE_DIR")
    root = Path(env).expanduser() if env else Path(tempfile.gettempdir()) / "rore-tools"
    root.mkdir(parents=True, exist_ok=True)
    return root


def out_path(name: str, explicit: str | Path | None = None) -> Path:
    """Resolve an output file (creates the parent folder)."""
    if explicit:
        p = Path(explicit).expanduser()
        p.parent.mkdir(parents=True, exist_ok=True)
        return p
    return evidence_dir() / name
