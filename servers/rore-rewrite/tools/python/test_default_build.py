#!/usr/bin/env python3
"""Fake-server suite for the local default build + legacy patch 57.

Runs test_build.py twice:

  default  -> the auto-detected client folder, --expect patch70
  legacy   -> an optional patch-57 copy, --expect patch57

No real server is contacted; both runs use a local 127.0.0.1 fake server.

Run:
  python tools/rore-client/test_default_build.py
  python tools/rore-client/test_default_build.py --legacy-dir <dir>
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
TEST = HERE / "test_build.py"


def run(expect: str, game_dir: Path | None) -> tuple[bool, str]:
    cmd = [sys.executable, str(TEST), "--expect", expect]
    if game_dir is not None:
        cmd += ["--game-dir", str(game_dir)]
    print(f"\n$ {' '.join(cmd)}")
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
    text = (out.stdout or "") + (out.stderr or "")
    print(text.rstrip())
    ok = (
        "PASS=True" in text
        and f"expect     {expect} ok=True" in text
    )
    if expect in ("patch70", "patch86"):
        ok = ok and "hello48    True" in text
    elif expect == "patch57":
        ok = ok and "hello48    False" in text
    return ok, text


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--expect", default="patch86", choices=("patch86", "patch70", "patch57"),
                    help="expected build family for the default client folder (default: patch86)")
    ap.add_argument("--game-dir", default=None,
                    help="override default client folder")
    ap.add_argument("--legacy-dir", default=None,
                    help="patch-57 game folder for the optional legacy run")
    ap.add_argument("--no-legacy", action="store_true")
    args = ap.parse_args()

    legacy_arg = args.legacy_dir or os.environ.get("RORE_LEGACY_DIR")
    legacy = Path(legacy_arg) if legacy_arg else None
    legacy_ran = False
    legacy_ok = True
    if not args.no_legacy:
        need = ("rog_shield.dll", "RoRe_Client.exe", "rog_shield.grf")
        if legacy is None or not all((legacy / f).exists() for f in need):
            print("legacy dir not set/incomplete, skip "
                  "(use --legacy-dir <patch-57 folder>)")
        else:
            legacy_ran = True
            legacy_ok, _ = run("patch57", legacy)
    else:
        print("legacy run disabled")

    default_ok, _ = run(args.expect, Path(args.game_dir) if args.game_dir else None)

    legacy_status = "SKIP" if not legacy_ran else ("PASS" if legacy_ok else "FAIL")
    print("\n=== summary ===")
    print(f"{args.expect} default : {'PASS' if default_ok else 'FAIL'}")
    print(f"patch 57 legacy  : {legacy_status}")
    return 0 if default_ok and legacy_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
