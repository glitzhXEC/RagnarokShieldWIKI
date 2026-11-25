#!/usr/bin/env python3
"""Fake-server suite for CleanFile's default build (patch 70) + legacy patch 57.

Runs test_build.py twice:

  default  -> CleanFile\\RoRe_v6 (now patch 70), --expect patch70
  legacy   -> the analyzer's patch-57 copy, --expect patch57 (optional)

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
ROOT = HERE.parents[1]  # CleanFile
DEFAULT_LEGACY = Path(
    r"C:\Users\glitz\OneDrive\Desktop\yEncryp\RoReClassic Rewrite"
    r"\rore-runtime\RoRe_v6")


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
    if expect == "patch70":
        ok = ok and "hello48    True" in text
    elif expect == "patch57":
        ok = ok and "hello48    False" in text
    return ok, text


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--legacy-dir", default=None,
                    help="patch-57 game folder for the optional legacy run")
    ap.add_argument("--no-legacy", action="store_true")
    args = ap.parse_args()

    legacy = Path(args.legacy_dir or os.environ.get("RORE_LEGACY_DIR")
                  or DEFAULT_LEGACY)
    legacy_ok = True
    if not args.no_legacy:
        need = ("rog_shield.dll", "RoRe_Client.exe", "rog_shield.grf")
        if not all((legacy / f).exists() for f in need):
            print(f"legacy dir incomplete, skip: {legacy}")
        else:
            legacy_ok, _ = run("patch57", legacy)
    else:
        print("legacy run disabled")

    default_ok, _ = run("patch70", None)

    print("\n=== summary ===")
    print(f"patch 70 default : {'PASS' if default_ok else 'FAIL'}")
    print(f"patch 57 legacy  : "
          f"{'SKIP' if args.no_legacy or not legacy_ok else 'PASS'}")
    return 0 if default_ok and legacy_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
