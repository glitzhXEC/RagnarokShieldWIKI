#!/usr/bin/env python3
"""Decrypt data.grf entries with a known PRGA keystream.

The GRF Editor cipher is a stream cipher: for a given key, the keystream
depends only on `start = decompressed_size & 0xFF`.  If one file with that
alignment is known in plaintext, its keystream decrypts every other file with
the same alignment (up to the keystream length).

This tool takes a keystream file (raw bytes) and an alignment, then extracts
matching entries from data.grf.  It does not recover the key itself.

Usage:
    python tools/grf_ks_extract.py --ks evidence/grf-extract/eo_ks79.bin \
        --align 79 --outdir evidence/grf-extract/decrypted-79
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from grf_table import Grf, display_name

GRF_DIR = r"C:\Users\glitz\OneDrive\Desktop\Eternal-Origin"


def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    ap = argparse.ArgumentParser()
    ap.add_argument("--grf", default=os.path.join(GRF_DIR, "data.grf"))
    ap.add_argument("--ks", required=True, help="raw keystream file")
    ap.add_argument("--align", type=int, required=True, help="decompressed_size & 0xFF")
    ap.add_argument("--outdir", required=True)
    args = ap.parse_args()

    ks = open(args.ks, "rb").read()
    os.makedirs(args.outdir, exist_ok=True)
    g = Grf(args.grf)
    rows = []
    for name, comp, align, dec, flags, off in g.entries():
        if dec % 256 != args.align or flags != 1 or comp > len(ks):
            continue
        with open(g.path, "rb") as f:
            f.seek(0x2E + off)
            cipher = f.read(comp)
        plain = bytes(a ^ b for a, b in zip(cipher, ks[:comp]))
        try:
            data = zlib.decompress(plain)
        except zlib.error:
            continue
        label = display_name(name)
        safe = re.sub(r"[^0-9A-Za-z._-]+", "_", label).strip("_")[:120] or "entry"
        path = os.path.join(args.outdir, safe)
        with open(path, "wb") as f:
            f.write(data)
        rows.append((label, comp, dec, len(data), hashlib.sha256(data).hexdigest()))

    with open(os.path.join(args.outdir, "MANIFEST.txt"), "w", encoding="utf-8") as f:
        for label, comp, dec, n, h in rows:
            f.write(f"{label}\tcomp={comp}\tdec={dec}\tout={n}\tsha256={h}\n")
    print(f"decrypted {len(rows)} entries for align {args.align}")
    for row in rows[:10]:
        print(" ", row[0], row[1], row[2], row[3])
    return 0 if rows else 1


if __name__ == "__main__":
    raise SystemExit(main())
