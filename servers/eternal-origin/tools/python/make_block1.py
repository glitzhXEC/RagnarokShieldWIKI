#!/usr/bin/env python3
"""Write the precomputed block1 = SHA256(PlayGuard.dll).upper() file.

The OpenKore plugin bundles a pure-Perl Digest::SHA; hashing the 3.7 MB DLL
at startup is very slow.  Regenerate block1.txt after the client patches
PlayGuard.dll.

Usage:
    python tools/make_block1.py
    python tools/make_block1.py --dll C:\\path\\PlayGuard.dll --write plugins/eoPlayGuard/block1.txt
"""
from __future__ import annotations

import argparse
import hashlib
import os

HERE = os.path.dirname(os.path.abspath(__file__))
CASE = os.path.dirname(HERE)
DEFAULT_DLL = r'C:\path\to\Eternal-Origin\PlayGuard.dll'
DEFAULT_OUT = r'plugins\eoPlayGuard\block1.txt'


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--dll', default=DEFAULT_DLL)
    ap.add_argument('--write', default=DEFAULT_OUT)
    args = ap.parse_args()

    digest = hashlib.sha256(open(args.dll, 'rb').read()).hexdigest().upper()
    out = os.path.abspath(args.write)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, 'w', encoding='ascii', newline='\n') as fh:
        fh.write(digest + '\n')
    print('block1 :', digest)
    print('written:', out)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
