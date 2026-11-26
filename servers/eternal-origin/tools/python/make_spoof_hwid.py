#!/usr/bin/env python3
"""Create a synthetic 64-char HWID and optionally sync it to OpenKore.

Used with the d3d9.dll proxy (spoof/) so the official client and OpenKore
present the same HWID.

Examples:
    python tools/make_spoof_hwid.py
    python tools/make_spoof_hwid.py --value 0123...  (64 hex)
    python tools/make_spoof_hwid.py --write spoof/spoof_hwid.txt \
        --sync-openkore <openkore>\\plugins\\eoPlayGuard\\hwid.txt
"""
from __future__ import annotations

import argparse
import os
import re
import secrets
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CASE = os.path.dirname(HERE)
DEFAULT_SPOOF = 'spoof_hwid.txt'


def norm(value: str) -> str:
    v = re.sub(r'\s+', '', value).upper()
    if len(v) != 64 or any(c not in '0123456789ABCDEF' for c in v):
        raise SystemExit('HWID must be exactly 64 hex characters')
    return v


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--value', help='64 hex chars; default: random')
    ap.add_argument('--write', default=DEFAULT_SPOOF, help='spoof_hwid.txt path')
    ap.add_argument('--sync-openkore', metavar='HWID_TXT',
                    help='also write this value to OpenKore hwid.txt')
    args = ap.parse_args()

    value = norm(args.value) if args.value else secrets.token_hex(32).upper()

    out = os.path.abspath(args.write)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, 'w', encoding='ascii', newline='\n') as fh:
        fh.write(value + '\n')
    print('spoof HWID :', value)
    print('written    :', out)

    if args.sync_openkore:
        dst = os.path.abspath(args.sync_openkore)
        bak = os.path.join(os.path.dirname(dst), 'hwid_real.txt')
        if os.path.isfile(dst) and not os.path.isfile(bak):
            shutil.copyfile(dst, bak)
            print('backup     :', bak)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        with open(dst, 'w', encoding='ascii', newline='\n') as fh:
            fh.write(value + '\n')
        print('openkore   :', dst)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
