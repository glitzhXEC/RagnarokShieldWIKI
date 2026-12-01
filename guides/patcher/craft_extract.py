#!/usr/bin/env python3
"""Decrypt and inspect CraftMaker `.craft` patches.

Container (see 02-craftmaker-craft-format.md):
    "CRAF" | salt[16] | iv[16] | AES-256-CBC( zip(manifest.json + payload/...) )
    key = PBKDF2-HMAC-SHA1(password, salt, 10000, 32)

The default password is the compile-time constant observed in Sitecraft Studio
.NET patchers (e.g., Rune Classic). Re-extract it from the target server's own
patcher before relying on it (see section 4 of the guide).

Usage:
    python craft_extract.py --dir "C:\\game" --list
    python craft_extract.py --dir "C:\\game" --extract C:\\out\\craft
    python craft_extract.py --dir "C:\\game" --list --password "other-build-key"
"""
from __future__ import annotations

import argparse
import hashlib
import io
import os
import re
import zipfile

from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

DEFAULT_PASSWORD = b'-KCk(IL.HzJ^)%[6U9xvHti$5G9:C#dX'
ITERATIONS = 10000
SUSPECT = re.compile(r'(\.dll|\.exe|\.sys|\.grf|\.bat|\.cmd|\.ps1|\.vbs|gepard|cps)', re.I)


def decrypt(raw: bytes, password: bytes) -> bytes:
    if raw[:4] != b'CRAF':
        raise ValueError('not a CRAF container')
    salt, iv, ct = raw[4:20], raw[20:36], raw[36:]
    key = hashlib.pbkdf2_hmac('sha1', password, salt, ITERATIONS, 32)
    pt = AES.new(key, AES.MODE_CBC, iv).decrypt(ct)
    try:
        pt = unpad(pt, 16)
    except ValueError:
        pass
    return pt


def show(blob: bytes, label: str, extract_to: str | None) -> None:
    try:
        zf = zipfile.ZipFile(io.BytesIO(blob))
    except zipfile.BadZipFile:
        print(f'{label}: decrypted {len(blob)} B but not a zip (head {blob[:8].hex()})')
        return
    items = zf.infolist()
    total = sum(i.file_size for i in items)
    sus = [i.filename for i in items if SUSPECT.search(i.filename)]
    print(f'\n=== {label}  ({len(items)} files, {total:,} B unpacked)')
    for i in items[:12]:
        print(f'   {i.file_size:>9,}  {i.filename}')
    if len(items) > 12:
        print(f'   ... {len(items) - 12} more')
    if sus:
        print('   SUSPICIOUS (binary / shield / grf):')
        for s in sus[:20]:
            print(f'      {s}')
    if extract_to:
        stem = re.sub(r'\.craft$', '', label, flags=re.I)
        dest = os.path.realpath(os.path.join(extract_to, stem))
        os.makedirs(dest, exist_ok=True)
        for info in items:
            if info.is_dir():
                continue
            rel = info.filename.replace('\\', '/').lstrip('/')
            target = os.path.realpath(os.path.join(dest, rel))
            if os.path.commonpath([dest, target]) != dest:
                print(f'   SKIP unsafe zip member: {info.filename}')
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with zf.open(info, 'r') as src, open(target, 'wb') as out_f:
                out_f.write(src.read())
        print(f'   extracted -> {dest}')


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--dir', required=True, help='folder containing *.craft')
    ap.add_argument('--list', action='store_true', help='list contents only')
    ap.add_argument('--extract', default=None, help='extract to this folder')
    ap.add_argument('--password', default=None, help='override the .craft password')
    args = ap.parse_args()

    pw = args.password.encode() if args.password else DEFAULT_PASSWORD
    names = sorted(f for f in os.listdir(args.dir) if f.lower().endswith('.craft'))
    if not names:
        print('no .craft files in', args.dir)
        return 1
    for name in names:
        try:
            with open(os.path.join(args.dir, name), 'rb') as fh:
                blob = decrypt(fh.read(), pw)
        except Exception as exc:
            print(f'{name}: ERROR {exc}')
            continue
        show(blob, name, args.extract)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
