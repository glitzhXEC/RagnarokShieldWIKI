#!/usr/bin/env python3
"""List/extract Thor Patcher .thor archives (ASSF format, read-only).

Header (little endian):
    "ASSF (C) 2007 Aeomin DEV" (24 B) | u8 flags | u32 version
    u24 ? | u32 index_size | u32 index_offset      ; data starts at 0x28
Index (zlib at index_offset, index_size bytes):
    repeat: u8 name_len | name | 0x00 | u32 offset | u32 comp | u32 uncomp

Usage:
    python tools/thor_list.py FILE... [--extract DIR] [--grep TEXT]
"""
from __future__ import annotations

import argparse
import hashlib
import struct
import zlib
from pathlib import Path

MAGIC = b"ASSF (C) 2007 Aeomin DEV"


def read_entries(data: bytes):
    if not data.startswith(MAGIC):
        raise ValueError("not an ASSF/Thor archive")
    version = struct.unpack_from("<I", data, 0x19)[0]
    idx_size, idx_off = struct.unpack_from("<II", data, 0x20)
    idx = zlib.decompress(data[idx_off:idx_off + idx_size])
    entries = []
    i = 0
    while i < len(idx):
        n = idx[i]
        i += 1
        if not n or i + n > len(idx):
            break
        name = idx[i:i + n].decode("latin1")
        i += n
        if i < len(idx) and idx[i] == 0:
            i += 1
        off, comp, uncomp = struct.unpack_from("<III", idx, i)
        i += 12
        entries.append((name, off, comp, uncomp))
    return version, entries


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+")
    ap.add_argument("--extract", help="write payloads under this directory")
    ap.add_argument("--grep", help="only show entries whose name contains this")
    args = ap.parse_args()

    out = Path(args.extract) if args.extract else None
    for fn in args.files:
        p = Path(fn)
        data = p.read_bytes()
        version, entries = read_entries(data)
        print(f"== {p.name}  {len(data)} B  format v{version}  "
              f"{len(entries)} file(s)")
        for name, off, comp, uncomp in entries:
            if args.grep and args.grep.lower() not in name.lower():
                continue
            payload = zlib.decompress(data[off:off + comp])
            digest = hashlib.sha256(payload).hexdigest()[:16]
            print(f"   {name:45s} {uncomp:>9} B  sha256:{digest}")
            if out:
                dst = out / name
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(payload)
        print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
