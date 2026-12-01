#!/usr/bin/env python3
"""List/extract Thor Patcher .thor archives (ASSF format, read-only).

Header (little endian):
    "ASSF (C) 2007 Aeomin DEV" (24 B) | u8 use_grf | u32 file_count
    u16 mode (0x30 multi-file) | u8 grf_name_len | grf_name[grf_name_len]
    u32 index_size | u32 index_offset               ; data starts right after header
Index (zlib at index_offset, index_size bytes):
    repeat: u8 name_len | name | u8 flags | (if !(flags & 1): u32 offset | u32 comp | u32 uncomp)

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
    use_grf = data[0x18]
    file_count = struct.unpack_from("<I", data, 0x19)[0]
    mode = struct.unpack_from("<H", data, 0x1D)[0]
    grf_len = data[0x1F]
    grf_name = data[0x20:0x20 + grf_len].decode("latin1")
    pos = 0x20 + grf_len
    if mode != 0x30:
        raise ValueError(f"unsupported Thor mode {mode:#x} (only 0x30 multi-file supported)")
    idx_size, idx_off = struct.unpack_from("<II", data, pos)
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
        flags = idx[i]
        i += 1
        if flags & 1:
            entries.append((name, 0, 0, 0, True))
        else:
            off, comp, uncomp = struct.unpack_from("<III", idx, i)
            i += 12
            entries.append((name, off, comp, uncomp, False))
    return (use_grf, file_count, grf_name), entries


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
        (use_grf, file_count, grf_name), entries = read_entries(data)
        target = f"grf:{grf_name}" if use_grf else "root"
        print(f"== {p.name}  {len(data)} B  target={target}  "
              f"{len(entries)}/{file_count} file(s)")
        for name, off, comp, uncomp, deleted in entries:
            if args.grep and args.grep.lower() not in name.lower():
                continue
            if deleted:
                print(f"   {name:45s}   DELETED")
                continue
            payload = zlib.decompress(data[off:off + comp])
            digest = hashlib.sha256(payload).hexdigest()[:16]
            print(f"   {name:45s} {uncomp:>9} B  sha256:{digest}")
            if out:
                out_root = out.resolve()
                rel = name.replace("\\", "/").lstrip("/")
                dst = (out_root / rel).resolve()
                try:
                    dst.relative_to(out_root)
                except ValueError:
                    print(f"   SKIP unsafe path outside extract dir: {name}")
                    continue
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(payload)
        print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
