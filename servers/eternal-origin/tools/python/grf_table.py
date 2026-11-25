#!/usr/bin/env python3
"""Minimal read-only GRF v2 table reader (Eternal-Origin client).

Header (46 bytes):
    0x00  16  "Master of Magic\\0"
    0x10  14  header key 01..0e
    0x1E   4  file-table pointer, relative to 0x2E (u64 when version == 0x300)
    0x26   4  record count (includes folders)
    0x2A   4  version (0x200 = v2, 0x300 = v3)
    0x2E     base of the table pointer and of every entry offset

Table:
    u32 compressed_size | u32 uncompressed_size | payload
    payload is a zlib stream; if it does not start with 0x78 it is
    single-DES (ECB, key = header bytes 0x10..0x17) and then zlib.

v2 record: name\\0 + comp u32 + align u32 + dec u32 + flags u8 + offset u32
v3 record: name\\0 + comp u32 + align u32 + dec u32 + flags u8 + offset u64

Usage:
    python tools/grf_table.py --selftest
    python tools/grf_table.py --grf ro-patch.grf --list --limit 20
    python tools/grf_table.py --find clientinfo
    python tools/grf_table.py --find sclientinfo --extract
    python tools/grf_table.py --extract data/clientinfo.xml --out out.xml
"""
from __future__ import annotations

import argparse
import os
import struct
import sys
import zlib

try:
    from Crypto.Cipher import DES
except ImportError:  # DES is only needed for encrypted tables
    DES = None

GRF_DIR = r"C:\Users\glitz\OneDrive\Desktop\Eternal-Origin"
DEFAULT_GRFS = ["ro-patch.grf", "ro-main.grf", "data.grf"]
HEADER_LEN = 0x2E


class Grf:
    def __init__(self, path: str):
        self.path = path
        self.size = os.path.getsize(path)
        with open(path, "rb") as fh:
            header = fh.read(HEADER_LEN)
        if len(header) < HEADER_LEN or not header.startswith(b"Master of Magic\x00"):
            raise ValueError(f"{path}: not a GRF v2 header")
        self.version = struct.unpack_from("<I", header, 0x2A)[0]
        if self.version == 0x300:
            self.table_ptr = struct.unpack_from("<Q", header, 0x1E)[0]
            self.step = 21
        else:
            self.table_ptr = struct.unpack_from("<I", header, 0x1E)[0]
            self.step = 18
        self.count = struct.unpack_from("<I", header, 0x26)[0]
        self.key = header[0x10:0x18]
        self.table = self._read_table()

    def _read_table(self) -> bytes:
        start = self.table_ptr + HEADER_LEN
        with open(self.path, "rb") as fh:
            fh.seek(start)
            head = fh.read(8)
            if len(head) < 8:
                raise ValueError(f"{self.path}: table header truncated")
            comp, dec = struct.unpack("<II", head)
            body = fh.read(comp)
        if len(body) != comp:
            raise ValueError(f"{self.path}: table truncated ({len(body)}/{comp})")
        if body and body[0] == 0x78:
            table = zlib.decompress(body)
        else:
            if DES is None:
                raise RuntimeError("pycryptodome needed for DES-encrypted tables")
            block = body[: len(body) // 8 * 8]
            body = DES.new(self.key, DES.MODE_ECB).decrypt(block)
            table = zlib.decompress(body)
        if len(table) != dec:
            raise ValueError(f"{self.path}: table size {len(table)} != {dec}")
        return table

    def entries(self):
        pos = 0
        table = self.table
        ref_len = 4 if self.step == 18 else 8
        while pos < len(table):
            nul = table.find(b"\x00", pos)
            if nul < 0 or nul + 1 + 13 + ref_len > len(table):
                break
            name = table[pos:nul]
            comp, align, dec = struct.unpack_from("<III", table, nul + 1)
            flags = table[nul + 13]
            offset = int.from_bytes(table[nul + 14 : nul + 14 + ref_len], "little")
            yield name, comp, align, dec, flags, offset
            pos = nul + self.step

    def read_entry(self, offset: int, comp: int, dec: int) -> bytes:
        with open(self.path, "rb") as fh:
            fh.seek(HEADER_LEN + offset)
            raw = fh.read(comp)
        if len(raw) != comp:
            raise ValueError(f"{self.path}: entry truncated ({len(raw)}/{comp})")
        try:
            out = zlib.decompress(raw)
        except zlib.error:
            out = raw
        if len(out) != dec and dec:
            # Some entries store uncompressed bytes directly.
            if len(raw) == dec:
                out = raw
        return out


def display_name(raw: bytes) -> str:
    for enc in ("cp949", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("latin-1", "replace")


def iter_grfs(paths):
    for path in paths:
        full = path if os.path.isabs(path) else os.path.join(GRF_DIR, path)
        try:
            yield Grf(full)
        except Exception as exc:
            print(f"skip {path}: {exc}", file=sys.stderr)


def selftest(paths) -> int:
    """Validate the table walk invariants on the shipped GRFs."""
    failed = 0
    for grf in iter_grfs(paths):
        base = os.path.basename(grf.path)
        table_start = HEADER_LEN + grf.table_ptr
        entries = list(grf.entries())
        ranges = sorted((off, comp) for _, comp, _, _, _, off in entries)
        bad = [r for r in ranges if r[0] + r[1] > table_start]
        overlaps = sum(1 for i in range(1, len(ranges)) if ranges[i][0] < ranges[i - 1][0] + ranges[i - 1][1])
        ok = not bad and not overlaps and len(entries) > 0
        print(f"{base}: records={len(entries)} bad_end={len(bad)} overlaps={overlaps} {'OK' if ok else 'FAIL'}")
        failed += 0 if ok else 1
    return 1 if failed else 0


def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    ap = argparse.ArgumentParser()
    ap.add_argument("--grf", action="append", help="GRF path or name (repeatable)")
    ap.add_argument("--list", action="store_true", help="list entries")
    ap.add_argument("--find", help="case-insensitive substring in entry names")
    ap.add_argument("--extract", action="store_true", help="write matches to --outdir")
    ap.add_argument("--name", help="exact entry name for --extract")
    ap.add_argument("--outdir", default="extracted")
    ap.add_argument("--out", help="output file for a single --name")
    ap.add_argument("--limit", type=int, default=50)
    ap.add_argument("--selftest", action="store_true", help="validate table walk invariants")
    args = ap.parse_args()

    paths = args.grf or DEFAULT_GRFS
    if args.selftest:
        return selftest(paths)
    total = 0
    for grf in iter_grfs(paths):
        base = os.path.basename(grf.path)
        if args.name:
            hits = [e for e in grf.entries() if display_name(e[0]).lower() == args.name.lower()]
        elif args.find:
            needle = args.find.lower()
            hits = [e for e in grf.entries() if needle in display_name(e[0]).lower()]
        else:
            hits = list(grf.entries()) if args.list else []

        print(f"# {base}: {grf.count} records, version 0x{grf.version:X}")
        for i, (name, comp, align, dec, flags, offset) in enumerate(hits[: args.limit]):
            print(
                f"{i:6d}  flags={flags:02X}  off={offset:10d}  "
                f"comp={comp:9d}  dec={dec:9d}  {display_name(name)}"
            )
        total += len(hits)

        if args.extract and hits:
            os.makedirs(args.outdir, exist_ok=True)
            for name, comp, align, dec, flags, offset in hits:
                label = display_name(name)
                if args.out:
                    out_path = args.out
                else:
                    safe = "_".join(part for part in label.replace("\\", "/").split("/") if part not in ("", ".."))
                    out_path = os.path.join(args.outdir, f"{base}.{safe}")
                data = grf.read_entry(offset, comp, dec)
                with open(out_path, "wb") as fh:
                    fh.write(data)
                print(f"  -> {out_path} ({len(data)} bytes)")

    if not args.list and not args.find and not args.name:
        ap.error("need --list, --find or --name")
    return 0 if total else 1


if __name__ == "__main__":
    raise SystemExit(main())
