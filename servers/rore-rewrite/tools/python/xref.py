#!/usr/bin/env python3
"""Find absolute xrefs to a string/RVA in a 32-bit PE and disassemble around them.

Usage:
  python tools/xref.py <pe> --string "rog_shield c2s"
  python tools/xref.py <pe> --rva 0xA4FD8
  python tools/xref.py <pe> --rva 0xA4FD8 --context 40
"""
from __future__ import annotations

import argparse
import struct
from pathlib import Path

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32


def sec_of(pe, rva):
    for s in pe.sections:
        size = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if s.VirtualAddress <= rva < s.VirtualAddress + size:
            return s
    return None


def rva_to_off(pe, rva):
    s = sec_of(pe, rva)
    if s is None:
        return None
    off = s.PointerToRawData + (rva - s.VirtualAddress)
    return off if off >= 0 else None


def off_to_rva(pe, off):
    for s in pe.sections:
        if s.PointerToRawData <= off < s.PointerToRawData + s.SizeOfRawData:
            return s.VirtualAddress + (off - s.PointerToRawData)
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("pe")
    ap.add_argument("--string")
    ap.add_argument("--rva", type=lambda x: int(x, 0))
    ap.add_argument("--context", type=int, default=24,
                    help="bytes before the xref instruction")
    ap.add_argument("--count", type=int, default=6)
    a = ap.parse_args()
    data = Path(a.pe).read_bytes()
    pe = pefile.PE(a.pe)
    base = pe.OPTIONAL_HEADER.ImageBase

    if a.string is not None:
        needle = a.string.encode()
        off = data.find(needle)
        if off < 0:
            print("string not found")
            return 1
        rva = off_to_rva(pe, off)
        print(f'string "{a.string}" off=0x{off:X} rva=0x{rva:X}')
    else:
        rva = a.rva
        print(f"target rva=0x{rva:X}")

    pat = struct.pack("<I", base + rva)
    hits = []
    i = 0
    while True:
        i = data.find(pat, i)
        if i < 0:
            break
        r = off_to_rva(pe, i)
        if r is not None:
            hits.append(r)
        i += 1
    print(f"xrefs ({len(hits)}): " + ", ".join(f"0x{h:X}" for h in hits[:40]))

    md = Cs(CS_ARCH_X86, CS_MODE_32)
    for h in hits[:a.count]:
        start = max(0, h - a.context)
        s = sec_of(pe, start) or sec_of(pe, h)
        off = rva_to_off(pe, start)
        va = base + start
        print(f"\n--- around 0x{h:X} ---")
        for ins in md.disasm(data[off:off + a.context + 24], va):
            mark = " <== xref" if ins.address == base + h else ""
            print(f"{ins.address:08X}  {ins.bytes.hex():<20} "
                  f"{ins.mnemonic:<8} {ins.op_str}{mark}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
