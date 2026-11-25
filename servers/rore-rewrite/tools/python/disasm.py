#!/usr/bin/env python3
"""Disassemble an RVA range of a PE (32-bit) with string/import annotations.

Usage:
  python disasm.py <pe> <start-rva-hex> <end-rva-hex> [--raw]

This is a read-only analysis helper for ReCase. It intentionally keeps the
output textual so findings can be quoted in notes with absolute RVAs.
"""
import argparse
import re
import sys

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32


def load(path):
    pe = pefile.PE(path, fast_load=True)
    data = open(path, "rb").read()
    return pe, data


def rva_to_off(pe, data, rva):
    for s in pe.sections:
        va = s.VirtualAddress
        if va <= rva < va + max(s.Misc_VirtualSize, s.SizeOfRawData):
            off = s.PointerToRawData + (rva - va)
            if off < len(data):
                return off
    return None


def cstr(pe, data, rva, limit=240):
    off = rva_to_off(pe, data, rva)
    if off is None:
        return None
    raw = data[off:off + limit]
    z = raw.find(b"\0")
    if z >= 0:
        raw = raw[:z]
    if len(raw) < 3:
        return None
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    if not all(32 <= ord(c) < 127 for c in text):
        return None
    return text


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pe")
    ap.add_argument("start")
    ap.add_argument("end")
    ap.add_argument("--raw", action="store_true", help="do not annotate")
    args = ap.parse_args()

    pe, data = load(args.pe)
    base = pe.OPTIONAL_HEADER.ImageBase
    start = int(args.start, 16)
    end = int(args.end, 16)
    off = rva_to_off(pe, data, start)
    endoff = rva_to_off(pe, data, end)
    if off is None or endoff is None or endoff <= off:
        sys.exit("range not mapped / bad order")

    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    for ins in md.disasm(data[off:endoff], base + start):
        line = f"{ins.address:08X}  {ins.bytes.hex():<24} {ins.mnemonic:<8} {ins.op_str}"
        if not args.raw:
            notes = []
            for m in re.finditer(r"(?:0x[0-9a-fA-F]{5,})", ins.op_str):
                va = int(m.group(0), 16)
                rva = va - base
                s = cstr(pe, data, rva)
                if s:
                    notes.append(f'"{s}"')
            if notes:
                line += "   ; " + " | ".join(notes)
        print(line)
    print(f"; imagebase=0x{base:08X} start_rva=0x{start:X} end_rva=0x{end:X}")


if __name__ == "__main__":
    main()
