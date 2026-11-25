#!/usr/bin/env python3
"""Dump a linear disassembly slice with IAT call names for offline reading.

Usage: python tools/dump_slice.py <pe> <start-rva-hex> <end-rva-hex> [out.txt]
"""
from __future__ import annotations

import sys
from pathlib import Path

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs


def load(path: str):
    pe = pefile.PE(path)
    data = Path(path).read_bytes()
    return pe, data


def rva2off(pe, rva: int) -> int | None:
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + (rva - s.VirtualAddress)
    return None


def iat_names(pe) -> dict[int, str]:
    out: dict[int, str] = {}
    if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        return out
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        for imp in entry.imports:
            if imp.name:
                out[imp.address] = f"{entry.dll.decode()}!{imp.name.decode()}"
    return out


def main() -> int:
    if len(sys.argv) < 4:
        print(__doc__)
        return 2
    path, start, end = sys.argv[1], int(sys.argv[2], 16), int(sys.argv[3], 16)
    pe, data = load(path)
    base = pe.OPTIONAL_HEADER.ImageBase
    off, endoff = rva2off(pe, start), rva2off(pe, end)
    if off is None or endoff is None or endoff <= off:
        print("range not mapped / bad order")
        return 2
    iat = iat_names(pe)
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    lines = []
    for ins in md.disasm(data[off:endoff], base + start):
        line = f"{ins.address:08X}  {ins.bytes.hex():<22} {ins.mnemonic:<7} {ins.op_str}"
        if ins.mnemonic == "call" and ins.op_str.startswith("dword ptr ["):
            try:
                va = int(ins.op_str.split("[")[1].split("]")[0], 16)
                if va in iat:
                    line += f"   ; {iat[va]}"
            except ValueError:
                pass
        lines.append(line)
    text = "\n".join(lines)
    if len(sys.argv) > 4:
        Path(sys.argv[4]).write_text(text + "\n", encoding="utf-8")
        print(f"{len(lines)} instructions -> {sys.argv[4]}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
