#!/usr/bin/env python3
"""Relocate a function from one PE build to another with a wildcarded signature.

The signature is built by disassembling N bytes at the old RVA and masking
every immediate / displacement byte (so absolute addresses and relative
targets do not have to match). Then the new image is scanned for the mask.

Usage:
  python tools/sigscan.py --old a.dll --new b.dll --rva 0x28E20 --len 160
  python tools/sigscan.py --old a.dll --new b.dll --auto
"""
from __future__ import annotations

import argparse
from pathlib import Path

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

KNOWN = {
    "setup": 0x28E20,
    "verify": 0x28FB0,
    "seal": 0x293A0,
    "unseal": 0x295B0,
    "handshake": 0x89D0,
    "dll_selfhash": 0x49380,
    "file_hasher": 0x2FA40,
    "expected_decode": 0x30940,
    "client_key_fn": 0x30130,
    "attest_key": 0x49630,
}


def rva_to_off(pe, rva):
    for s in pe.sections:
        size = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if s.VirtualAddress <= rva < s.VirtualAddress + size:
            return s.PointerToRawData + (rva - s.VirtualAddress)
    return None


def off_to_rva(pe, off):
    for s in pe.sections:
        if s.PointerToRawData <= off < s.PointerToRawData + s.SizeOfRawData:
            return s.VirtualAddress + (off - s.PointerToRawData)
    return None


def make_sig(data: bytes, pe, rva: int, length: int):
    off = rva_to_off(pe, rva)
    if off is None:
        raise SystemExit(f"rva 0x{rva:X} unmapped")
    base = pe.OPTIONAL_HEADER.ImageBase
    blob = data[off:off + length]
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    pat = bytearray(blob)
    mask = bytearray(b"\x01" * len(blob))
    for ins in md.disasm(blob, base + rva):
        for o, sz in ((ins.imm_offset, ins.imm_size),
                      (ins.disp_offset, ins.disp_size)):
            if o and sz:
                for k in range(o, min(o + sz, len(mask))):
                    mask[k] = 0
    return bytes(pat), bytes(mask)


def scan(data: bytes, pat: bytes, mask: bytes):
    n = len(pat)
    first_known = next((i for i, m in enumerate(mask) if m), None)
    if first_known is None:
        return []
    hits = []
    start = 0
    while True:
        i = data.find(bytes([pat[first_known]]), start)
        if i < 0:
            return hits
        s = i - first_known
        if s >= 0 and s + n <= len(data):
            ok = all(mask[k] == 0 or data[s + k] == pat[k] for k in range(n))
            if ok:
                hits.append(s)
        start = i + 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--old", required=True)
    ap.add_argument("--new", required=True)
    ap.add_argument("--rva", type=lambda x: int(x, 0))
    ap.add_argument("--len", type=int, default=160)
    ap.add_argument("--auto", action="store_true")
    a = ap.parse_args()
    od = Path(a.old).read_bytes()
    nd = Path(a.new).read_bytes()
    ope = pefile.PE(a.old)
    npe = pefile.PE(a.new)

    targets = KNOWN if a.auto else {"?": a.rva}
    for name, rva in targets.items():
        try:
            pat, mask = make_sig(od, ope, rva, a.len)
        except SystemExit as e:
            print(f"{name:16s} skip: {e}")
            continue
        hits = scan(nd, pat, mask)
        txt = ", ".join(
            f"off=0x{h:X} rva=0x{(off_to_rva(npe, h) or 0):X}" for h in hits[:5]
        ) or "NOT FOUND"
        print(f"{name:16s} old_rva=0x{rva:X} masked_bytes={mask.count(0)}/{len(mask)} -> {txt}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
