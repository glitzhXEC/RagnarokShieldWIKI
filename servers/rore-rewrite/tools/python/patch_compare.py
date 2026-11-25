#!/usr/bin/env python3
"""Compare two rog_shield.dll builds (old vs new patch).

Read-only static comparison:
  * PE header / sections / timestamp
  * imports and exports
  * strings (ASCII + UTF-16LE) added / removed / changed
  * RSDHASH1 slot, descriptor table
  * locates old known-byte signatures in the new build
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import re
import struct
from pathlib import Path

import pefile


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def off_to_rva(pe: pefile.PE, off: int) -> int | None:
    for s in pe.sections:
        if s.PointerToRawData <= off < s.PointerToRawData + s.SizeOfRawData:
            return s.VirtualAddress + (off - s.PointerToRawData)
    return None


def rva_to_off(pe: pefile.PE, rva: int) -> int | None:
    for s in pe.sections:
        size = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if s.VirtualAddress <= rva < s.VirtualAddress + size:
            return s.PointerToRawData + (rva - s.VirtualAddress)
    return None


def header(tag: str, path: Path) -> str:
    data = path.read_bytes()
    pe = pefile.PE(str(path))
    lines = [f"== {tag} ==", f"file      {path.name}",
             f"size      {len(data)}", f"sha256    {sha(data)}",
             f"timestamp {pe.FILE_HEADER.TimeDateStamp} "
             f"({datetime.datetime.utcfromtimestamp(pe.FILE_HEADER.TimeDateStamp)} UTC)",
             f"machine   0x{pe.FILE_HEADER.Machine:04X}",
             f"imagebase 0x{pe.OPTIONAL_HEADER.ImageBase:08X}",
             f"entry     0x{pe.OPTIONAL_HEADER.AddressOfEntryPoint:X}",
             f"sizeimage 0x{pe.OPTIONAL_HEADER.SizeOfImage:X}",
             f"dllchar   0x{pe.OPTIONAL_HEADER.DllCharacteristics:04X}",
             "sections:"]
    for s in pe.sections:
        lines.append(
            "  %-8s va=%08X vs=%08X raw=%08X rs=%08X ch=%08X"
            % (s.Name.rstrip(b"\0").decode(errors="replace"),
               s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData,
               s.SizeOfRawData, s.Characteristics))
    return "\n".join(lines)


def imports(pe: pefile.PE) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for e in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        dll = e.dll.decode(errors="replace")
        out.setdefault(dll, set())
        for imp in e.imports:
            n = imp.name.decode(errors="replace") if imp.name else f"ord{imp.ordinal}"
            out[dll].add(n)
    return out


def exports(pe: pefile.PE) -> set[str]:
    out = set()
    exp = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if exp:
        for s in exp.symbols:
            out.add(s.name.decode(errors="replace") if s.name else f"ord{s.ordinal}")
    return out


ASCII_RE = re.compile(rb"[\x20-\x7e]{5,}")
UTF16_RE = re.compile(rb"(?:[\x20-\x7e][\x00]){5,}")


def strings(b: bytes) -> set[str]:
    out = set()
    for m in ASCII_RE.finditer(b):
        out.add(m.group().decode("ascii", "replace"))
    for m in UTF16_RE.finditer(b):
        out.add("u16:" + m.group().decode("utf-16-le", "replace"))
    return out


SLOT_MAGIC = b"RSDHASH1"


def slot_info(path: Path) -> dict:
    data = path.read_bytes()
    pe = pefile.PE(str(path))
    off = data.find(SLOT_MAGIC)
    if off < 0:
        return {"found": False}
    slot = data[off:off + 0x48]
    key, masked = slot[8:40], slot[40:72]
    expected = bytes(a ^ b for a, b in zip(masked, key))
    image = bytearray(data)
    image[off:off + 0x48] = b"\0" * 0x48
    return {
        "found": True, "file_offset": off,
        "rva": off_to_rva(pe, off), "key": key.hex(),
        "expected": expected.hex(),
        "actual": sha(bytes(image)),
        "match": expected == sha(bytes(image)).encode().hex() and False,
        "actual_ok": expected.hex() == sha(bytes(image)),
    }


def find_sig(data: bytes, sig: bytes) -> list[int]:
    out, i = [], 0
    while True:
        i = data.find(sig, i)
        if i < 0:
            return out
        out.append(i)
        i += 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--old", required=True)
    ap.add_argument("--new", required=True)
    ap.add_argument("--out")
    a = ap.parse_args()
    old, new = Path(a.old), Path(a.new)
    od, nd = old.read_bytes(), new.read_bytes()
    ope, npe = pefile.PE(str(old)), pefile.PE(str(new))

    lines = [header("OLD", old), "", header("NEW", new), ""]

    oi, ni = imports(ope), imports(npe)
    lines.append("== imports diff ==")
    for dll in sorted(set(oi) | set(ni)):
        o, n = oi.get(dll, set()), ni.get(dll, set())
        added, removed = sorted(n - o), sorted(o - n)
        if added or removed or (dll not in oi):
            lines.append(f"[{dll}]")
            if dll not in oi:
                lines.append("  DLL NEW")
            for x in added:
                lines.append(f"  + {x}")
            for x in removed:
                lines.append(f"  - {x}")
    if oi.keys() == ni.keys() and all(oi[k] == ni.get(k) for k in oi):
        lines.append("  (import set identical)")
    lines.append("")

    oe, ne = exports(ope), exports(npe)
    lines.append("== exports diff ==")
    for x in sorted(ne - oe):
        lines.append(f"  + {x}")
    for x in sorted(oe - ne):
        lines.append(f"  - {x}")
    if oe == ne:
        lines.append("  (identical)")
    lines.append("")

    os_, ns_ = strings(od), strings(nd)
    lines.append("== strings added (new build only) ==")
    for s in sorted(ns_ - os_):
        lines.append("  + " + s)
    lines.append("")
    lines.append("== strings removed (old build only) ==")
    for s in sorted(os_ - ns_):
        lines.append("  - " + s)
    lines.append("")

    lines.append("== RSDHASH1 slot ==")
    for tag, p in (("OLD", old), ("NEW", new)):
        si = slot_info(p)
        lines.append(f"  {tag}: off=0x{si.get('file_offset', 0):X} "
                     f"rva=0x{(si.get('rva') or 0):X} "
                     f"expected={si.get('expected')} match={si.get('actual_ok')}")
    lines.append("")

    # relocations of the old known RVA fingerprints
    KNOWN = {
        "setup": (0x28E20, bytes.fromhex("558bec83ec50a100a00c1033c58945f8")),
        "verify": (0x28FB0, bytes.fromhex("558bec81ecb4000000a100a00c1033c5")),
        "seal": (0x293A0, bytes.fromhex("558bec83e4f883ec34a100a00c1033c4")),
        "unseal": (0x295B0, bytes.fromhex("558becb8bc200000e8f36a0600a100a0")),
        "handshake": (0x89D0, bytes.fromhex("558bec81ec3c050000a100a00c1033c5")),
        "dll_selfhash": (0x49380, bytes.fromhex("256a7ac68405a8feffff00ff15541309")),
        "file_hasher": (0x2FA40, bytes.fromhex("558becb81c200000e863060600a100a0")),
        "expected_decode": (0x30940, bytes.fromhex("558bec83ec14538bda8bc3895df8f7d0")),
        "client_key_fn": (0x30130, bytes.fromhex("8d85fcefffff6a006a006a006a006aff")),
    }
    lines.append("== old code signatures relocated in new build ==")
    for name, (orva, sig) in KNOWN.items():
        ooff = rva_to_off(ope, orva)
        o_ok = od[ooff:ooff + len(sig)] == sig
        hits = find_sig(nd, sig)
        hits_txt = ", ".join(
            f"off=0x{h:X} rva=0x{(off_to_rva(npe, h) or 0):X}" for h in hits[:4]
        ) or "NOT FOUND"
        lines.append(f"  {name:16s} old_rva=0x{orva:X} old_sig_ok={o_ok} -> {hits_txt}")
    lines.append("")

    # exact code region comparison: how much .text bytes are common
    def text_bytes(pe, d):
        s = next(x for x in pe.sections if x.Name.rstrip(b"\0") == b".text")
        return d[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData]

    ot, nt = text_bytes(ope, od), text_bytes(npe, nd)
    lines.append("== .text similarity ==")
    common = sum(1 for x, y in zip(ot, nt) if x == y)
    lines.append(f"  old .text {len(ot)} B, new .text {len(nt)} B")
    lines.append(f"  Common-prefix identical bytes (same offset) {common} "
                 f"({100.0 * common / max(1, min(len(ot), len(nt))):.1f}% of min)")
    pre = 0
    for x, y in zip(ot, nt):
        if x != y:
            break
        pre += 1
    lines.append(f"  identical prefix length {pre} B (first difference at 0x{pre:X})")

    text_out = "\n".join(lines) + "\n"
    if a.out:
        Path(a.out).write_text(text_out, encoding="utf-8")
    print(text_out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
