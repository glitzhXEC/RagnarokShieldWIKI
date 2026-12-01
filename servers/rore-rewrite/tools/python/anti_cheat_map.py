#!/usr/bin/env python3
"""Static anti-cheat / guard map for rog_shield.dll (P9).

Read-only. Scans strings, resolves absolute string xrefs in .text, lists
anti-cheat imports, and fingerprints the known guard RVAs. Use it to plan
harness hooks and to see what a new build changed.
"""
from __future__ import annotations

import argparse
import hashlib
import struct
from pathlib import Path

import pefile

import _paths

DEFAULT_DLL = None

KEYWORDS = [
    "UiThrottle", "ParentKill", "HolderWatch", "watchdog", "Watchdog",
    "OpenProcess", "VM_READ", "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
    "NtSetInformationThread", "CreateToolhelp32Snapshot", "Process32First",
    "Process32Next", "EnumWindows", "GetWindowThreadProcessId",
    "GetThreadContext", "TerminateProcess", "ExitProcess", "CreateEventA",
    "VirtualQuery", "SetUnhandledExceptionFilter", "FatalError",
    "DllSelfHash", "FileHash", "GrfGuard", "SpriteCheck", "GameDll",
    "TrustAudit", "MISMATCH",
]

IMPORT_MATCH = (
    "Debugger", "OpenProcess", "Toolhelp32", "Process32", "EnumWindows",
    "GetWindowThreadProcessId", "GetThreadContext", "NtQueryInformation",
    "NtSetInformation", "TerminateProcess", "ExitProcess", "VirtualQuery",
    "CreateEvent", "SetUnhandledExceptionFilter", "QueryFullProcessImageName",
    "GetModuleFileName", "CreateRemoteThread", "WriteProcessMemory",
    "WinHttp", "BCrypt", "Crypt",
)

ANCHORS = {
    "ui_throttle_patch": 0x1A1E0,
    "handshake": 0x89D0,
    "setup": 0x28E20,
    "verify": 0x28FB0,
    "seal": 0x293A0,
    "unseal": 0x295B0,
    "dll_selfhash": 0x49380,
    "file_hasher": 0x2FA40,
    "expected_decode": 0x30940,
    "slot_array": 0xA643A0,
    "accepted_exe_hash": 0xAA4D28,
    "accepted_dll_hash": 0xAA4D48,
    "accepted_grf_hash": 0xAA4D68,
    "attest_tables": 0x97EA8,
}


def off_to_va(pe: pefile.PE, off: int) -> int | None:
    base = pe.OPTIONAL_HEADER.ImageBase
    for s in pe.sections:
        if s.PointerToRawData <= off < s.PointerToRawData + s.SizeOfRawData:
            return base + s.VirtualAddress + (off - s.PointerToRawData)
    return None


def rva_to_off(pe: pefile.PE, rva: int) -> int | None:
    for s in pe.sections:
        size = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if s.VirtualAddress <= rva < s.VirtualAddress + size:
            return s.PointerToRawData + (rva - s.VirtualAddress)
    return None


def section_name(pe: pefile.PE, rva: int) -> str | None:
    for s in pe.sections:
        size = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if s.VirtualAddress <= rva < s.VirtualAddress + size:
            return s.Name.rstrip(b"\0").decode(errors="replace")
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description="rog_shield anti-cheat map")
    ap.add_argument("--dll", default=None, help="rog_shield.dll (default: auto-detect)")
    ap.add_argument("--out", default=None,
                    help="output file (default: %%TEMP%%/rore-tools/anti-cheat-map.txt)")
    args = ap.parse_args()

    dll = _paths.dll_path(args.dll)
    out = _paths.out_path("anti-cheat-map.txt", args.out)
    data = dll.read_bytes()
    pe = pefile.PE(str(dll))
    base = pe.OPTIONAL_HEADER.ImageBase
    text = next((s for s in pe.sections
                 if s.Name.rstrip(b"\0") == b".text"), None)
    code = (data[text.PointerToRawData:text.PointerToRawData + text.SizeOfRawData]
            if text is not None else b"")
    text_va = base + text.VirtualAddress if text is not None else 0

    lines = [
        "# rog_shield anti-cheat / guard map",
        f"file       {dll}",
        f"size       {len(data)}",
        f"sha256     {hashlib.sha256(data).hexdigest()}",
        f"imagebase  0x{base:08X}",
        "",
        "## strings and absolute xrefs",
    ]

    for kw in KEYWORDS:
        hits = []
        start = 0
        needle = kw.encode("ascii")
        while True:
            off = data.find(needle, start)
            if off < 0:
                break
            va = off_to_va(pe, off)
            if va is not None:
                hits.append((off, va))
            start = off + 1
        if not hits:
            continue
        lines.append(f"\n[{kw}]")
        for off, va in hits[:8]:
            refs = []
            if text is not None:
                pat = struct.pack("<I", va)
                p = 0
                while True:
                    i = code.find(pat, p)
                    if i < 0:
                        break
                    refs.append(text_va + i)
                    p = i + 1
            ref_txt = ", ".join(f"0x{x:08X}" for x in refs[:6]) or "-"
            lines.append(f"  string off=0x{off:X} va=0x{va:08X} xrefs=[{ref_txt}]")

    lines.append("\n## anti-cheat imports")
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        dllname = entry.dll.decode(errors="replace")
        for imp in entry.imports:
            name = imp.name.decode() if imp.name else f"ord{imp.ordinal}"
            if any(m.lower() in name.lower() for m in IMPORT_MATCH):
                lines.append(f"  {dllname}!{name}  iat=0x{imp.address:08X}")

    lines.append("\n## known guard anchors")
    for name, rva in ANCHORS.items():
        off = rva_to_off(pe, rva)
        chunk = data[off:off + 16] if off is not None else b""
        lines.append(
            f"  {name:20s} rva=0x{rva:X} sec={section_name(pe, rva)} "
            f"off={('0x%X' % off) if off is not None else '-'} "
            f"bytes={chunk.hex() if chunk else '-'}"
        )

    lines.append("\n## harness hooks used today (handshake_fake.c)")
    lines.append("  TerminateProcess/ExitProcess -> trampoline + block")
    lines.append("  ui_throttle_patch (0x1A1E0) -> 0xC3 (ret)")
    lines.append("  setup (0x28E20) -> fake_setup with fixed ephemeral")
    lines.append("  accepted exe/dll/grf hash globals -> seeded")
    lines.append("  send/recv wrappers -> my_send/my_recv")
    lines.append("  background-thread detach -> terminate via real_TP")

    text_out = "\n".join(lines) + "\n"
    out.write_text(text_out, encoding="utf-8")
    print(text_out)
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
