#!/usr/bin/env python3
"""Read-only offline triage scanner for an unknown Ragnarok Online client folder.

Reports:
  1. Disguised PEs (non-PE extensions starting with 'MZ')
  2. PE summary (packed vs unpacked, high-entropy sections, Debug Dir TimeDateStamp & PDB)
  3. Unpacked DLL import-profile buckets (Socket, Crypto, Telemetry/HTTP, ScreenCap, HWID/TPM, Integrity)
  4. DATA.INI, *.dat (zlib @ offset 10), and *.grf header/zlib quick check
"""

import datetime
import hashlib
import math
import os
import struct
import sys
import zlib
from collections import Counter
from pathlib import Path

try:
    import pefile
except ImportError:
    pefile = None

IMPORT_BUCKETS = {
    "Socket": {"connect", "send", "recv", "wsasend", "wsarecv", "getpeername", "ntohs", "inet_addr", "socket"},
    "Crypto": {"bcryptencrypt", "bcryptdecrypt", "bcryptcreatehash", "bcryptgeneratesymmetrickey", "cryptacquirecontexta", "cryptacquirecontextw"},
    "HTTP/WS": {"winhttpopen", "winhttpconnect", "winhttpsendrequest", "winhttpwebsocketcompleteupgrade", "internetopena", "internetopenw"},
    "ScreenCap": {"bitblt", "printwindow", "gdipsaveimagetostream", "gdiplusstartup"},
    "HWID/TPM": {"getsystemfirmwaretable", "getvolumeinformationa", "getvolumeinformationw", "getadaptersinfo", "tbsi_context_create"},
    "Integrity": {"readprocessmemory", "k32enumdevicedrivers", "isdebuggerpresent", "checkremotedebuggerpresent", "winverifytrust"},
}

PACKER_HINTS = {".winlice", ".themida", ".vmp0", ".vmp1", ".boot", ".nemo", ".ggk", ".upx0", ".upx1"}


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def sha256_prefix(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()[:16]


def inspect_pe(path: Path, is_disguised: bool = False):
    tag = " [DISGUISED PE!]" if is_disguised else ""
    print(f"\n  * {path.name} ({path.stat().st_size:,} B, sha256={sha256_prefix(path)}...){tag}")
    if pefile is None:
        print("    [warn] pefile not installed; skipping deep PE inspection")
        return
    try:
        pe = pefile.PE(str(path), fast_load=False)
    except Exception as e:
        print(f"    [warn] PE parse error: {e}")
        return

    ts = pe.FILE_HEADER.TimeDateStamp
    ts_str = "0 (zeroed/packed)" if ts == 0 else datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    print(f"    ImageBase=0x{pe.OPTIONAL_HEADER.ImageBase:08X}  TimeDateStamp={ts_str}")

    notable_secs = []
    max_ent = 0.0
    for sec in pe.sections:
        name = sec.Name.rstrip(b"\x00").decode("ascii", "replace")
        ent = shannon_entropy(sec.get_data())
        max_ent = max(max_ent, ent)
        if ent >= 7.2 or name.lower() in PACKER_HINTS:
            notable_secs.append(f"{name}(ent={ent:.2f},raw=0x{sec.SizeOfRawData:X})")
    status = "PACKED/PROTECTED" if (max_ent >= 7.5 or ts == 0) else "UNPACKED"
    print(f"    Status={status} (max_ent={max_ent:.2f})" + (f"  Notable={', '.join(notable_secs)}" if notable_secs else ""))

    # Debug Directory (crucial for PACKETVER on packed Rag.exe)
    if hasattr(pe, "DIRECTORY_ENTRY_DEBUG"):
        seen = set()
        for d in pe.DIRECTORY_ENTRY_DEBUG:
            dts = d.struct.TimeDateStamp
            pdb = ""
            if d.entry and hasattr(d.entry, "PdbFileName"):
                pdb = d.entry.PdbFileName.rstrip(b"\x00").decode("utf-8", "replace")
            key = (dts, pdb)
            if key not in seen:
                seen.add(key)
                ddt = datetime.datetime.fromtimestamp(dts, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC") if dts else "0"
                print(f"    DebugDir: ts={dts} ({ddt})" + (f"  PDB={pdb}" if pdb else ""))

    # Exports (up to 8)
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        exps = [e.name.decode("ascii", "replace") for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name]
        if exps:
            preview = ", ".join(exps[:8]) + (f" (+{len(exps)-8} more)" if len(exps) > 8 else "")
            print(f"    Exports({len(exps)}): {preview}")

    # Import buckets
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        hits = {k: set() for k in IMPORT_BUCKETS}
        dlls = set()
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dname = entry.dll.decode("ascii", "replace").lower()
            dlls.add(dname)
            if "tbs" in dname:
                hits["HWID/TPM"].add("tbs.dll")
            for imp in entry.imports:
                if not imp.name:
                    continue
                iname = imp.name.decode("ascii", "replace").lower()
                for bucket, apis in IMPORT_BUCKETS.items():
                    if iname in apis:
                        hits[bucket].add(imp.name.decode("ascii", "replace"))
        summary = [f"{b}=[{', '.join(sorted(v))}]" for b, v in hits.items() if v]
        if summary:
            print("    ImportProfile: " + " | ".join(summary))


def inspect_grf(path: Path):
    size = path.stat().st_size
    with path.open("rb") as f:
        hdr = f.read(46)
    if hdr.startswith(b"MZ"):
        inspect_pe(path, is_disguised=True)
        return
    if len(hdr) < 46 or not hdr.startswith(b"Master of Magic"):
        print(f"  * {path.name} ({size:,} B) — non-standard header: {hdr[:16].hex()}")
        return
    tbl_off, seed, count_raw, ver = struct.unpack("<IIII", hdr[30:46])
    records = count_raw - seed - 7 if ver == 0x200 else count_raw
    # Check first entry bytes at 0x2E
    with path.open("rb") as f:
        f.seek(0x2E)
        sample = f.read(4)
    plain_hint = "zlib-like" if sample[:2] in (b"\x78\x01", b"\x78\x9c", b"\x78\xda") else f"raw={sample.hex()}"
    print(f"  * {path.name} ({size:,} B) — GRF ver=0x{ver:X}, records={records:,}, tbl_ptr=0x{tbl_off:X}, @0x2E={plain_hint}")


def inspect_dat(path: Path):
    raw = path.read_bytes()
    note = f"head={raw[:12].hex()}"
    if len(raw) > 10:
        try:
            dec = zlib.decompress(raw[10:], 15)
            note += f" | zlib(raw[10:]) OK ({len(dec)} B): {dec[:24].hex()}"
        except Exception:
            pass
    print(f"  * {path.name} ({len(raw)} B) — {note}")


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: python triage_folder.py <CLIENT_DIR>")
        return 1
    root = Path(sys.argv[1])
    if not root.is_dir():
        print(f"Directory not found: {root}")
        return 1

    print(f"=== Read-Only Client Triage: {root} ===")
    files = sorted(p for p in root.iterdir() if p.is_file())

    # 1. Configs & .dat
    print("\n[1] Configs & Patcher Status Files")
    for p in files:
        if p.name.lower() in {"data.ini", "rpg.ini"}:
            print(f"  * {p.name} ({p.stat().st_size} B):")
            for line in p.read_text(encoding="utf-8", errors="replace").splitlines()[:10]:
                if line.strip():
                    print(f"      {line.strip()}")
        elif p.suffix.lower() == ".dat":
            inspect_dat(p)

    # 2. GRFs (including disguised PEs)
    print("\n[2] GRF Archives (and Disguised PEs)")
    for p in files:
        if p.suffix.lower() == ".grf":
            inspect_grf(p)

    # 3. Core EXEs & interesting DLLs (skip obvious standard runtimes)
    skip_dlls = {"binkw32.dll", "mss32.dll", "d3dx9_43.dll", "ijl15.dll", "granny2.dll", "dbghelp.dll", "msvcr100.dll", "msvcp100.dll", "msvcr120.dll", "msvcp120.dll"}
    print("\n[3] Executables & Shield/Helper DLLs")
    for p in files:
        ext = p.suffix.lower()
        if ext == ".exe" or (ext == ".dll" and p.name.lower() not in skip_dlls):
            inspect_pe(p)

    return 0


if __name__ == "__main__":
    sys.exit(main())
