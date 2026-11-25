#!/usr/bin/env python3
"""Build audit for a rog_shield.dll (P10).

Re-derives the per-build values used by the no-DLL path:

  * file size / SHA-256 / PE image base
  * AttestKey tables (0x97EA8..0x97F08)
  * client key (emulates the key builder at RVA 0x30130)
  * RSDHASH1 slot, expected DllSelfHash, actual self-hash
  * fingerprints of the known code/data RVAs

Usage:
  python tools/build_audit.py --write-baseline evidence/build-baseline.json
  python tools/build_audit.py                       # print current values
  python tools/build_audit.py --dll new.dll --baseline evidence/build-baseline.json
  python tools/build_audit.py --dll new.dll --json evidence/build-audit.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

import pefile

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DLL = ROOT / "external" / "game" / "rog_shield.dll"

# Known RVAs. A new patch usually shifts these; add a new entry per build.
KNOWN_RVAS = {
    "setup": 0x28E20,
    "verify": 0x28FB0,
    "seal": 0x293A0,
    "unseal": 0x295B0,
    "client_key_fn": 0x30130,
    "client_key_table": 0x90570,
    "handshake": 0x89D0,
    "dll_selfhash": 0x49380,
    "file_hasher": 0x2FA40,
    "expected_decode": 0x30940,
    "attest_a": 0x97EA8,
    "attest_b": 0x97EC8,
    "attest_idx": 0x97EE8,
    "attest_sbox": 0x97F08,
    "hash_slot_rva": 0x97D28,
}

# Per-build RVA maps, keyed by the file sha256 of rog_shield.dll.
#  9e480bbd = before patch 42 (2026-11-14)
#  f492a0d4 = patch 42 / RoRe_v6 2026-11-16  (crypto core moved into .ggk)
#  7e2c3890 = patch 57 / RoRe_v6 2026-11-19  (.ggk grew, 0x0C5B added)
BUILD_RVAS = {
    "9e480bbd5a0772c68cf6cfc149d049b08cb2168c5314839395eca5f899265bf6": {
        "setup": 0x28E20, "verify": 0x28FB0, "seal": 0x293A0,
        "unseal": 0x295B0, "client_key_fn": 0x30130,
        "client_key_table": 0x90570, "client_key_desc": 0x92580,
        "handshake": 0x89D0, "dll_selfhash": 0x49380,
        "file_hasher": 0x2FA40, "expected_decode": 0x30940,
        "attest_a": 0x97EA8, "attest_b": 0x97EC8,
        "attest_idx": 0x97EE8, "attest_sbox": 0x97F08,
        "slot_array": 0xA643A0, "critical_section": 0xA64384,
        "send_ptr": 0xDB640, "recv_ptr": 0xDB530,
        "exe_hash": 0xAA4D28, "dll_hash": 0xAA4D48, "grf_hash": 0xAA4D68,
        "exe_flag": 0xAA4D8C, "dll_flag": 0xAA4D90, "grf_flag": 0xAA4D94,
    },
    "f492a0d4c0d10ae65078ec001449573cafdaf9761295fffef81ab0c85e75df31": {
        "setup": 0x97A50, "verify": 0x97BD0, "seal": 0x98120,
        "unseal": 0x98350, "client_key_fn": 0x24970,
        "client_key_table": 0x9F5E0, "client_key_desc": 0x9F5E0,
        "handshake": 0x8910, "dll_selfhash": 0x9AF20,
        "file_hasher": 0x250F0, "expected_decode": 0x24BD0,
        "attest_a": 0xA4FD8, "attest_b": 0xA4FF8,
        "attest_idx": 0xA5018, "attest_sbox": 0xA5038,
        "slot_array": 0xA781A8, "critical_section": 0xA78190,
        "send_ptr": 0xED648, "recv_ptr": 0xED538,
        "exe_hash": 0xAB8EB8, "dll_hash": 0xAB8E98, "grf_hash": 0xAB8E78,
        "exe_flag": 0xAB8EE4, "dll_flag": 0xAB8EE0, "grf_flag": 0xAB8EDC,
        "hash_slot_rva": 0xA4E50,
    },
    "7e2c3890325c92739a96864b028a6889c4c00f801fcde6c961ab569f80610262": {
        "setup": 0x9E550, "verify": 0x9E6D0, "seal": 0x9EC20,
        "unseal": 0x9EE40, "client_key_fn": 0x252B0,
        "client_key_table": 0xA6600, "client_key_desc": 0xA6600,
        "handshake": 0x8C90, "dll_selfhash": 0xA1B90,
        "file_hasher": 0x25A10, "expected_decode": 0x25510,
        "attest_a": 0xAC760, "attest_b": 0xAC780,
        "attest_idx": 0xAC7A0, "attest_sbox": 0xAC7C0,
        "exe_hash": 0xA9C60, "grf_hash": 0xAA608,
        "hash_slot_rva": 0xAC5D8,
    },
    # Partial map for patch 70 (2026-11-25).  The crypto core moved/grew in
    # .ggk; only the values used by verify_patch70.py and the descriptor scan
    # are mapped here.  Unmapped RVAs are left out on purpose.
    "b1da3292b3702286682bae8495411bf2f7911940108f38c18b42a193e402ae83": {
        "setup": 0xF2B50, "verify": 0xF2E00, "seal": 0xF3560,
        "unseal": 0xF3790,
        "client_key_fn": 0, "handshake": 0, "dll_selfhash": 0,
        "file_hasher": 0,
        "client_key_table": 0x127668, "client_key_desc": 0x127668,
        "expected_decode": 0x3EB40,
        "attest_a": 0x12E9F0, "attest_b": 0x12EA10,
        "attest_idx": 0x12EA30, "attest_sbox": 0x12EA50,
        "slot_array": 0x10B569F0, "critical_section": 0x10B569D8,
        "exe_hash": 0x10B977C8, "dll_hash": 0x10B977E8, "grf_hash": 0x10B97808,
        "exe_flag": 0x10B9782C, "dll_flag": 0x10B97830, "grf_flag": 0x10B97834,
        "hash_slot_rva": 0x12E868,
    },
}

DEFAULT_CLIENT_KEY = bytes.fromhex(
    "8932edac188375553146a10690b0f5f40151341efd62647cafad74f1035fb008"
)
DEFAULT_EXE_HASH = bytes.fromhex(
    "c867872634ca3401cefed53531d515d264b8df166e1d6d594e527c62d913d730"
)
DEFAULT_DLL_HASH = bytes.fromhex(
    "498387f5689835f6572d3b65f95812cab4bb34085cc280dae51270e92d6e435c"
)
DEFAULT_GRF_HASH = bytes.fromhex(
    "741f84fbd81a10508cf862afd2ead7aef593e8518d0264f29d7c0134531608a2"
)


def label_descriptor(key: bytes, out: dict) -> str:
    if key == DEFAULT_CLIENT_KEY:
        return "client_key"
    if key == DEFAULT_EXE_HASH:
        return "exe_hash"
    if key == DEFAULT_DLL_HASH:
        return "dll_hash"
    if key == DEFAULT_GRF_HASH:
        return "grf_hash"
    slot = out.get("slot") or {}
    if slot.get("expected") and key.hex() == slot["expected"]:
        return "dll_selfhash"
    return "unknown"


def rva_to_off(pe: pefile.PE, rva: int) -> int | None:
    for s in pe.sections:
        size = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if s.VirtualAddress <= rva < s.VirtualAddress + size:
            return s.PointerToRawData + (rva - s.VirtualAddress)
    return None


def read_rva(data: bytes, pe: pefile.PE, rva: int, n: int) -> bytes:
    off = rva_to_off(pe, rva)
    if off is None:
        return b"\0" * n
    return data[off:off + n]


def decode_descriptor(data: bytes, pe: pefile.PE, desc_rva: int,
                      length: int = 32) -> bytes:
    """Decode the XOR-masked descriptor used by 0x30940.

    Layout (16 bytes):
      +0  ptr to first 16 bytes of masked data
      +4  ptr to second 16 bytes
      +8  ptr to XOR key (length bytes)
      +12 key length (usually 32)
    """
    desc = read_rva(data, pe, desc_rva, 16)
    p1, p2, kp, klen = struct.unpack("<IIII", desc)
    if klen <= 0 or klen > 256:
        raise ValueError(f"bad descriptor length {klen}")
    base_va = pe.OPTIONAL_HEADER.ImageBase
    masked = (read_rva(data, pe, p1 - base_va, 16)
              + read_rva(data, pe, p2 - base_va, 16))
    key = read_rva(data, pe, kp - base_va, klen)
    return bytes(masked[i] ^ key[i % klen] for i in range(length))


def off_to_rva(pe: pefile.PE, off: int) -> int | None:
    for s in pe.sections:
        if s.PointerToRawData <= off < s.PointerToRawData + s.SizeOfRawData:
            return s.VirtualAddress + (off - s.PointerToRawData)
    return None


def section_name(pe: pefile.PE, rva: int) -> str | None:
    for s in pe.sections:
        size = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if s.VirtualAddress <= rva < s.VirtualAddress + size:
            return s.Name.rstrip(b"\0").decode(errors="replace")
    return None


def collect(dll: Path) -> dict:
    data = dll.read_bytes()
    pe = pefile.PE(str(dll))
    base = pe.OPTIONAL_HEADER.ImageBase
    sha = hashlib.sha256(data).hexdigest()
    rvas = BUILD_RVAS.get(sha, KNOWN_RVAS)
    out = {
        "file": str(dll),
        "size": len(data),
        "sha256": sha,
        "build_known": sha in BUILD_RVAS,
        "imagebase": base,
        "sizeimage": pe.OPTIONAL_HEADER.SizeOfImage,
        "timestamp": pe.FILE_HEADER.TimeDateStamp,
        "sections": [
            {
                "name": s.Name.rstrip(b"\0").decode(errors="replace"),
                "va": s.VirtualAddress,
                "vs": s.Misc_VirtualSize,
                "raw": s.PointerToRawData,
                "rs": s.SizeOfRawData,
            }
            for s in pe.sections
        ],
    }

    # AttestKey (build-aware: mode 2 folds in the code-bound section hash).
    try:
        sys.path.insert(0, str(Path(__file__).parent))
        import protocol_ref as P
        out["attest_key"] = P.attest_key_from_dll(str(dll)).hex()
    except Exception as e:  # noqa: BLE001
        out["attest_key"] = None
        out["attest_key_error"] = repr(e)

    # Client key descriptor (same XOR-mask format as DllSelfHash expected hash).
    try:
        client_desc_rva = rvas["client_key_desc"]
        out["client_key"] = decode_descriptor(data, pe, client_desc_rva).hex()
        out["client_key_desc"] = client_desc_rva
        out["client_key_error"] = None
    except Exception as e:  # noqa: BLE001
        out["client_key"] = None
        out["client_key_desc"] = None
        out["client_key_error"] = repr(e)

    # RSDHASH1 slot / DllSelfHash.
    slot_off = data.find(b"RSDHASH1")
    if slot_off >= 0:
        slot = data[slot_off:slot_off + 0x48]
        key = slot[8:40]
        masked = slot[40:72]
        expected = bytes(a ^ b for a, b in zip(masked, key))
        image = bytearray(data)
        image[slot_off:slot_off + 0x48] = b"\0" * 0x48
        actual = hashlib.sha256(image).digest()
        slot_rva = off_to_rva(pe, slot_off)
        refs = []
        if slot_rva is not None:
            needle = struct.pack("<I", base + slot_rva)
            text = next((s for s in pe.sections
                         if s.Name.rstrip(b"\0") == b".text"), None)
            if text is not None:
                code = data[text.PointerToRawData:
                            text.PointerToRawData + text.SizeOfRawData]
                start = 0
                while True:
                    i = code.find(needle, start)
                    if i < 0:
                        break
                    refs.append(base + text.VirtualAddress + i)
                    start = i + 1
        out["slot"] = {
            "file_offset": slot_off,
            "rva": slot_rva,
            "magic": slot[:8].decode("ascii", "replace"),
            "xor_key": key.hex(),
            "masked": masked.hex(),
            "expected": expected.hex(),
            "actual": actual.hex(),
            "match": expected == actual,
            "hardcoded_va_refs": refs,
        }
    else:
        out["slot"] = {"magic": None, "error": "RSDHASH1 not found"}

    # Known RVA fingerprints.
    rvas_out = {}
    for name, rva in KNOWN_RVAS.items():
        known = rvas.get(name, rva)
        off = rva_to_off(pe, known)
        chunk = data[off:off + 16] if off is not None else b""
        rvas_out[name] = {
            "rva": known,
            "section": section_name(pe, known),
            "fingerprint": hashlib.sha256(chunk).hexdigest()[:16] if chunk else None,
            "bytes": chunk.hex() if chunk else None,
        }
    out["rvas"] = rvas_out

    # Scan .rdata for 32-byte XOR descriptors (client key, DllSelfHash, ...).
    candidates = []
    rdata = next((s for s in pe.sections
                  if s.Name.rstrip(b"\0") == b".rdata"), None)
    if rdata is not None:
        chunk = data[rdata.PointerToRawData:
                     rdata.PointerToRawData + rdata.SizeOfRawData]
        for off in range(0, max(0, len(chunk) - 16), 4):
            p1, p2, kp, klen = struct.unpack_from("<IIII", chunk, off)
            if klen != 32:
                continue
            try:
                key = decode_descriptor(data, pe, rdata.VirtualAddress + off)
            except Exception:
                continue
            candidates.append({
                "rva": rdata.VirtualAddress + off,
                "key": key.hex(),
                "label": label_descriptor(key, out),
            })
    out["descriptor_candidates"] = [c for c in candidates
                                    if c["key"] != "00" * 32]
    return out


def compare(cur: dict, base: dict) -> int:
    diffs = 0

    def cmp(path: str, a, b):
        nonlocal diffs
        if a != b:
            diffs += 1
            print(f"CHANGED {path}: {b!r} -> {a!r}")

    for key in ("size", "sha256", "imagebase", "sizeimage", "attest_key",
                "client_key"):
        cmp(key, cur.get(key), base.get(key))
    for key in ("file_offset", "rva", "expected", "actual", "match"):
        cmp(f"slot.{key}", cur.get("slot", {}).get(key),
            base.get("slot", {}).get(key))
    cmp("client_key_desc", cur.get("client_key_desc"),
        base.get("client_key_desc"))

    def desc_map(c):
        return {
            d["label"]: d["rva"]
            for d in c.get("descriptor_candidates", [])
            if d.get("label") != "unknown"
        }

    cur_desc, base_desc = desc_map(cur), desc_map(base)
    for label in sorted(set(cur_desc) | set(base_desc)):
        cmp(f"descriptor.{label}.rva", cur_desc.get(label),
            base_desc.get(label))
    for name in KNOWN_RVAS:
        cmp(f"rvas.{name}.fingerprint",
            cur.get("rvas", {}).get(name, {}).get("fingerprint"),
            base.get("rvas", {}).get(name, {}).get("fingerprint"))
        cmp(f"rvas.{name}.section",
            cur.get("rvas", {}).get(name, {}).get("section"),
            base.get("rvas", {}).get(name, {}).get("section"))
    return diffs


def main() -> int:
    ap = argparse.ArgumentParser(description="rog_shield.dll build audit")
    ap.add_argument("--dll", default=str(DEFAULT_DLL))
    ap.add_argument("--baseline", help="baseline JSON to compare")
    ap.add_argument("--write-baseline", help="write current values as baseline")
    ap.add_argument("--out", help="write text report")
    ap.add_argument("--json", help="write JSON report")
    args = ap.parse_args()

    dll = Path(args.dll)
    if not dll.exists():
        print(f"dll not found: {dll}")
        return 2
    cur = collect(dll)

    lines = [
        "# rog_shield build audit",
        f"file       {cur['file']}",
        f"size       {cur['size']}",
        f"sha256     {cur['sha256']}",
        f"imagebase  0x{cur['imagebase']:08X}",
        f"sizeimage  0x{cur['sizeimage']:X}",
        f"attest_key {cur.get('attest_key')}",
        f"client_key {cur.get('client_key')}",
        f"client_err {cur.get('client_key_error')}",
        "",
        "slot:",
        f"  file_offset       0x{cur['slot'].get('file_offset', 0):X}",
        f"  rva               0x{(cur['slot'].get('rva') or 0):X}",
        f"  expected          {cur['slot'].get('expected')}",
        f"  actual            {cur['slot'].get('actual')}",
        f"  match             {cur['slot'].get('match')}",
        f"  hardcoded_va_refs {[hex(x) for x in cur['slot'].get('hardcoded_va_refs', [])]}",
        "",
        "rvas:",
    ]
    for name in KNOWN_RVAS:
        r = cur["rvas"][name]
        lines.append(
            f"  {name:20s} rva=0x{r['rva']:X} sec={r['section']} "
            f"fp={r['fingerprint']} bytes={r['bytes']}"
        )

    lines.append("")
    lines.append("descriptors:")
    for d in cur.get("descriptor_candidates", []):
        lines.append(
            f"  {d['label']:12s} rva=0x{d['rva']:X} key={d['key']}"
        )

    print("\n".join(lines))
    if args.out:
        Path(args.out).write_text("\n".join(lines) + "\n", encoding="utf-8")
    if args.write_baseline:
        Path(args.write_baseline).write_text(
            json.dumps(cur, indent=2) + "\n", encoding="utf-8"
        )
        print(f"baseline -> {args.write_baseline}")
    if args.json:
        Path(args.json).write_text(json.dumps(cur, indent=2) + "\n",
                                   encoding="utf-8")
        print(f"json -> {args.json}")

    if args.baseline:
        base = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
        print("\n=== compare ===")
        diffs = compare(cur, base)
        print(f"CHANGED_COUNT={diffs}")
        return 0 if diffs == 0 else 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
