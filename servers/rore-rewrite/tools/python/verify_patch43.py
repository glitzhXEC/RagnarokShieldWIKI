#!/usr/bin/env python3
"""Re-verify the patch-57 shield build (rog_shield.dll 7e2c3890).

Every value the no-DLL path depends on for this build:

  * file size / SHA-256 / PE layout, rore.dat patch_id
  * AttestKey (mode 2, tables, code-bound .ggk hash)
  * RSDHASH1 self hash, XOR-masked descriptors (client key / exe / grf / dll)
  * 0x0C5x dispatch anchors, answer builders, HMAC label tables
  * the new 0x0C5B (LiveProof) shape

Patch 42 has its own verifier (tools/verify_all.py); this file is the patch-57
counterpart and does not replace it.

Run:  python tools/verify_patch43.py [--game-dir DIR]
"""
from __future__ import annotations

import argparse
import hashlib
import struct
import sys
import zlib
from pathlib import Path

import pefile

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import protocol_ref as P  # noqa: E402
import _paths  # noqa: E402

DLL_NAME = "rog_shield.dll"

BUILD_SHA = "7e2c3890325c92739a96864b028a6889c4c00f801fcde6c961ab569f80610262"
BUILD_SIZE = 1287168
PATCH_ID = 0x39

ATTEST_KEY = "37b05db2e53735c08652cbd8e66475571a9c8d6b61067e73e0eee6f330cfe9f0"
CODE_HASH = "579236a73ee3ea8268b7111ffc887a918ab09170cf4145d3f9e7d34f005d8703"
SELF_HASH = "23f812e2f32ba5f221a7432d8751ff228b3b2cf9188dbef665f1f3434002c6d9"
CLIENT_KEY = "8932edac188375553146a10690b0f5f40151341efd62647cafad74f1035fb008"
EXE_HASH = "c867872634ca3401cefed53531d515d264b8df166e1d6d594e527c62d913d730"
GRF_HASH = "741f84fbd81a10508cf862afd2ead7aef593e8518d0264f29d7c0134531608a2"

# handler RVA -> opcode the dispatch compares against
DISPATCH = {
    0x9EFF3: 0x0C50, 0x9F1A0: 0x0C52, 0x9F409: 0x0C65, 0x9F4F0: 0x0C51,
    0x9F540: 0x0C53, 0x9F58B: 0x0C54, 0x9F5D9: 0x0C58, 0x9F679: 0x0C5A,
    0x9F749: 0x0C5B, 0x9F859: 0x0C59, 0x9F95A: 0x0C57,
}
# label tables: (name, A rva, B rva, multiplier, length, expected)
LABELS = [
    ("RS-ATTEST-1", 0xA966C, 0xA96E4, 0x5B, 11, b"RS-ATTEST-1"),
    ("RS-HB-1", 0xA96C4, 0xA96F8, 0x47, 7, b"RS-HB-1"),
    ("RS-UP-1", 0xA9694, 0xA96BC, 0x47, 7, b"RS-UP-1"),
    ("RS-MC-1", 0xA963C, 0xA96B4, 0x53, 7, b"RS-MC-1"),
    ("RS-LP-1", 0xA964C, 0xA96F0, 0x59, 7, b"RS-LP-1"),
    ("RS-LP-S", 0xA965C, 0xA9700, 0x61, 7, b"RS-LP-S"),
]
# answer builders: name, window start, window end, magic, packet size, hmac input
BUILDERS = [
    ("RSHB", 0x9700, 0x9A80, b"RSHB", 0x34, 0xB7),
    ("RSUP", 0x93600, 0x93C00, b"RSUP", 0x64, 0x8B),
    ("RSMC", 0x93D00, 0x94300, b"RSMC", 0x74, 0x9B),
    ("RSLP", 0x95600, 0x95C00, b"RSLP", 0x74, 0x9B),
]
HMAC_RVA = 0x9E320
# 0x0C5B handler: count in esi, total = 0x1C + count, count <= 0x200
C5B_ANCHOR = 0x9F749
C5B_PATTERNS = (b"\x8d\x46\xff", b"\x3d\xff\x01\x00\x00", b"\x8d\x46\x1c")

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, bool(ok), detail))


def rva2off(pe, rva):
    for s in pe.sections:
        size = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if s.VirtualAddress <= rva < s.VirtualAddress + size:
            return s.PointerToRawData + (rva - s.VirtualAddress)
    return None


def read(pe, data, rva, n):
    off = rva2off(pe, rva)
    return data[off:off + n]


def decode_descriptor(data, pe, desc_rva, length=32):
    base = pe.OPTIONAL_HEADER.ImageBase
    p1, p2, kp, klen = struct.unpack("<IIII", read(pe, data, desc_rva, 16))
    if not (0 < klen <= 256):
        raise ValueError(f"bad descriptor at 0x{desc_rva:X}")
    masked = read(pe, data, p1 - base, 16) + read(pe, data, p2 - base, 16)
    key = read(pe, data, kp - base, klen)
    return bytes(masked[i] ^ key[i % klen] for i in range(length))


def patch_id(game: Path) -> int | None:
    dat = game / "rore.dat"
    if not dat.exists():
        return None
    raw = dat.read_bytes()
    try:
        # 10-byte gzip header, then a zlib stream, then the gzip trailer.
        body = zlib.decompressobj(15).decompress(raw[10:]) if raw[:2] == b"\x1f\x8b" else raw
    except zlib.error:
        return None
    i = body.find(b"patch_id")
    if i < 0:
        return None
    return body[i + len("patch_id") + 3]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--game-dir", default=None,
                    help="game folder with rog_shield.dll (default: auto-detect)")
    args = ap.parse_args()
    game = _paths.game_dir(args.game_dir)
    dll = game / DLL_NAME
    if not dll.exists():
        print(f"missing {dll}")
        return 2

    data = dll.read_bytes()
    pe = pefile.PE(str(dll))
    base = pe.OPTIONAL_HEADER.ImageBase
    sha = hashlib.sha256(data).hexdigest()

    print(f"dll    {dll}")
    print(f"sha256 {sha}")
    print(f"size   {len(data)}\n")

    # 1. identity / PE
    names = [s.Name.rstrip(b"\0").decode(errors="replace") for s in pe.sections]
    ggk = next((s for s in pe.sections if s.Name.rstrip(b"\0") == b".ggk"), None)
    check("sha256 == 7e2c3890..", sha == BUILD_SHA, sha[:16])
    check("size == 1,287,168", len(data) == BUILD_SIZE, str(len(data)))
    check(".ggk section present", ".ggk" in names, str(names))
    check(".ggk executable", bool(ggk) and bool(ggk.Characteristics & 0x20000000),
          f"chars=0x{ggk.Characteristics:08X}" if ggk else "missing")
    check("image base 0x10000000", base == 0x10000000, hex(base))
    pid = patch_id(game)
    check("rore.dat patch_id == 0x39", pid == PATCH_ID,
          hex(pid) if pid is not None else "unreadable")

    # 2. RSDHASH1
    off = data.find(b"RSDHASH1")
    expected = actual = None
    if off >= 0:
        slot = data[off:off + 0x48]
        expected = bytes(a ^ b for a, b in zip(slot[40:72], slot[8:40]))
        img = bytearray(data)
        img[off:off + 0x48] = b"\0" * 0x48
        actual = hashlib.sha256(bytes(img)).digest()
    check("RSDHASH1 slot present", off >= 0, hex(off) if off >= 0 else "-")
    check("DllSelfHash expected == actual", expected == actual,
          (expected or b"").hex()[:16])
    check("DllSelfHash == 23f812e2..",
          expected is not None and expected.hex() == SELF_HASH,
          (expected or b"").hex()[:16])

    # 3. AttestKey
    key = P.attest_key_from_dll(str(dll))
    check("AttestKey == 37b05db2..", key.hex() == ATTEST_KEY, key.hex()[:16])
    try:
        mode = P._attest_flag(data, pe)[1]
        check("AttestKey mode == 2 (code-bound)", mode == 2, str(mode))
        cb = P.code_bound_hash(str(dll))
        check("code-bound section is .ggk and hash matches",
              cb.hex() == CODE_HASH, cb.hex()[:16])
    except Exception as e:  # noqa: BLE001
        check("AttestKey mode detection", False, repr(e))

    # 4. descriptors vs the installed files
    try:
        ck = decode_descriptor(data, pe, 0xA6600)
        check("client key descriptor == 8932edac..", ck.hex() == CLIENT_KEY,
              ck.hex()[:16])
    except Exception as e:  # noqa: BLE001
        check("client key descriptor", False, repr(e))
    exe_hash = decode_descriptor(data, pe, 0xA9C60)
    grf_hash = decode_descriptor(data, pe, 0xAA608)
    dll_slot = decode_descriptor(data, pe, 0xAC670)
    check("dll hash descriptor == RSDHASH1", dll_slot.hex() == SELF_HASH,
          dll_slot.hex()[:16])
    exe = game / "RoRe_Client.exe"
    if exe.exists():
        real = hashlib.sha256(exe.read_bytes()).digest()
        check("exe hash descriptor == sha256(RoRe_Client.exe)",
              real == exe_hash and real.hex() == EXE_HASH, real.hex()[:16])
        epe = pefile.PE(str(exe))
        check("client exe DYNAMICBASE off",
              not (epe.OPTIONAL_HEADER.DllCharacteristics & 0x40),
              f"0x{epe.OPTIONAL_HEADER.DllCharacteristics:04X}")
    else:
        check("exe hash descriptor", exe_hash.hex() == EXE_HASH, "exe missing")
    grf = game / "rog_shield.grf"
    if grf.exists():
        h = hashlib.sha256()
        with grf.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        check("grf hash descriptor == sha256(rog_shield.grf)",
              h.digest() == grf_hash and h.hexdigest() == GRF_HASH,
              h.hexdigest()[:16])
    else:
        check("grf hash descriptor", grf_hash.hex() == GRF_HASH, "grf missing")

    # 5. dispatch anchors
    for rva, opcode in DISPATCH.items():
        got = read(pe, data, rva, 5)
        want = b"\xb8" + struct.pack("<I", opcode)
        check(f"dispatch 0x{opcode:04X} at 0x{rva:X}", got == want,
              got.hex() if got else "-")

    # 6. 0x0C5B (LiveProof question) shape
    window = read(pe, data, C5B_ANCHOR, 0x60)
    check("0x0C5B validates count 1..0x200 and len 0x1C+count",
          all(p in window for p in C5B_PATTERNS),
          " ".join(p.hex() for p in C5B_PATTERNS))

    # 7. answer builders
    for name, start, end, magic, pkt_len, hmac_len in BUILDERS:
        so, eo = rva2off(pe, start), rva2off(pe, end)
        blob = data[so:eo]
        check(f"{name} magic in builder", magic in blob, magic.decode())
        check(f"{name} packet size {pkt_len}", bytes([0x6A, pkt_len]) in blob,
              f"push 0x{pkt_len:02X}")
        check(f"{name} HMAC input {hmac_len}",
              b"\x68" + struct.pack("<I", hmac_len) in blob,
              f"push 0x{hmac_len:X}")
        found = False
        for i in range(len(blob) - 5):
            if blob[i] == 0xE8:
                rel = struct.unpack_from("<i", blob, i + 1)[0]
                if start + i + 5 + rel == HMAC_RVA:
                    found = True
                    break
        check(f"{name} calls HMAC 0x{HMAC_RVA:X}", found, "e8 -> hmac")

    # 8. label tables + proof salt
    for name, arva, brva, mult, ln, want in LABELS:
        a = read(pe, data, arva, 16)
        b = read(pe, data, brva, ln)
        got = bytes((a[i & 0xF] ^ b[i] ^ ((i * mult) & 0xFF)) & 0xFF
                    for i in range(ln))
        check(f"label {name} x{mult:02X}", got == want, got.hex())

    # 9. attest proof: u32 version 1 at block offset 75
    so, eo = rva2off(pe, 0x8F00), rva2off(pe, 0x9800)
    check("attest proof version field == 1 (proof+75)",
          b"\xc7\x85\x33\xff\xff\xff\x01\x00\x00\x00" in data[so:eo],
          "mov dword [ebp-0xCD],1")

    print()
    width = max(len(n) for n, _, _ in RESULTS)
    passed = 0
    for name, ok, detail in RESULTS:
        if ok:
            passed += 1
        print(f"{'PASS' if ok else 'FAIL'}  {name:<{width}}  {detail}")
    print(f"\n{passed}/{len(RESULTS)} checks passed")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    raise SystemExit(main())
