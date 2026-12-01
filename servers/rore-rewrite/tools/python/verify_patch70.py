#!/usr/bin/env python3
"""Re-verify the patch-70 shield build (rog_shield.dll B1DA3292).

Everything the no-DLL path depends on for this build:

  * file size / SHA-256 / PE layout, rore.dat patch_id
  * AttestKey (mode 2, tables, code-bound .ggk hash)
  * RSDHASH1 self hash, client key / exe / grf descriptors
  * slot array / critical section / hash globals
  * 0x0C5x dispatch, answer builders, HMAC labels and the 175-byte proof
  * patch-70 attestation additions: |sv=1, |lp=1, |pramool=1 and |q=<32 hex>
  * the new per-machine token (rog_shield\\dev_token.bin, ECDSA P256)
  * new anti-cheat strings that matter to the relay

Run:
  python tools/verify_patch70.py [--game-dir DIR]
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

BUILD_SHA = "b1da3292b3702286682bae8495411bf2f7911940108f38c18b42a193e402ae83"
BUILD_SIZE = 1_774_080
PATCH_ID = 0x46
# When set (--allow-content-drift) a client folder that received newer
# content-only patches still verifies: patch_id must be >= 0x46 and the
# retro_patch.grf identity check is skipped.
ALLOW_DRIFT = False

ATTEST_KEY = "1b0a15db9ff228912d4a8164b3f6eddcdcfe09adc8e142c860618eb10baef33e"
CODE_HASH = "ff924092e5b73ffdfc443c0062114ea95e82ad0c905fec0c29b810a9801a5e42"
SELF_HASH = "23cb125fa48f0c4fe176c1f9c03d79e4e60e629781fa0c10d35262cdb8a9fa0a"
CLIENT_KEY = "8932edac188375553146a10690b0f5f40151341efd62647cafad74f1035fb008"
EXE_HASH = "c867872634ca3401cefed53531d515d264b8df166e1d6d594e527c62d913d730"
GRF_HASH = "741f84fbd81a10508cf862afd2ead7aef593e8518d0264f29d7c0134531608a2"
PATCH_GRF_SIZE = 6_839_599
PATCH_GRF_HASH = "7902fec171a3e442db5bcf03edb8859d288861f169e3269dbd136a45f82b7e1e"

# handler RVA -> opcode the dispatch compares against
DISPATCH = {
    0xF3943: 0x0C50, 0xF3B25: 0x0C52, 0xF3E49: 0x0C65, 0xF3F30: 0x0C51,
    0xF4064: 0x0C53, 0xF40E5: 0x0C54, 0xF412F: 0x0C58, 0xF41CF: 0x0C5A,
    0xF429D: 0x0C5B, 0xF4390: 0x0C59, 0xF44C9: 0x0C57,
}
# label tables: (name, A rva, B rva, multiplier, length, expected)
LABELS = [
    ("RS-ATTEST-1", 0x12B02C, 0x12B0E4, 0x5B, 11, b"RS-ATTEST-1"),
    ("RS-HB-1", 0x12B0B4, 0x12B0F8, 0x47, 7, b"RS-HB-1"),
    ("RS-UP-1", 0x12B06C, 0x12B09C, 0x47, 7, b"RS-UP-1"),
    ("RS-MC-1", 0x12AFFC, 0x12B08C, 0x53, 7, b"RS-MC-1"),
    ("RS-LP-1", 0x12B00C, 0x12B0F0, 0x59, 7, b"RS-LP-1"),
    ("RS-LP-S", 0x12B01C, 0x12B100, 0x61, 7, b"RS-LP-S"),
]
# answer builders: name, window start/end, magic, packet size, HMAC input
BUILDERS = [
    ("RSHB", 0xBF90, 0xC1A0, b"RSHB", 0x34, 0xB7, 0xC18D),
    ("RSUP", 0xE3A00, 0xE3D20, b"RSUP", 0x64, 0x8B, 0xE3C3B),
    ("RSMC", 0xE4200, 0xE4580, b"RSMC", 0x74, 0x9B, 0xE4527),
    ("RSLP", 0xE5D00, 0xE6100, b"RSLP", 0x74, 0x9B, 0xE5D27),
]
HMAC_RVA = 0xF2920

# .ggk core RVAs
CORE = {
    "setup": 0xF2B50,
    "verify": 0xF2E00,
    "seal": 0xF3560,
    "unseal": 0xF3790,
    "derive_keys": 0xF1830,
    "key_mask": 0xF26F0,
    "hmac": HMAC_RVA,
}
SLOT_ARRAY = 0x10B569F0
CRITSECT = 0x10B569D8
SLOT_END = 0x10B971B0
SLOT_STRIDE = 0x80F8
EXE_HASH_VA = 0x10B977C8
DLL_HASH_VA = 0x10B977E8
GRF_HASH_VA = 0x10B97808
ATTEST_A = 0x12E9F0
ATTEST_B = 0x12EA10
ATTEST_IDX = 0x12EA30
ATTEST_SBOX = 0x12EA50
SLOT_RVA = 0x12E868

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
        body = zlib.decompressobj(15).decompress(raw[10:]) if raw[:2] == b"\x1f\x8b" else raw
    except zlib.error:
        return None
    i = body.find(b"patch_id")
    if i < 0 or i + len("patch_id") + 4 > len(body):
        return None
    return struct.unpack_from(">I", body, i + len("patch_id"))[0]


def has_text(data: bytes, text: str) -> bool:
    return text.encode("ascii") in data or text.encode("utf-16le") in data


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--game-dir", default=None,
                    help="game folder with rog_shield.dll (default: auto-detect)")
    ap.add_argument("--allow-content-drift", action="store_true",
                    help="accept a newer patch_id and a changed retro_patch.grf "
                         "(content-only patches after this build)")
    args = ap.parse_args()
    global ALLOW_DRIFT
    ALLOW_DRIFT = args.allow_content_drift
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
    check("sha256 == b1da3292..", sha == BUILD_SHA, sha[:16])
    check("size == 1,774,080", len(data) == BUILD_SIZE, str(len(data)))
    check(".ggk section present", ".ggk" in names, str(names))
    check(".ggk executable", bool(ggk) and bool(ggk.Characteristics & 0x20000000),
          f"chars=0x{ggk.Characteristics:08X}" if ggk else "missing")
    check("image base 0x10000000", base == 0x10000000, hex(base))
    pid = patch_id(game)
    if ALLOW_DRIFT:
        check("rore.dat patch_id >= 0x46", pid is not None and pid >= PATCH_ID,
              hex(pid) if pid is not None else "unreadable")
    else:
        check("rore.dat patch_id == 0x46", pid == PATCH_ID,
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
    check("DllSelfHash == 23cb125f..",
          expected is not None and expected.hex() == SELF_HASH,
          (expected or b"").hex()[:16])

    # 3. AttestKey / code-bound section
    key = P.attest_key_from_dll(str(dll))
    check("AttestKey == 1b0a15db..", key.hex() == ATTEST_KEY, key.hex()[:16])
    try:
        mode = P._attest_flag(data, pe)[1]
        check("AttestKey mode == 2 (code-bound)", mode == 2, str(mode))
        cb = P.code_bound_hash(str(dll))
        check("code-bound section is .ggk and hash matches",
              cb.hex() == CODE_HASH, cb.hex()[:16])
    except Exception as e:  # noqa: BLE001
        check("AttestKey mode detection", False, repr(e))

    # 4. descriptors / installed files
    try:
        ck = decode_descriptor(data, pe, 0x127668)
        check("client key descriptor == 8932edac..", ck.hex() == CLIENT_KEY,
              ck.hex()[:16])
    except Exception as e:  # noqa: BLE001
        check("client key descriptor", False, repr(e))
    try:
        dh = decode_descriptor(data, pe, 0x12E900)
        check("dll selfhash descriptor == 23cb125f..", dh.hex() == SELF_HASH,
              dh.hex()[:16])
    except Exception as e:  # noqa: BLE001
        check("dll selfhash descriptor", False, repr(e))
    exe_hash = decode_descriptor(data, pe, 0x12B730)
    grf_hash = decode_descriptor(data, pe, 0x12C850)
    exe = game / "RoRe_Client.exe"
    grf = game / "rog_shield.grf"
    if exe.exists():
        real = hashlib.sha256(exe.read_bytes()).digest()
        check("exe hash descriptor == sha256(RoRe_Client.exe)",
              real == exe_hash and real.hex() == EXE_HASH, real.hex()[:16])
    else:
        check("exe hash descriptor", exe_hash.hex() == EXE_HASH, "exe missing")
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

    patch_grf = game / "retro_patch.grf"
    if patch_grf.exists() and not ALLOW_DRIFT:
        check("retro_patch.grf size", patch_grf.stat().st_size == PATCH_GRF_SIZE,
              str(patch_grf.stat().st_size))
        check("retro_patch.grf sha256",
              hashlib.sha256(patch_grf.read_bytes()).hexdigest() == PATCH_GRF_HASH,
              "hash")

    # 5. .ggk core RVAs / slot layout
    ggk_rva = ggk.VirtualAddress if ggk else 0
    ggk_end = ggk_rva + (ggk.Misc_VirtualSize if ggk else 0)
    for name, rva in CORE.items():
        check(f"{name} is in .ggk", ggk_rva <= rva < ggk_end, hex(rva))
    for name, va in (("slot array", SLOT_ARRAY), ("critsect", CRITSECT),
                     ("slot end", SLOT_END), ("exe hash", EXE_HASH_VA),
                     ("dll hash", DLL_HASH_VA), ("grf hash", GRF_HASH_VA)):
        check(f"{name} immediate present", struct.pack("<I", va) in data,
              f"0x{va:08X}")
    check("slot stride 0x80F8 present", struct.pack("<I", SLOT_STRIDE) in data,
          "0x80F8")
    check("slot array RVA == 0x12E868", rva2off(pe, SLOT_RVA) is not None,
          hex(SLOT_RVA))

    # 6. dispatch anchors
    for rva, opcode in DISPATCH.items():
        got = read(pe, data, rva, 5)
        want = b"\xb8" + struct.pack("<I", opcode)
        check(f"dispatch 0x{opcode:04X} at 0x{rva:X}", got == want,
              got.hex() if got else "-")

    # 7. 0x0C5B (LiveProof) shape: count 1..0x200, total 0x1C+count
    window = read(pe, data, 0xF429D, 0x60)
    check("0x0C5B validates count 1..0x200 and len 0x1C+count",
          all(p in window for p in (b"\x8d\x43\xff", b"\x3d\xff\x01\x00\x00",
                                     b"\x8d\x43\x1c")),
          "patterns")

    # 8. answer builders
    for name, start, end, magic, pkt_len, hmac_len, call_rva in BUILDERS:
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

    # 9. label tables + proof salt
    for name, arva, brva, mult, ln, want in LABELS:
        a = read(pe, data, arva, 16)
        b = read(pe, data, brva, ln)
        got = bytes((a[i & 0xF] ^ b[i] ^ ((i * mult) & 0xFF)) & 0xFF
                    for i in range(ln))
        check(f"label {name} x{mult:02X}", got == want, got.hex())

    # 9b. patch-70 48-byte client hello: "RSHS2" token + send size 0x30
    hello_win = read(pe, data, 0xF2B50, 0x300)
    check("48-byte hello uses RSHS2 token",
          b"\x52\x53\x48\x53" in hello_win and b"\xc6\x45\x80\x32" in hello_win,
          "RSHS + 0x32")
    hs_win = read(pe, data, 0xB000, 0x140)
    check("handshake sends 0x30 (48) bytes",
          b"\xb8\x30\x00\x00\x00" in hs_win, "mov eax,0x30")

    # 10. attestation: 175-byte proof, new flags, q, dev token
    proof_window = data[rva2off(pe, 0xB540):rva2off(pe, 0xB590)]
    check("proof HMAC call at 0xB561",
          data[rva2off(pe, 0xB561)] == 0xE8, "e8")
    check("proof buffer size 175 (0xAF)",
          b"\x68\xaf\x00\x00\x00" in data[rva2off(pe, 0xB4E0):rva2off(pe, 0xB580)],
          "push 0xAF")
    check("attestation |sv=1", b"|sv=1" in data, "string")
    check("attestation |lp=1", b"|lp=1" in data, "string")
    check("attestation |pramool=1", b"|pramool=1" in data, "string")
    check("attestation |q word 0x717c",
          b"\x66\xc7\x84\x35\x40\xfe\xff\xff\x7c\x71" in data,
          "mov word [ebp+esi-0x1c0],0x717c")
    check("dev_token.bin path", has_text(data, r"rog_shield\dev_token.bin"), "path")
    check("dev token ECDSA_P256", has_text(data, "ECDSA_P256"), "alg")
    check("dev token ECCPUBLICBLOB", has_text(data, "ECCPUBLICBLOB"), "blob")

    # 10b. dev_token.bin exact format and machine binding (0x3B0D0)
    tok = read(pe, data, 0x3B0D0, 0x700)
    check("dev token magic 5bd2079e31c46ae8",
          read(pe, data, 0x12B1D4, 8) == bytes.fromhex("5bd2079e31c46ae8"),
          "magic")
    check("dev token 104-byte file (read 0x69, accept 0x68)",
          b"\x6a\x69" in tok and b"\x83\xfe\x68" in tok,
          "push 0x69 / cmp esi,0x68")
    check("dev token version fld at [8] == 1", b"\x83\xfe\x01" in tok,
          "cmp esi,1")
    check("dev token SHA-256 over 40-byte header",
          b"\x6a\x28" in tok and b"\x6a\x20" in tok, "0x28 hash / 0x20 out")
    check("dev token ECDSA blob ECS1 cbKey=32",
          read(pe, data, 0x12B1E0, 8) == b"ECS1\x20\x00\x00\x00",
          "ECS1 + 0x20")
    check("dev token expiry divisor 0xd6bf94d5e57a42bd",
          b"\xbd\x42\x7a\xe5" in tok and b"\xd5\x94\xbf\xd6" in tok,
          "FILETIME -> Unix seconds")
    check("dev token binds 16-char hwid", b"\xbe\x0c\x00\x00\x00" in tok,
          "mov esi,0xC")
    # flag globals are read-only .rdata constants -> always sent as 1
    rdata = next(s for s in pe.sections if s.Name.startswith(b".rdata"))
    check(".rdata read-only (flag globals are constants)",
          bool(rdata.Characteristics & 0x40000000)
          and not (rdata.Characteristics & 0x80000000),
          hex(rdata.Characteristics))
    for nm, va in (("pramool", 0x101318C8), ("relic", 0x10131CCC),
                   ("lockdeal", 0x101295E4)):
        check(f"{nm} default 1 in .rdata",
              read(pe, data, va - 0x10000000, 1) == b"\x01", "01")

    # 11. new anti-cheat surface that matters to a headless relay
    for text in (
        "W15 window messages",
        "loopback-connect",
        "(OpenKore's default XKore port)",
        "Monitor stall diagnostics",
        "KNOWN BOT FILE",
        "Input Director",
        "Interception driver found",
    ):
        check(f"anti-cheat string: {text[:32]}", has_text(data, text), "present")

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
