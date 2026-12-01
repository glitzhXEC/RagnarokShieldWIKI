#!/usr/bin/env python3
"""Patch-70 RSLP (0x0C5B answer) builder — offline model.

Derived from rog_shield!0xE5940 (worker) and 0xE4880 (VM runner):

  seed = HMAC-SHA256(AttestKey,
                     "RS-LP-S" || conn[0x48:0x88] || LE32(slot_id) || hdr16)

  answer[0x00:0x04] "RSLP"
  answer[0x04:0x08] slot_id (question dword)
  answer[0x08]      status
  answer[0x09]      fault
  answer[0x0A:0x0C] steps
  answer[0x0C:0x2C] sha256 digest
  answer[0x2C:0x3C] VM outputs (4 x LE32)
  answer[0x3C:0x40] frame delta
  answer[0x40:0x44] elapsed ms
  answer[0x44:0x54] header16
  answer[0x54:0x74] HMAC-SHA256(AttestKey,
                     "RS-LP-1" || conn[0x48:0x88] || answer[0:0x54])

Usage:
  python tools/rslp_build.py --selftest
  python tools/rslp_build.py --selftest --dll rore-runtime/RoRe_v6_patch70/rog_shield.dll
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import liveproof_vm as VM  # noqa: E402
import _paths  # noqa: E402

P70_ATTEST = bytes.fromhex(
    "1b0a15db9ff228912d4a8164b3f6eddcdcfe09adc8e142c860618eb10baef33e")
SEED_LABEL = b"RS-LP-S"
MAC_LABEL = b"RS-LP-1"


def derive_seed(attest: bytes, conn64: bytes, slot_id: int, hdr16: bytes) -> bytes:
    if len(conn64) != 64 or len(hdr16) != 16:
        raise ValueError("conn64 must be 64 bytes and hdr16 16 bytes")
    msg = SEED_LABEL + conn64 + struct.pack("<I", slot_id & 0xFFFFFFFF) + hdr16
    return hmac.new(attest, msg, hashlib.sha256).digest()


def build_rslp(attest: bytes, conn64: bytes, slot_id: int, hdr16: bytes,
               result, frame_now: int, frame_prev: int,
               elapsed_ms: int) -> bytes:
    ans = bytearray(116)
    ans[0:4] = b"RSLP"
    ans[4:8] = struct.pack("<I", slot_id & 0xFFFFFFFF)
    ans[8] = result.status & 0xFF
    ans[9] = result.fault & 0xFF
    ans[10:12] = struct.pack("<H", result.steps & 0xFFFF)
    ans[12:44] = result.digest
    outs = list(result.outputs)[:4]
    while len(outs) < 4:
        outs.append(0)
    for i, v in enumerate(outs):
        ans[44 + i * 4:48 + i * 4] = struct.pack("<I", v & 0xFFFFFFFF)
    delta = (frame_now - frame_prev) & 0xFFFFFFFF
    ans[60:64] = struct.pack("<I", delta)
    ans[64:68] = struct.pack("<I", elapsed_ms & 0xFFFFFFFF)
    ans[68:84] = hdr16
    mac_in = MAC_LABEL + conn64 + bytes(ans[0:84])
    ans[84:116] = hmac.new(attest, mac_in, hashlib.sha256).digest()
    return bytes(ans)


def dll_hmac(dll: Path, key: bytes, data: bytes) -> bytes:
    probe = _paths.probe("key_probe.exe")
    if probe is None:
        raise FileNotFoundError(
            "key_probe.exe not found (build c-probes/key_probe.c or set RORE_PROBE_DIR)")
    out = subprocess.run(
        [str(probe), "hmac", str(dll), "F2920", key.hex(), data.hex()],
        capture_output=True, text=True, timeout=30).stdout
    if "hmac=" not in out:
        raise RuntimeError(out)
    return bytes.fromhex(out.split("hmac=")[1].split()[0])


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dll", default=None, help="patch-70 DLL for HMAC cross-check")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if not args.selftest:
        ap.print_help()
        return 2

    conn = bytes(range(0x40, 0x80))
    hdr = bytes.fromhex("00112233445566778899aabbccddeeff")
    slot = 0x12345678
    host = (0x11223344, 0x55667788, 0x99AABBCC)

    ops = [VM.OP_LDI, 0, 0x44, 0x33, 0x22, 0x11,
           VM.OP_HASHREG, 0,
           VM.OP_HOST, 0, 0,
           VM.OP_HOST, 1, 1,
           VM.OP_HASHREG, 0,
           VM.OP_SETOUT, 0, 0,
           VM.OP_HALT]
    seed = derive_seed(P70_ATTEST, conn, slot, hdr)
    blob = VM.encode_blob(VM.assemble(ops, seed), seed)
    res = VM.run(blob, seed, slot, hdr, host=host)
    ans = build_rslp(P70_ATTEST, conn, slot, hdr, res,
                     frame_now=1000, frame_prev=940, elapsed_ms=12)

    print(f"seed        {seed.hex()}")
    print(f"status={res.status} fault={res.fault} steps={res.steps}")
    print(f"digest      {res.digest.hex()}")
    print(f"outputs     {res.outputs}")
    print(f"rslp len    {len(ans)}")
    print(f"rslp        {ans.hex()}")
    print(f"rslp[0x54:] {ans[84:].hex()}")

    ok = len(ans) == 116 and ans[:4] == b"RSLP"
    mac_in = MAC_LABEL + conn + ans[:84]
    py_mac = hmac.new(P70_ATTEST, mac_in, hashlib.sha256).digest()
    ok &= py_mac == ans[84:]
    print(f"python MAC  {'OK' if py_mac == ans[84:] else 'FAIL'}")

    if args.dll:
        dll = Path(args.dll)
        # 1) HMAC wrapper matches Python on the seed input
        seed_in = SEED_LABEL + conn + struct.pack("<I", slot) + hdr
        dll_seed = dll_hmac(dll, P70_ATTEST, seed_in)
        print(f"dll seed    {'OK' if dll_seed == seed else 'FAIL'}")
        ok &= dll_seed == seed
        # 2) HMAC wrapper matches Python on the RSLP MAC input
        dll_mac = dll_hmac(dll, P70_ATTEST, mac_in)
        print(f"dll MAC     {'OK' if dll_mac == ans[84:] else 'FAIL'}")
        ok &= dll_mac == ans[84:]

    print("SELFTEST", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
