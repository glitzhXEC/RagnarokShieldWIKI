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
  answer[0x54:0x74] MAC

Two MAC forms exist in the binary; only the second is used on the wire:

  sync   (0x0F26F0-era selftest only)
         HMAC(AttestKey, "RS-LP-1" || conn64 || answer[0:0x54])

  async  (what the live Patch 86 client sends, verified 2/2 on 2026-12-02)
         K2  = HMAC(AttestKey, "RS-LP-K2" || c2s_key(32) || s2c_key(32))
         MAC = HMAC(K2, "RS-LP-2" || conn64 || answer[0:0x54])

  Both "RS-LP-K2" and "RS-LP-2" are runtime-decoded in the DLL and never appear
  as strings (tables 0x135094/0x13513C and 0x13514C/0x135184 in Patch 86).

Usage:
  python tools/rslp_build.py --selftest
  python tools/rslp_build.py --selftest --dll rore-runtime/RoRe_v6_patch70/rog_shield.dll
  python tools/rslp_build.py --selftest --c2s <64 hex> --s2c <64 hex>   # live MAC form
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
MAC_LABEL = b"RS-LP-1"          # sync branch only
K2_LABEL = b"RS-LP-K2"
MAC_LABEL_LIVE = b"RS-LP-2"     # wire path


def derive_seed(attest: bytes, conn64: bytes, slot_id: int, hdr16: bytes) -> bytes:
    if len(conn64) != 64 or len(hdr16) != 16:
        raise ValueError("conn64 must be 64 bytes and hdr16 16 bytes")
    msg = SEED_LABEL + conn64 + struct.pack("<I", slot_id & 0xFFFFFFFF) + hdr16
    return hmac.new(attest, msg, hashlib.sha256).digest()


def derive_mac_key(attest: bytes, c2s: bytes, s2c: bytes) -> bytes:
    """K2 = HMAC-SHA256(AttestKey, "RS-LP-K2" || c2s || s2c) — live wire path."""
    if len(c2s) != 32 or len(s2c) != 32:
        raise ValueError("c2s and s2c must be 32 bytes")
    return hmac.new(attest, K2_LABEL + c2s + s2c, hashlib.sha256).digest()


def build_rslp(attest: bytes, conn64: bytes, slot_id: int, hdr16: bytes,
               result, frame_now: int, frame_prev: int,
               elapsed_ms: int, c2s: bytes | None = None, s2c: bytes | None = None) -> bytes:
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
    if c2s is not None and s2c is not None:
        mac_key = derive_mac_key(attest, c2s, s2c)
        label = MAC_LABEL_LIVE
    else:
        mac_key = attest
        label = MAC_LABEL
    ans[84:116] = hmac.new(mac_key, label + conn64 + bytes(ans[0:84]), hashlib.sha256).digest()
    return bytes(ans)


def dll_hmac(dll: Path, key: bytes, data: bytes, rva: str = "F2920") -> bytes:
    probe = _paths.probe("key_probe.exe")
    if probe is None:
        raise FileNotFoundError(
            "key_probe.exe not found (build c-probes/key_probe.c or set RORE_PROBE_DIR)")
    out = subprocess.run(
        [str(probe), "hmac", str(dll), rva, key.hex(), data.hex()],
        capture_output=True, text=True, timeout=30).stdout
    if "hmac=" not in out:
        raise RuntimeError(out)
    return bytes.fromhex(out.split("hmac=")[1].split()[0])


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dll", default=None, help="target DLL for the HMAC cross-check (Patch 70 or 86)")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--c2s", default=None, help="session c2s key (64 hex) for the live MAC form")
    ap.add_argument("--s2c", default=None, help="session s2c key (64 hex) for the live MAC form")
    ap.add_argument("--hmac-rva", default="F2920",
                    help="HMAC wrapper RVA (Patch 70 F2920, Patch 86 FB450)")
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
    print(f"python MAC  {'OK' if py_mac == ans[84:] else 'FAIL'} (sync RS-LP-1)")

    if args.c2s and args.s2c:
        c2s = bytes.fromhex(args.c2s)
        s2c = bytes.fromhex(args.s2c)
        k2 = derive_mac_key(P70_ATTEST, c2s, s2c)
        ans_live = build_rslp(P70_ATTEST, conn, slot, hdr, res, 1000, 940, 12, c2s=c2s, s2c=s2c)
        live_in = MAC_LABEL_LIVE + conn + ans_live[:84]
        py_live = hmac.new(k2, live_in, hashlib.sha256).digest()
        print(f"K2          {k2.hex()}")
        print(f"rslp live   {ans_live.hex()}")
        print(f"python MAC live {'OK' if py_live == ans_live[84:] else 'FAIL'} (RS-LP-2)")
        ok &= py_live == ans_live[84:]
        if args.dll:
            dll_live = dll_hmac(Path(args.dll), k2, live_in, args.hmac_rva)
            print(f"dll MAC live    {'OK' if dll_live == ans_live[84:] else 'FAIL'}")
            ok &= dll_live == ans_live[84:]

    if args.dll:
        dll = Path(args.dll)
        # 1) HMAC wrapper matches Python on the seed input
        seed_in = SEED_LABEL + conn + struct.pack("<I", slot) + hdr
        dll_seed = dll_hmac(dll, P70_ATTEST, seed_in, args.hmac_rva)
        print(f"dll seed    {'OK' if dll_seed == seed else 'FAIL'}")
        ok &= dll_seed == seed
        # 2) HMAC wrapper matches Python on the RSLP MAC input
        dll_mac = dll_hmac(dll, P70_ATTEST, mac_in, args.hmac_rva)
        print(f"dll MAC     {'OK' if dll_mac == ans[84:] else 'FAIL'}")
        ok &= dll_mac == ans[84:]

    print("SELFTEST", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
