#!/usr/bin/env python3
"""Patch-86 (`783a6b6f`) attestation |q= quote.

Verified offline against `rog_shield.dll 783a6b6f` (1,820,160 B) through
`c-probes/q86_probe.c` (dispatcher `0x0EF080`): 11 variants x 16 B
nibbles x 2 public-key sets = **352/352 match** (`PROVEN (Binary / Offline)`).

Per-build layout (differs from Patch 70):

  variant  = server_pub[0x0D] % 11          (was server_pub[0x17] % 12)
  nibble   = server_pub[0x16] & 0x0F        (was server_pub[0x03] & 0x0F)
  uses_B   = [1,1,1,1,1,0,1,0,1,1,1]       (9/11 hash a RoRe_Client.exe slice)
  A        = b22d47395bb0b857b7b7f8e58ed90e57   ([0x1631DC] ^ [0x133AC8])

Each variant is the same template as Patch 70:

  buf = const(4) || parts...
  h   = SHA-256(buf)
  for (shift, tail) in rounds:
      h = SHA-256(h || A[(i+shift)&0xF] for i in 0..15 || tail)
  key = A[(i+key_shift)&0xF] ^ key_xor
  q   = HMAC-SHA256(key, h || server_pub)[slice]

Run:
  python python\\patch86_q.py --selftest            # needs q86_probe.exe + DLL
  python python\\patch86_q.py --host RoRe_Client.exe --spub <hex32> --cpub <hex32>
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import re
import subprocess
import sys
from pathlib import Path

import _paths

# Patch-86 shared key A (RSHS2 / |q=), 16 B.
A = bytes.fromhex("b22d47395bb0b857b7b7f8e58ed90e57")

# Dispatcher tables: T1 = slice length, T2 = offset multiplier (0x133A7C/0x133A9C).
T1 = [
    0x01A3, 0x01EE, 0x01F1, 0x018F, 0x013E, 0x0117, 0x01BA, 0x0077,
    0x016E, 0x01EF, 0x006C, 0x00AC, 0x0050, 0x00AF, 0x0139, 0x010D,
]
T2 = [
    0xF647, 0xF829, 0x8FA1, 0x63E5, 0x926E, 0x0D1D, 0x02AA, 0x149C,
    0xED64, 0x916E, 0xF392, 0xB971, 0x68EE, 0xCB99, 0x3BF8, 0xBC61,
]
USES_B = [1, 1, 1, 1, 1, 0, 1, 0, 1, 1, 1]

# const, buffer order, hash rounds (A shift, tail byte), key shift/xor, MAC slice.
VARIANTS = {
    0:  ("dbe01876", ("sp", "A_rev", "B_rev", "cp_rev"),
         ((-7, 0x7C), (6, 0x53)), 1, 0x70, (15, 31)),
    1:  ("db781340", ("cp_rev", "B", "sp_rev", "A_rev"),
         ((-4, 0xB3), (-5, 0xA8), (-8, 0xC7)), 8, 0xD4, (14, 30)),
    2:  ("f8f61e3c", ("sp", "cp", "A_rev", "B_rev"),
         ((-7, 0x92), (2, 0xED), (7, 0x13)), 11, 0xF1, (1, 17)),
    3:  ("93f22552", ("A", "sp", "B", "cp_rev"),
         ((-4, 0xB3), (-1, 0x5E)), 12, 0x59, (9, 25)),
    4:  ("9f9f5d50", ("A_rev", "cp_rev", "sp", "B"),
         ((4, 0xC3), (-5, 0x6F), (-2, 0xFD), (2, 0x68)), 9, 0xE2, (0, 16)),
    5:  ("7a69b010", ("A_rev", "sp_rev", "cp"),
         ((-1, 0x61),), 15, 0x90, (13, 29)),
    6:  ("4011614b", ("sp", "cp_rev", "B", "A"),
         ((-3, 0xA9), (-6, 0xAD)), 15, 0xBB, (5, 21)),
    7:  ("d08d6c91", ("A", "sp", "cp_rev"),
         ((3, 0xFF), (2, 0x77), (-6, 0x86), (6, 0x3A)), 3, 0x6E, (14, 30)),
    8:  ("33ca1b52", ("sp", "B", "cp_rev", "A"),
         ((-5, 0xF1), (-7, 0x12), (2, 0x11), (1, 0x98)), 14, 0x34, (4, 20)),
    9:  ("12206c0b", ("B_rev", "sp_rev", "cp_rev", "A"),
         ((2, 0x52), (-3, 0xD7)), 11, 0xEE, (0, 16)),
    10: ("16e6ddff", ("sp_rev", "B", "cp", "A"),
         ((-1, 0x87),), 10, 0xD3, (1, 17)),
}


def b_value(host: bytes, nibble: int) -> bytes:
    """16-byte B = SHA-256(host[offset : offset + T1[nibble]])[:16]."""
    if not 0 <= nibble < 16:
        raise ValueError("nibble must be 0..15")
    t1, t2 = T1[nibble], T2[nibble]
    offset = (t2 * len(host)) >> 16
    if offset + t1 > len(host):
        raise ValueError("host file too short for this nibble")
    return hashlib.sha256(host[offset:offset + t1]).digest()[:16]


def q_variant(n: int, server_pub: bytes, client_pub: bytes, b: bytes) -> bytes:
    """Compute q for variant n (0..10) exactly as the DLL does."""
    if len(server_pub) != 32 or len(client_pub) != 32 or len(b) != 16:
        raise ValueError("expected 32/32/16-byte inputs")
    const, order, rounds, key_shift, key_xor, sl = VARIANTS[n]
    parts = {
        "sp": server_pub, "sp_rev": server_pub[::-1],
        "cp": client_pub, "cp_rev": client_pub[::-1],
        "A": A, "A_rev": A[::-1],
        "B": b, "B_rev": b[::-1],
    }
    buf = bytes.fromhex(const) + b"".join(parts[p] for p in order)
    h = hashlib.sha256(buf).digest()
    for shift, tail in rounds:
        k = bytes(A[(i + shift) & 0xF] for i in range(16))
        h = hashlib.sha256(h + k + bytes([tail])).digest()
    key = bytes(A[(i + key_shift) & 0xF] ^ key_xor for i in range(16))
    mac = hmac.new(key, h + server_pub, hashlib.sha256).digest()
    return mac[sl[0]:sl[1]]


def q_quote(server_pub: bytes, client_pub: bytes, host_exe) -> str:
    """Return the 32-hex `|q=` quote for this host executable (Patch 86)."""
    if len(server_pub) != 32 or len(client_pub) != 32:
        raise ValueError("public keys must be 32 bytes")
    host = Path(host_exe).read_bytes()
    variant = server_pub[0x0D] % 11
    nibble = server_pub[0x16] & 0x0F
    b = b_value(host, nibble) if USES_B[variant] else bytes(16)
    return q_variant(variant, server_pub, client_pub, b).hex()


def selftest(probe_path: str | None = None, dll_path: str | None = None) -> int:
    probe = _paths.probe("q86_probe.exe", probe_path)
    if probe is None:
        print("missing q86_probe.exe (build c-probes/q86_probe.c first, "
              "or pass --probe)")
        return 2
    dll = _paths.dll_path(dll_path)
    out = subprocess.run([str(probe), str(dll)], capture_output=True,
                         text=True, timeout=120).stdout
    host = probe.read_bytes()
    total = bad = 0
    for line in out.splitlines():
        m = re.match(r"([AB]) v=(\d+) n=(\d+) ret=\d+ q=([0-9a-f]{32})", line)
        if not m:
            continue
        kind, v, n, want = m.group(1), int(m.group(2)), int(m.group(3)), m.group(4)
        base = 0x10 if kind == "A" else 0x40
        sp = bytearray(((base + i) & 0xFF) for i in range(32))
        sp[0x0D] = v
        sp[0x16] = n
        cpbase = 0xA0 if kind == "A" else 0x20
        cp = bytes(((cpbase + i) & 0xFF) for i in range(32))
        b = b_value(host, n) if USES_B[v] else bytes(16)
        got = q_variant(v, bytes(sp), cp, b).hex()
        total += 1
        if got != want:
            bad += 1
            print(f"FAIL {kind} v={v:02d} n={n:02d} got={got} want={want}")
    print(f"{total - bad}/{total} oracle vectors match")
    return 0 if total and bad == 0 else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="Patch-86 |q= builder")
    ap.add_argument("--selftest", action="store_true",
                    help="compare against the real DLL via q86_probe.exe")
    ap.add_argument("--probe", help="q86_probe.exe (default: auto-detect)")
    ap.add_argument("--dll", help="rog_shield.dll (default: auto-detect)")
    ap.add_argument("--host", help="host executable used for B")
    ap.add_argument("--spub", help="32-byte server public key (hex)")
    ap.add_argument("--cpub", help="32-byte client public key (hex)")
    args = ap.parse_args()
    if args.selftest:
        return selftest(args.probe, args.dll)
    if not (args.host and args.spub and args.cpub):
        ap.print_help()
        return 0
    print(q_quote(bytes.fromhex(args.spub), bytes.fromhex(args.cpub), args.host))
    return 0


if __name__ == "__main__":
    sys.exit(main())
