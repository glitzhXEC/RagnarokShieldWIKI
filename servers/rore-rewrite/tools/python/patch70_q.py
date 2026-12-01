#!/usr/bin/env python3
"""Patch-70 |q= building blocks.

Implemented and verified:

  B = SHA-256(host_executable[offset : offset + T1[nibble]])[:16]
      offset = (T2[nibble] * host_executable_size) >> 16
      nibble = server_pub[3] & 0x0F

The host executable is what 0xE6D50 reads with GetModuleFileNameW(NULL):
in the official client that is RoRe_Client.exe, not python.exe/OpenKore.
The built-in B/Q vectors are tied to the exact tools/patch70_q_probe.exe
binary; regenerate them if that probe is rebuilt.

All 12 HMAC/SHA variant functions (0..11) are implemented and verified
offline against `patch70_q_probe.exe` (16/16 B + 24/24 q PASS).

Run:
  python servers/rore-rewrite/tools/python/patch70_q.py --selftest
  python servers/rore-rewrite/tools/python/patch70_q.py --host RoRe_Client.exe --nibble 0
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
from pathlib import Path

import _paths

# Constant A: [0x10129A20] XOR [0x101581D4] (16 bytes).
A = bytes.fromhex("865830d1385d27e87d516492bca9dd9c")

# 0xE6D50 table pairs, indexed by server_pub[3] & 0xF.
T1 = [
    0x01AF, 0x0120, 0x014F, 0x00F9, 0x008A, 0x0142, 0x00E4, 0x0083,
    0x01FA, 0x0066, 0x012F, 0x0157, 0x01A3, 0x01C7, 0x00CF, 0x0095,
]
T2 = [
    0x4DD6, 0x256B, 0x547D, 0x2A61, 0xED4B, 0xD250, 0x3D78, 0x9070,
    0xA7D6, 0x0A38, 0xAB50, 0xC381, 0xB7C2, 0xA684, 0xD134, 0x8756,
]

# B values produced by 0xE6D50 when the host is tools/patch70_q_probe.exe.
B_VECTORS = {
    0: "5f1db27adf470ce23240bba176a41f2a",
    1: "152280bab222ebf77aa1ead1d0f19af3",
    2: "2cb31b4070f7f874edbb0c752cdd8451",
    3: "494662177791c10821a96872808fb496",
    4: "c53fc950d5c35a4e65106105e77dc804",
    5: "0b11110b1a5f9e607bc81b942c4d0867",
    6: "d8d6411a35b4f0184443cc208b509670",
    7: "6ae3df4f44821d220c3864dfbb4d07fb",
    8: "3fa6c78b676cb832e352153b9137addd",
    9: "881f3ce81e7b2cc379e272277cfcbaec",
    10: "32c852ba30df7d272aeac3884a8ad35c",
    11: "f6aec072ed6021c2c4a31865b7580256",
    12: "00176fb81e6fa31bff90f53cee202e5b",
    13: "11925d867f0ba8f7c4c8ccbd05822907",
    14: "9f73ecbdac20a223e07f161443fc6191",
    15: "1e1da9345a89188d928ea76ecabc331f",
}

# q oracle vectors for server_pub = 0x10..0x2f (with [0x17]=variant, [3]=0)
# and client_pub = 0xa0..0xbf, host = tools/patch70_q_probe.exe.
Q_VECTORS = {
    0: "9ad7fd01e381e11fa10f479664f5bea0",
    1: "e4d40e85f28da5d72209df223ba20665",
    2: "fc21468007797b10a8cf0c1942d3ac55",
    3: "cb050c44f43f462bcccf787148cb6aac",
    4: "943b64b9b605024d9a6601e059bda237",
    5: "7f8852e19dca71b8c88443cfd55d430e",
    6: "05cdf1ff873fdf4f5464de3769ce3b24",
    7: "6cb66a40f1ac2728b10ac8a1f44d97e9",
    8: "1bfa5cb0b8af6412d1ef6effd5b84e55",
    9: "455d41433e472169b704705d31fa6298",
    10: "7c1f06fc189884acb887b0c9478e0dcd",
    11: "dd01391cb08da7e890c537afc1087c74",
}

W_VECTORS = {
    0: "93dd0e1d446198a508717f7481245f8e",
    1: "b4ee361a8ddb36fd9af1d24f8afabc8a",
    2: "16267fba27d55274e9f19c98eebd7b31",
    3: "53669768d568868df33434aadb9d55c3",
    4: "9f56d48861065288f12398a38d5b7c83",
    5: "e863f006b0cf2dcaeac1761febcd8e89",
    6: "c074a4f58b89904109bbec91ffc0d302",
    7: "3631af5fa4498b1750a99fbc9702e1f1",
    8: "f5237a6b6c0fd299b918aa1530ecc65b",
    9: "cd3b1a6baec8747496d7a874f7ca0b39",
    10: "37fe08cf76e09feda7eaa1bb29aaa6e2",
    11: "8e1ab167ce428315c20a4f6fc59f0fd3",
}


def b_value(host: bytes, nibble: int) -> bytes:
    """Return the 16-byte B that 0xE6D50 would produce for this host file."""
    if not 0 <= nibble < 16:
        raise ValueError("nibble must be 0..15")
    t1, t2 = T1[nibble], T2[nibble]
    offset = (t2 * len(host)) >> 16
    if offset + t1 > len(host):
        raise ValueError("host file too short for this nibble")
    return hashlib.sha256(host[offset:offset + t1]).digest()[:16]


# const, buffer order, hash rounds (A shift, tail byte), final key shift/xor,
# and the 16-byte mac slice.  Verified against the offline oracle for all 12.
VARIANTS = {
    0:  ("3b7cc6c9", ("sp", "B_rev", "A", "cp_rev"),
         ((3, 0x67),), 1, 0xED, (6, 22)),
    1:  ("4a766930", ("sp_rev", "A_rev", "B", "cp_rev"),
         ((6, 0x2F), (-3, 0x62)), 4, 0x0A, (15, 31)),
    2:  ("2432076f", ("A_rev", "cp_rev", "sp"),
         ((-1, 0x12), (-8, 0x5E), (-5, 0x04)), 8, 0x96, (2, 18)),
    3:  ("919e4248", ("sp_rev", "A", "cp"),
         ((7, 0x81), (-2, 0xD6), (-4, 0x0E), (-4, 0x05)), 3, 0xB6, (2, 18)),
    4:  ("a81bd11a", ("sp", "A_rev", "cp_rev"),
         ((1, 0x7F),), 0xB, 0x3A, (4, 20)),
    5:  ("6a6627f3", ("B_rev", "sp_rev", "A", "cp_rev"),
         ((-2, 0x6A), (-8, 0xAE), (3, 0xD2)), 8, 0xF5, (7, 23)),
    6:  ("18a4ecaf", ("sp_rev", "cp", "A"),
         ((1, 0xC1), (5, 0xBB)), 3, 0xB0, (4, 20)),
    7:  ("23afd83d", ("B_rev", "cp_rev", "sp_rev", "A"),
         ((-2, 0x84),), 0xD, 0xCB, (15, 31)),
    8:  ("ddc477e8", ("sp_rev", "B", "cp_rev", "A_rev"),
         ((4, 0x5A), (-2, 0x1A), (-4, 0x84)), 7, 0xC2, (15, 31)),
    9:  ("e344318f", ("cp_rev", "sp", "A_rev"),
         ((5, 0xB1),), 0xD, 0xC9, (0, 16)),
    10: ("2ee72d57", ("cp", "B", "A", "sp"),
         ((7, 0x40), (4, 0x22)), 7, 0x1D, (4, 20)),
    11: ("889fc3ec", ("A", "cp", "sp_rev"),
         ((4, 0x7E), (-5, 0x0C)), 1, 0xE1, (14, 30)),
}


def q_variant(n: int, server_pub: bytes, client_pub: bytes, b: bytes) -> bytes:
    """Compute q for variant n (0..11) exactly as the DLL does."""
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


def q_variant0(server_pub: bytes, client_pub: bytes, b: bytes) -> bytes:
    return q_variant(0, server_pub, client_pub, b)


def q_variant1(server_pub: bytes, client_pub: bytes, b: bytes) -> bytes:
    return q_variant(1, server_pub, client_pub, b)


def q_quote(server_pub: bytes, client_pub: bytes, host_exe) -> str:
    """Return the 32-hex `|q=` quote for this host executable (Patch 70)."""
    if len(server_pub) != 32 or len(client_pub) != 32:
        raise ValueError("public keys must be 32 bytes")
    host = Path(host_exe).read_bytes()
    nibble = server_pub[3] & 0x0F
    variant = server_pub[0x17] % 12
    uses_b = "B" in VARIANTS[variant][1] or "B_rev" in VARIANTS[variant][1]
    b = b_value(host, nibble) if uses_b else bytes(16)
    return q_variant(variant, server_pub, client_pub, b).hex()


def selftest(probe_path: str | None = None) -> int:
    probe = _paths.probe("patch70_q_probe.exe", probe_path)
    if probe is None:
        print("missing patch70_q_probe.exe (build c-probes/patch70_q_probe.c first, "
              "or pass --probe)")
        return 2
    host = probe.read_bytes()
    bad = 0
    for nibble, want in B_VECTORS.items():
        got = b_value(host, nibble).hex()
        ok = got == want
        if not ok:
            bad += 1
        print(f"{'PASS' if ok else 'FAIL'}  B[{nibble:02d}] {got}  expected {want}")
    print(f"\n{16 - bad}/16 B vectors match")

    cp = bytes(range(0xA0, 0xC0))
    b0 = bytes.fromhex(B_VECTORS[0])
    qbad = 0
    for v in range(12):
        sp = bytearray(range(0x10, 0x30))
        sp[0x17] = v
        sp[3] = 0
        got = q_variant(v, bytes(sp), cp, b0).hex()
        want = Q_VECTORS[v]
        ok = got == want
        if not ok:
            qbad += 1
            bad += 1
        print(f"{'PASS' if ok else 'FAIL'}  q[{v:02d}] {got}  expected {want}")
    print(f"\n{12 - qbad}/12 q variants match")

    cp2 = bytes(range(0x20, 0x40))
    b5 = bytes.fromhex(B_VECTORS[5])
    wbad = 0
    for v in range(12):
        sp = bytearray(range(0x40, 0x60))
        sp[0x17] = v
        sp[3] = 5
        got = q_variant(v, bytes(sp), cp2, b5).hex()
        want = W_VECTORS[v]
        ok = got == want
        if not ok:
            wbad += 1
            bad += 1
        print(f"{'PASS' if ok else 'FAIL'}  w[{v:02d}] {got}  expected {want}")
    print(f"\n{12 - wbad}/12 generalisation q vectors match")
    return 0 if bad == 0 else 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--probe", help="patch70_q_probe.exe (default: search tools/bin, c-probes/bin, ...)")
    ap.add_argument("--host", help="file 0xE6D50 would read (main module)")
    ap.add_argument("--nibble", type=int, default=0)
    args = ap.parse_args()
    if args.selftest or not args.host:
        return selftest(args.probe)
    host = Path(args.host).read_bytes()
    print(b_value(host, args.nibble).hex())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
