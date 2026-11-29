#!/usr/bin/env python3
"""Eternal-Origin GRF-hash challenge response (0x5564 request -> 0x5567 reply).

Solved 2026-11-26:

    v_i   = int.from_bytes(xxh3_128(file_i).digest()[:8], "big")   # 9 files
    A     = sha256("".join(str(v_i) for v_i in order)).hexdigest()
    B     = sha256(hmac_sha256(identity, str(C) + A)).hexdigest()
    reply = 67 55 8A 00 | A (64 ASCII) | 00 | B (64 ASCII) | 00 | C (u32 LE)

The request is:
    64 55 10 00 | A' (u32) | B' (u32) | C (u32 LE, Unix seconds)

Usage:
    python servers/eternal-origin/tools/python/eo_grfhash.py --selftest
    python servers/eternal-origin/tools/python/eo_grfhash.py --target "C:\\path\\to\\Eternal-Origin" --time 1795625537
    python servers/eternal-origin/tools/python/eo_grfhash.py --target ... --request 6455100026040a33d1ff51f84112076b
    python servers/eternal-origin/tools/python/eo_grfhash.py --target ... --request ... --expect <0x8A hex>
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import os
import struct
import sys

try:
    import xxhash
except ImportError:
    print("need xxhash: python -m pip install xxhash", file=sys.stderr)
    raise

FILES = [
    "data.grf",
    "ro-costume.grf",
    "ro-exclusive.grf",
    "ro-main.grf",
    "ro-map.grf",
    "ro-patch.grf",
    "ro-style.grf",
    r"System\itemInfo_true.lub",
    r"System\Monster_Size_Effect_new.lub",
]

IDENTITY = b"x85OQnUg2MCaykZNUxbhkVtZWx3ClhQ3zhA6nO8Rmj1pAFDdAAKcmrn2qZS5PDR6"
REQ_OPCODE = 0x5564
RESP_OPCODE = 0x5567
RESP_LEN = 0x8A

# C (server Unix time) -> expected hex B (full for the first, prefix for the rest)
SELFTEST = [
    (1795625537, "a56a863da0166ad6ceae03f3dcae800da46d1cf9057e88d7d214ccae16646f64"),
    (1795626042, "699df6a94f3558b0"),
    (1795626044, "11d7f8efa07d34c8"),
    (1795626047, "db95e4d64db93e8a"),
    (1795626049, "81893bf7a9f8e02a"),
]


def compute_a(target: str) -> str:
    values = []
    for name in FILES:
        path = os.path.join(target, name)
        hasher = xxhash.xxh3_128()
        with open(path, "rb") as fh:
            for block in iter(lambda: fh.read(1 << 20), b""):
                hasher.update(block)
        values.append(int.from_bytes(hasher.digest()[:8], "big"))
    decimal = "".join(str(v) for v in values).encode()
    return hashlib.sha256(decimal).hexdigest()


def compute_b(a_hex: str, server_time: int, identity: bytes = IDENTITY) -> str:
    message = str(server_time).encode() + a_hex.encode()
    inner = hmac.new(identity, message, hashlib.sha256).digest()
    return hashlib.sha256(inner).hexdigest()


def build_reply(a_hex: str, b_hex: str, c: int) -> bytes:
    record = (
        struct.pack("<I", (RESP_LEN << 16) | RESP_OPCODE)
        + a_hex.encode()
        + b"\x00"
        + b_hex.encode()
        + b"\x00"
        + struct.pack("<I", c)
    )
    assert len(record) == RESP_LEN, len(record)
    return record


def parse_request(raw: bytes) -> int:
    if len(raw) < 16:
        raise ValueError("request shorter than 16 bytes")
    opcode = struct.unpack_from("<H", raw, 0)[0]
    length = struct.unpack_from("<H", raw, 2)[0]
    if opcode != REQ_OPCODE:
        raise ValueError(f"unexpected opcode 0x{opcode:04X}")
    if length != 0x10:
        raise ValueError(f"unexpected length 0x{length:X}")
    return struct.unpack_from("<I", raw, 12)[0]


def selftest() -> int:
    """Check B against the five live exchanges (A is fixed for this install)."""
    a_hex = "dc3fc602aa2c9e961fc423bc75f8f322c202ae951bf6c39afa4ead69af8f83af"
    failed = 0
    for server_time, expected in SELFTEST:
        got = compute_b(a_hex, server_time)
        ok = got.startswith(expected)
        print(f"{server_time}: {got} {'OK' if ok else 'FAIL'}")
        failed += 0 if ok else 1
    return 1 if failed else 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", help="path to Eternal-Origin client directory")
    ap.add_argument("--time", type=int, help="server Unix time (request C)")
    ap.add_argument("--request", help="hex of the 16-byte 0x5564 request")
    ap.add_argument("--expect", help="hex of the 0x8A reply to compare")
    ap.add_argument("--selftest", action="store_true", help="check B against the five captured exchanges")
    args = ap.parse_args()

    if args.selftest:
        return selftest()
    if not args.target:
        ap.error("need --target (path to Eternal-Origin client directory)")

    c = args.time
    nonce_a = nonce_b = None
    if args.request:
        raw = bytes.fromhex(args.request.replace(" ", ""))
        c = parse_request(raw)
        nonce_a, nonce_b = struct.unpack_from("<II", raw, 4)
    if c is None:
        ap.error("need --time or --request")

    a_hex = compute_a(args.target)
    b_hex = compute_b(a_hex, c)
    reply = build_reply(a_hex, b_hex, c)

    print(f"A     = {a_hex}")
    print(f"B     = {b_hex}")
    print(f"C     = {c} (0x{c:08X})")
    if nonce_a is not None:
        print(f"nonce = 0x{nonce_a:08X} 0x{nonce_b:08X}")
    print(f"reply = {reply.hex()}")

    if args.expect:
        expected = bytes.fromhex(args.expect.replace(" ", ""))
        print("MATCH" if reply == expected else "MISMATCH")
        return 0 if reply == expected else 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
