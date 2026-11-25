#!/usr/bin/env python3
"""Decode rore.dat (gzip) and optionally try enc.info XOR variants."""
import argparse
import itertools
import zlib
from pathlib import Path


def try_inflate(b: bytes, tag: str) -> bytes | None:
    for wbits in (-15, 15, 31):
        try:
            out = zlib.decompressobj(wbits).decompress(b)
            if out:
                print(f"  {tag:35} OK(wbits={wbits}) {out!r}")
                return out
        except Exception:
            pass
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("dat")
    ap.add_argument("--enc-info", default=None)
    args = ap.parse_args()
    dat = Path(args.dat).read_bytes()
    print("rore.dat", len(dat), dat.hex())
    if Path(args.dat).suffix == ".dat" and dat[:2] == b"\x1f\x8b":
        try_inflate(dat, "direct gzip")
    try_inflate(dat[10:], "raw after 10B header")
    if args.enc_info:
        key = Path(args.enc_info).read_bytes()
        print("enc.info", key.hex())
        for off in range(4):
            body = bytes(dat[10:][i] ^ key[(i + off) % 4] for i in range(len(dat) - 10))
            try_inflate(body, f"xor body off={off}")
        for perm in itertools.permutations(key):
            k = bytes(perm)
            body = bytes(dat[10:][i] ^ k[i % 4] for i in range(len(dat) - 10))
            if try_inflate(body, f"xor perm {k.hex()}"):
                break
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
