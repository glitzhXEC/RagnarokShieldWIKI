#!/usr/bin/env python3
"""Cross-check tools/liveproof_vm.py against the real shield DLL.

Builds LiveProof programs, encodes them the way the pump would (opcode table +
keystream), calls rog_shield!0x944C0 through tools/liveproof_probe.exe and
compares status / fault / steps / digest / output words with the Python model.

Run:  python tools/liveproof_selftest.py [--dll PATH] [--keep]
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import liveproof_vm as VM  # noqa: E402
import _paths  # noqa: E402

PROBE = None
DLL = None
FN_RVA = 0x944C0

ATTEST = bytes(range(32))
CONN = bytes(range(0x40, 0x80))
HDR = bytes.fromhex("00112233445566778899aabbccddeeff")
DWORD = 0x12345678
COUNTER = 7
HOST = (0x11223344, 0x55667788, 0x99AABBCC)


def encode(ops: list[int], seed: bytes) -> bytes:
    return VM.encode_blob(VM.assemble(ops, seed), seed)


def run_probe(blob: bytes, seed: bytes) -> dict:
    cmd = [str(PROBE), str(DLL), f"{FN_RVA:X}", seed.hex(), f"{DWORD:08x}",
           HDR.hex(), blob.hex()]
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=30).stdout
    buf = re.search(r"buf_va=([0-9a-f]+)", out)
    status = re.search(r"status=(\d+) fault=(\d+) steps=(\d+)", out)
    digest = re.search(r"digest=([0-9a-f]{64})", out)
    res = re.search(r"out=([0-9a-f]*)", out)
    if not (buf and status and digest and res):
        raise RuntimeError(f"probe produced no result:\n{out}")
    return {
        "buf_va": int(buf.group(1), 16),
        "status": int(status.group(1)),
        "fault": int(status.group(2)),
        "steps": int(status.group(3)),
        "digest": digest.group(1),
        "out": res.group(1),
    }


def check(name: str, ops: list[int], seed: bytes, mem_base: int | None) -> bool:
    blob = encode(ops, seed)
    got = run_probe(blob, seed)
    regions = {}
    if mem_base is not None:
        regions[mem_base] = bytes(range(64))
    res = VM.run(blob, seed, DWORD, HDR, memory=VM.BytesAt(regions),
                 host=HOST)
    want = {
        "status": res.status,
        "fault": res.fault,
        "steps": res.steps,
        "digest": res.digest.hex(),
    }
    out_hex = b"".join(int(v).to_bytes(4, "little") for v in res.outputs).hex()
    ok = (got["status"] == want["status"] and got["fault"] == want["fault"]
          and got["steps"] == want["steps"] and got["digest"] == want["digest"]
          and got["out"] == out_hex)
    flag = "PASS" if ok else "FAIL"
    print(f"{flag}  {name:22s} dll(status={got['status']} fault={got['fault']} "
          f"steps={got['steps']}) py(status={want['status']} fault={want['fault']} "
          f"steps={want['steps']})")
    if not ok:
        print(f"      dll digest {got['digest']}")
        print(f"      py  digest {want['digest']}")
        print(f"      dll out    {got['out']}")
        print(f"      py  out    {out_hex}")
    return ok


def main() -> int:
    global DLL, FN_RVA, PROBE
    ap = argparse.ArgumentParser()
    ap.add_argument("--dll", default=None,
                    help="rog_shield.dll (default: auto-detect)")
    ap.add_argument("--probe", default=None,
                    help="liveproof_probe.exe (default: search tools/bin, c-probes/bin, ...)")
    ap.add_argument("--fn-rva", default=f"{FN_RVA:X}",
                    help="blob-processor RVA (hex); default is the patch-57 value")
    args = ap.parse_args()
    DLL = _paths.dll_path(args.dll)
    FN_RVA = int(args.fn_rva, 16)
    PROBE = _paths.probe("liveproof_probe.exe", args.probe)

    if PROBE is None:
        print("missing liveproof_probe.exe (build c-probes/liveproof_probe.c first, "
              "or pass --probe)")
        return 2

    seed = VM.derive_seed(ATTEST, CONN, COUNTER, HDR)
    # first run tells us where the probe's test buffer is
    base = run_probe(bytes(1), seed)["buf_va"]
    print(f"seed        {seed.hex()}")
    print(f"probe buf   {base:#010x}\n")

    ok = True
    ok &= check("halt", [VM.OP_HALT], seed, None)
    ok &= check("ldi+hashreg",
                [VM.OP_LDI, 0, 0x44, 0x33, 0x22, 0x11,
                 VM.OP_HASHREG, 0, VM.OP_HALT], seed, None)
    ok &= check("alu chain",
                [VM.OP_LDI, 0, 10, 0, 0, 0,
                 VM.OP_LDI, 1, 3, 0, 0, 0,
                 VM.OP_ADD, 1, 0,
                 VM.OP_XORI, 0, 0x0F, 0, 0, 0,
                 VM.OP_MULI, 0, 3, 0, 0, 0,
                 VM.OP_TEST, 0,
                 VM.OP_HASHREG, 0,
                 VM.OP_SETOUT, 0, 0,
                 VM.OP_HALT], seed, None)
    ok &= check("host values",
                [VM.OP_HOST, 0, 0, VM.OP_HOST, 1, 1,
                 VM.OP_HASHREG, 0, VM.OP_HASHREG, 1,
                 VM.OP_SETOUT, 2, 1, VM.OP_HALT], seed, None)
    # memory tests use the probe's g_buf address
    for name, ops in [
        ("ld32 mem", [VM.OP_LDI, 0, *base.to_bytes(4, "little"),
                      VM.OP_LD32, 1, 0, 0, 0, 0, 0,
                      VM.OP_HASHREG, 1, VM.OP_HALT]),
        ("ld8 mem", [VM.OP_LDI, 0, *base.to_bytes(4, "little"),
                     VM.OP_LD8, 1, 0, 5, 0, 0, 0,
                     VM.OP_HASHREG, 1, VM.OP_HALT]),
        ("hashmem 16", [VM.OP_LDI, 0, *base.to_bytes(4, "little"),
                        VM.OP_HASHMEM, 0, 0, 0, 0, 0, 16, VM.OP_HALT]),
        ("hashrange 32", [VM.OP_LDI, 0, *base.to_bytes(4, "little"),
                          VM.OP_HASHRANGE, 0, 0, 0, 0, 0, 32, 0, VM.OP_HALT]),
    ]:
        ok &= check(name, ops, seed, base)
    ok &= check("shift/rot",
                [VM.OP_LDI, 0, 0x78, 0x56, 0x34, 0x12,
                 VM.OP_SHR, 0, 8,
                 VM.OP_ROL, 0, 4,
                 VM.OP_HASHREG, 0, VM.OP_HALT], seed, None)
    ok &= check("jnz forward",
                [VM.OP_LDI, 0, 1, 0, 0, 0,
                 VM.OP_JNZ, 0, 6, 0,
                 VM.OP_LDI, 1, 0x99, 0, 0, 0,
                 VM.OP_HASHREG, 1, VM.OP_HALT], seed, None)
    ok &= check("ld16 / setout",
                [VM.OP_LDI, 0, *base.to_bytes(4, "little"),
                 VM.OP_LD16, 1, 0, 2, 0, 0, 0,
                 VM.OP_SETOUT, 3, 1,
                 VM.OP_HASHREG, 1, VM.OP_HALT], seed, base)
    # faults and limits
    ok &= check("bad address",
                [VM.OP_LDI, 0, 1, 0, 0, 0,
                 VM.OP_LD32, 1, 0, 0, 0, 0, 0, VM.OP_HALT], seed, None)
    loop = [VM.OP_LDI, 0, 3, 0, 0, 0,
            VM.OP_DJNZ, 0, (-10).to_bytes(2, "little", signed=True)[0],
            (-10).to_bytes(2, "little", signed=True)[1],
            VM.OP_HALT]
    ok &= check("djnz loop", loop, seed, None)
    # runaway loop hits the backward-jump cap
    run_loop = [VM.OP_LDI, 0, 0xFF, 0, 0, 0,
                VM.OP_DJNZ, 0, 0, 0, 0, 0]  # rel patched below
    # target 0: rel = 0 - (6 + 4) = -10
    run_loop[8] = (-10).to_bytes(2, "little", signed=True)[0]
    run_loop[9] = (-10).to_bytes(2, "little", signed=True)[1]
    ok &= check("jump cap", run_loop, seed, None)
    # invalid opcode byte
    bad = bytes([255] * 1)
    got = run_probe(bad, seed)
    res = VM.run(bad, seed, DWORD, HDR, host=HOST)
    same = (got["status"] == res.status and got["digest"] == res.digest.hex())
    print(f"{'PASS' if same else 'FAIL'}  invalid opcode       "
          f"dll(status={got['status']}) py(status={res.status})")
    ok &= same

    print(f"\n{'ALL PASS' if ok else 'FAILURES'}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
