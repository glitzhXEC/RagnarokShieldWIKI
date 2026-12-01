#!/usr/bin/env python3
"""Reconstruct the Rog Shield attestation proof from the static per-build tables.

Derived from rog_shield.dll 9e480bbd:
  AttestKey (0x49630):
    for i in 0..31:
      idx = table_idx[i]               # 0x97ee8
      key[i] = table_a[i] ^ table_b[i] ^ sbox[idx]   # 0x97ea8/0x97ec8/0x97f08
  salt (0x8da0):
    for i in 0..10:
      salt[i] = table_salt_a[i & 0xf] ^ table_salt_b[i] ^ ((i * 0x5b) & 0xff)
  proof data (175 B):
    salt[11] || client_pub[32] || server_pub[32] || gap[4] ||
    exe_hash[32] || dll_hash[32] || grf_hash[32]
  proof = HMAC-SHA256(AttestKey, data)

This script does not contact the server and does not need the game client.
"""
import hashlib
import hmac
import struct
from pathlib import Path

import _paths

BASE = 0x10000000
BASELINE_SHA = "9e480bbd5a0772c68cf6cfc149d049b08cb2168c5314839395eca5f899265bf6"


def rva_bytes(pe, data, rva, n):
    for s in pe.sections:
        va = s.VirtualAddress
        if va <= rva < va + max(s.Misc_VirtualSize, s.SizeOfRawData):
            off = s.PointerToRawData + (rva - va)
            return data[off:off + n]
    raise ValueError(hex(rva))


def main():
    import argparse
    import pefile

    ap = argparse.ArgumentParser(
        description="Reconstruct the baseline (9e480bbd) attestation proof")
    ap.add_argument("dll", nargs="?", help="rog_shield.dll (default: auto-detect)")
    ap.add_argument("slot", nargs="?", help="session slot dump (default: %%TEMP%%/rore-tools/session_slot.bin)")
    args = ap.parse_args()

    dll = _paths.dll_path(args.dll)
    slot_path = _paths.out_path("session_slot.bin", args.slot)
    print(f"dll         {dll}")
    digest = hashlib.sha256(dll.read_bytes()).hexdigest()
    if digest != BASELINE_SHA:
        print(f"attest_proof.py targets the baseline shield (9e480bbd); this file is "
              f"{digest[:8]}...\nUse rore_build.py / verify_patch70.py for newer builds.")
        return 2
    pe = pefile.PE(str(dll))
    data = dll.read_bytes()

    table_a = rva_bytes(pe, data, 0x97EA8, 32)
    table_b = rva_bytes(pe, data, 0x97EC8, 32)
    table_idx = rva_bytes(pe, data, 0x97EE8, 32)
    sbox = rva_bytes(pe, data, 0x97F08, 0x60)
    flag = rva_bytes(pe, data, 0x97F68, 1)[0]
    attest_key = bytes(
        table_a[i] ^ table_b[i] ^ sbox[table_idx[i]] for i in range(32)
    )
    print("flag_97f68 =", flag)
    print("attest_key  =", attest_key.hex())

    salt_a = rva_bytes(pe, data, 0x9540C, 16)
    salt_b = rva_bytes(pe, data, 0x95484, 11)
    salt = bytes(
        salt_a[i & 0xF] ^ salt_b[i] ^ ((i * 0x5B) & 0xFF) for i in range(11)
    )
    print("salt        =", salt.hex())

    if not slot_path.is_file():
        print(f"slot        {slot_path} (not found - pass a session slot as arg 2)")
        return
    slot = slot_path.read_bytes()
    client_pub = slot[0x48:0x68]
    server_pub = slot[0x68:0x88]
    print("client_pub  =", client_pub.hex())
    print("server_pub  =", server_pub.hex())

    # Accepted live values from the case evidence.
    exe = bytes.fromhex("c867872634ca3401cefed53531d515d264b8df166e1d6d594e527c62d913d730")
    dll = bytes.fromhex("498387f5689835f6572d3b65f95812cab4bb34085cc280dae51270e92d6e435c")
    grf = bytes.fromhex("741f84fbd81a10508cf862afd2ead7aef593e8518d0264f29d7c0134531608a2")

    for gap in (struct.pack("<I", 1),):
        proof_data = salt + client_pub + server_pub + gap + exe + dll + grf
        proof = hmac.new(attest_key, proof_data, hashlib.sha256).digest()
        print(f"gap={gap.hex()} len={len(proof_data)} proof={proof.hex()}")
        print("  proof_data =", proof_data.hex())
        print("  in slot:", proof in slot)


if __name__ == "__main__":
    main()
