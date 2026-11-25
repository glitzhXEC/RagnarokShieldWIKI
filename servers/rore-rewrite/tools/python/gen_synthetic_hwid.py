#!/usr/bin/env python3
"""Generate a fresh, internally consistent synthetic HWID / p= block.

No real machine identifiers are read. The account this is used with must not
have logged in before (first login binds the identity).

Formulas (confirmed on build 9e480bbd):
  p.guid   = SHA-256("guid|"   + MachineGuid string)[:10]
  p.vol    = SHA-256("vol|"    + LE32(volume serial))[:10]
  p.smbios = SHA-256("smbios|" + UUID.bytes_le + "||" + board)[:10]
  p.disk   = SHA-256("disk|"   + disk serial + "||" + model)[:10]
  p.mac    = SHA-256("mac|"    + 6-byte MAC)[:10]
  id8      = SHA-256(MachineGuid + NUL + LE32(vol) + CPUID0 + CPUID1)[:16]
  hwid     = SHA-256("RSID2|" + smbios + "|" + disk)[:16]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import secrets
import struct
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "evidence" / "synthetic-hwid.json"


def sha10(name: str, raw: bytes) -> str:
    return hashlib.sha256(name.encode() + b"|" + raw).hexdigest()[:10]


def cpuid_bytes(regs: list[int]) -> bytes:
    return b"".join(struct.pack("<I", r & 0xFFFFFFFF) for r in regs)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(OUT))
    args = ap.parse_args()
    out_path = Path(args.out)

    machine_guid = str(uuid.uuid4())
    vol = secrets.randbits(32) or 0x12345678
    smbios_uuid = uuid.uuid4()
    board = "SYN" + secrets.token_hex(6).upper()
    disk_serial = secrets.token_hex(8).upper()
    disk_model = "SyntheticDisk 1TB"
    mac = bytes(secrets.randbits(8) for _ in range(6))
    cpuid0 = [secrets.randbits(32) for _ in range(4)]
    cpuid1 = [secrets.randbits(32) for _ in range(4)]
    cpuid1[1] &= ~(1 << 29)  # mask leaf1 EBX bit 29, as the shield does

    p_guid = sha10("guid", machine_guid.encode())
    p_vol = sha10("vol", struct.pack("<I", vol))
    p_smbios = sha10("smbios", smbios_uuid.bytes_le + b"||" + board.encode())
    p_disk = sha10("disk", disk_serial.encode() + b"||" + disk_model.encode())
    p_mac = sha10("mac", mac)
    id8 = hashlib.sha256(
        machine_guid.encode() + b"\0" + struct.pack("<I", vol)
        + cpuid_bytes(cpuid0) + cpuid_bytes(cpuid1)
    ).hexdigest()[:16]
    hwid = hashlib.sha256(f"RSID2|{p_smbios}|{p_disk}".encode()).hexdigest()[:16]
    parts = f"{p_guid},{p_vol},{p_smbios},{p_disk},{p_mac},{id8},0"

    out = {
        "hwid": hwid,
        "parts": parts,
        "s_byte": "80",
        "raw": {
            "machine_guid": machine_guid,
            "volume_serial": f"{vol:08x}",
            "smbios_uuid": str(smbios_uuid),
            "board": board,
            "disk_serial": disk_serial,
            "disk_model": disk_model,
            "mac": ":".join(f"{b:02x}" for b in mac),
            "cpuid0": [f"{r:08x}" for r in cpuid0],
            "cpuid1": [f"{r:08x}" for r in cpuid1],
        },
        "p_fields": {
            "guid": p_guid, "vol": p_vol, "smbios": p_smbios,
            "disk": p_disk, "mac": p_mac, "id8": id8,
        },
    }
    out_path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")

    print(f"hwid   = {hwid}")
    print(f"parts  = {parts}")
    print(f"s-byte = 80")
    print(f"wrote {out_path}")
    print()
    print("flags:")
    print(f"  --hwid {hwid}")
    print(f"  --parts {parts}")
    print("  --s-byte 80")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
