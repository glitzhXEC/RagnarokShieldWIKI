#!/usr/bin/env python3
"""Verify rog_shield.dll DllSelfHash.

Recovered from the shipped build (9e480bbd...):

  slot          : ASCII "RSDHASH1" + 32-byte XOR key + 32-byte masked hash
  slot length   : 0x48 bytes
  expected hash : masked_hash XOR key
  actual hash   : SHA-256(whole file with the 0x48-byte slot zeroed)

The function at RVA 0x49380 obtains its own module handle, computes the slot
RVA (0x97d28 on this build), maps it to a file offset through the PE section
table, then calls the file hasher at RVA 0x2FA40 with that offset. 0x2FA40
reads the whole file in 0x2000 chunks via ReadFile and zeroes the 0x48-byte
window at that offset before feeding BCrypt SHA-256. The comparison decoder
at RVA 0x30940 XORs the masked hash with the key.

Read-only. Does not load the DLL.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

import pefile

ROOT = Path(__file__).resolve().parent.parent
DLL = ROOT / "external" / "game" / "rog_shield.dll"
MAGIC = b"RSDHASH1"
SLOT_LEN = 0x48
HARDCODED_RVA = 0x97D28
TARGET = bytes.fromhex(
    "498387f5689835f6572d3b65f95812cab4bb34085cc280dae51270e92d6e435c"
)


def file_off_to_rva(pe: pefile.PE, off: int) -> int | None:
    for s in pe.sections:
        start = s.PointerToRawData
        end = start + s.SizeOfRawData
        if start <= off < end:
            return s.VirtualAddress + (off - start)
    return None


def main() -> int:
    data = DLL.read_bytes()
    pe = pefile.PE(str(DLL))
    base = pe.OPTIONAL_HEADER.ImageBase

    slot_off = data.find(MAGIC)
    if slot_off < 0:
        print("RSDHASH1 slot not found")
        return 1
    slot = data[slot_off:slot_off + SLOT_LEN]
    if len(slot) != SLOT_LEN:
        print("slot truncated")
        return 1

    key = slot[8:40]
    masked = slot[40:72]
    expected = bytes(a ^ b for a, b in zip(masked, key))

    image = bytearray(data)
    image[slot_off:slot_off + SLOT_LEN] = b"\x00" * SLOT_LEN
    actual = hashlib.sha256(image).digest()

    slot_rva = file_off_to_rva(pe, slot_off)
    print(f"dll              {DLL}")
    print(f"file size        {len(data)}")
    print(f"image base       0x{base:08X}")
    print(f"slot file offset 0x{slot_off:X}")
    print(f"slot RVA         0x{slot_rva:X}" if slot_rva is not None else "slot RVA unknown")
    print(f"hardcoded RVA    0x{HARDCODED_RVA:X}")
    print(f"slot magic       {slot[:8].decode('ascii')}")
    print(f"xor key          {key.hex()}")
    print(f"masked hash      {masked.hex()}")
    print(f"expected hash    {expected.hex()}")
    print(f"actual hash      {actual.hex()}")
    print(f"file sha256      {hashlib.sha256(data).hexdigest()}")

    ok_slot = slot_rva == HARDCODED_RVA
    ok_target = expected == TARGET
    ok_hash = actual == expected
    print(f"PASS slot_rva={ok_slot} expected={ok_target} self_hash={ok_hash}")
    print(f"RESULT={'PASS' if (ok_slot and ok_target and ok_hash) else 'FAIL'}")
    return 0 if (ok_slot and ok_target and ok_hash) else 1


if __name__ == "__main__":
    raise SystemExit(main())
