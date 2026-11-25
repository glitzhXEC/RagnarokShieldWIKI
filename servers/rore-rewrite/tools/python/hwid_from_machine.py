#!/usr/bin/env python3
"""Best-effort: recompute the RoRe p= fields from real machine identifiers.

The shield's 0x2b780 builds "name|raw" and 0x2b2e0 hashes it with SHA-256;
callers keep the first 10 hex chars (5 bytes). This script tries the likely raw
encodings and compares against the values produced by hwid_probe.exe on this
machine.
"""
import argparse
import ctypes
import hashlib
import re
import struct
import subprocess
import uuid
import winreg
from pathlib import Path

KNOWN = {
    "guid": "05a64f3120",
    "vol": "8842e7bf10",
    "smbios": "452a71392d",
    "disk": "a08ef51801",
    "mac": "30ea28c18b",
}


def sha10(name: str, raw: bytes) -> str:
    return hashlib.sha256(name.encode() + b"|" + raw).hexdigest()[:10]


def machine_guid() -> str:
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography") as k:
        return winreg.QueryValueEx(k, "MachineGuid")[0]


def volume_serial(root: str = "C:\\") -> int:
    k32 = ctypes.windll.kernel32
    serial = ctypes.c_ulong()
    ok = k32.GetVolumeInformationW(
        ctypes.c_wchar_p(root), None, 0,
        ctypes.byref(serial), None, None, None, 0,
    )
    if not ok:
        raise OSError("GetVolumeInformation failed")
    return serial.value


def cpuid_values():
    exe = Path(__file__).with_name("cpuid_probe.exe")
    if not exe.exists():
        return None, None
    out = subprocess.run([str(exe)], capture_output=True, text=True, timeout=5).stdout
    vals = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 5 and parts[0] in ("leaf0", "leaf1"):
            vals[parts[0]] = [int(x, 16) for x in parts[1:]]
    return vals.get("leaf0"), vals.get("leaf1")


def ps(cmd: str) -> str:
    p = subprocess.run(
        ["powershell", "-NoProfile", "-Command", cmd],
        capture_output=True, text=True, timeout=20,
    )
    return p.stdout.strip().splitlines()[0].strip() if p.stdout.strip() else ""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--id", help="8-byte id from hwid_probe (for full p= string)")
    args = ap.parse_args()
    guid = machine_guid()
    vol = volume_serial()
    uuid_str = ps("(Get-CimInstance Win32_ComputerSystemProduct).UUID")
    disk = ps("(Get-CimInstance Win32_DiskDrive | Select-Object -First 1).SerialNumber")
    board = ps("(Get-CimInstance Win32_BaseBoard).SerialNumber")
    model = ps("(Get-CimInstance Win32_DiskDrive | Select-Object -First 1).Model")
    mac_str = ps("(Get-CimInstance Win32_NetworkAdapterConfiguration | Where-Object {$_.MACAddress} | Select-Object -First 1).MACAddress")
    print("guid   ", guid)
    print("vol    ", f"{vol:08x}")
    print("uuid   ", uuid_str)
    print("disk   ", disk)
    print("board  ", board)
    print("model  ", model)
    print("mac    ", mac_str)

    candidates = {}
    candidates["guid"] = [sha10("guid", guid.encode())]
    candidates["vol"] = [sha10("vol", struct.pack("<I", vol)), sha10("vol", struct.pack(">I", vol))]
    if mac_str:
        mac = bytes(int(x, 16) for x in re.split(r"[:-]", mac_str))
        candidates["mac"] = [sha10("mac", mac)]
    if uuid_str:
        u = uuid.UUID(uuid_str)
        candidates["smbios"] = [
            sha10("smbios", u.bytes_le + b"||" + board.encode()),
            sha10("smbios", u.bytes + b"||" + board.encode()),
            sha10("smbios", uuid_str.encode()),
            sha10("smbios", u.bytes_le),
        ]
    if disk:
        candidates["disk"] = [
            sha10("disk", disk.encode() + b"||" + model.encode()),
            sha10("disk", disk.strip().encode() + b"||" + model.encode()),
            sha10("disk", disk.encode()),
        ]

    # compute the five confirmed fields and the hwid from RSID2
    def one(field):
        for v in candidates.get(field, []):
            if v == KNOWN.get(field):
                return v
        return candidates.get(field, [""])[0]
    g, v, s_, d, m = one("guid"), one("vol"), one("smbios"), one("disk"), one("mac")
    hwid = hashlib.sha256(f"RSID2|{s_}|{d}".encode()).hexdigest()[:16]
    print("\nconfirmed p= fields:")
    print(f"  guid={g} vol={v} smbios={s_} disk={d} mac={m}")
    print(f"  hwid={hwid}")
    id8 = args.id
    if not id8:
        print("  id8=(use --id from hwid_probe.exe for the full p= string)")
    if id8:
        print(f"  p={g},{v},{s_},{d},{m},{id8},0")
        print(f"  --hwid {hwid} --parts {g},{v},{s_},{d},{m},{id8},0 --s-byte 80")
    print("\nfield  candidate      known        match")
    for field, vals in candidates.items():
        for v in vals:
            print(f"{field:6} {v}     {KNOWN.get(field,'')}     {v == KNOWN.get(field)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
