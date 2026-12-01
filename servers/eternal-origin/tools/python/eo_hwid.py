#!/usr/bin/env python3
"""Compute the Eternal-Origin / PlayGuard HWID (0x705252D0).

Formula recovered by Unicorn emulation (evidence/31) and now verified against
a live capture: SHA256_upper(machine values) == HWID sent in 0x5560.

    HWID = SHA256_upper(
        VOL8 "|" MACS "|" MACHINE_GUID "|" SMBIOS "|" CPU_VENDOR + "%08x"(CPUID_1_EAX)
    )

  VOL8        : GetVolumeInformationA("C:\\") serial, %08X (uppercase)
  MACS        : MAC of the single "best" adapter, 12 lowercase hex chars
                (see pick_mac(); "NOMAC" when none)
  MACHINE_GUID: HKLM\\SOFTWARE\\Microsoft\\Cryptography\\MachineGuid, raw string
  SMBIOS      : Type 1 serial, but the shipped parser only inspects the first
                SMBIOS structure; since that is normally Type 0 (BIOS) it
                returns "NOSMBIOS" on real machines (verified).
  CPU_VENDOR  : cpuid leaf 0 (12 bytes), then "%08x"(leaf 1 EAX) lowercase

Adapter scoring (0x70552320), from static analysis:

    score = type_score + (DhcpEnabled ? 1 : 0)
    if description contains virtual/vmware/virtualbox/hyper-v/vbox/qemu/xen: -6
    if description contains vpn/wireguard/tap:                             -4
    type_score: Ethernet(6)=4, IEEE80211(71)=3, PPP(23)=-3, loopback(24)=-8,
                other=0

The adapter with the highest score wins; ties keep the first one (INFERRED,
not exercised on the capture machine).

Usage:
    python tools/eo_hwid.py                 # real machine
    python tools/eo_hwid.py --preimage      # also print the preimage
    python tools/eo_hwid.py --json          # machine-readable, no secrets
    python tools/eo_hwid.py --selftest      # verify the emulated test vector
"""
from __future__ import annotations

import argparse
import ctypes
import ctypes.wintypes as wt
import hashlib
import json
import struct
import sys

VIRTUAL_TOKENS = ["virtual", "vmware", "virtualbox", "hyper-v", "vbox", "qemu", "xen"]
VPN_TOKENS = ["vpn", "wireguard", "tap"]
PLACEHOLDERS = [
    "to be filled by o.e.m.", "default string", "not specified",
    "system serial number", "none", "n/a",
]

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
iphlp = ctypes.WinDLL("iphlpapi", use_last_error=True)


# ---------------------------------------------------------------- IP_ADAPTER_INFO
class IP_ADDR_STRING(ctypes.Structure):
    pass


IP_ADDR_STRING._fields_ = [
    ("Next", ctypes.POINTER(IP_ADDR_STRING)),
    ("IpAddress", ctypes.c_char * 16),
    ("IpMask", ctypes.c_char * 16),
    ("Context", wt.DWORD),
]


class IP_ADAPTER_INFO(ctypes.Structure):
    pass


IP_ADAPTER_INFO._fields_ = [
    ("Next", ctypes.POINTER(IP_ADAPTER_INFO)),
    ("ComboIndex", wt.DWORD),
    ("AdapterName", ctypes.c_char * 260),
    ("Description", ctypes.c_char * 132),
    ("AddressLength", wt.UINT),
    ("Address", ctypes.c_ubyte * 8),
    ("Index", wt.DWORD),
    ("Type", wt.UINT),
    ("DhcpEnabled", wt.UINT),
    ("CurrentIpAddress", ctypes.POINTER(IP_ADDR_STRING)),
    ("IpAddressList", IP_ADDR_STRING),
    ("GatewayList", IP_ADDR_STRING),
    ("DhcpServer", IP_ADDR_STRING),
    ("HaveWins", ctypes.c_int),
    ("PrimaryWinsServer", IP_ADDR_STRING),
    ("SecondaryWinsServer", IP_ADDR_STRING),
    ("LeaseObtained", ctypes.c_ulonglong),
    ("LeaseExpires", ctypes.c_ulonglong),
]


# ------------------------------------------------------------------------- cpuid
def cpuid(leaf: int) -> tuple[int, int, int, int]:
    """Run CPUID leaf and return (eax, ebx, ecx, edx)."""
    if struct.calcsize("P") != 8:
        raise RuntimeError("cpuid() shellcode requires 64-bit Python")
    k32.VirtualAlloc.restype = ctypes.c_void_p
    base = k32.VirtualAlloc(None, 0x1000, 0x3000, 0x40)  # COMMIT|RESERVE, RWX
    out = k32.VirtualAlloc(None, 0x1000, 0x3000, 0x40)
    if not base or not out:
        if base:
            k32.VirtualFree(ctypes.c_void_p(base), 0, 0x8000)
        if out:
            k32.VirtualFree(ctypes.c_void_p(out), 0, 0x8000)
        raise RuntimeError("VirtualAlloc failed")
    base, out = int(base), int(out)
    code = (
        b"\x53"                                   # push rbx
        + b"\xB8" + struct.pack("<I", leaf)       # mov eax, leaf
        + b"\x0F\xA2"                             # cpuid
        + b"\x49\xBB" + struct.pack("<Q", out)    # mov r11, out
        + b"\x41\x89\x03"                         # mov [r11], eax
        + b"\x41\x89\x5B\x04"                     # mov [r11+4], ebx
        + b"\x41\x89\x4B\x08"                     # mov [r11+8], ecx
        + b"\x41\x89\x53\x0C"                     # mov [r11+12], edx
        + b"\x5B"                                 # pop rbx
        + b"\xC3"                                 # ret
    )
    ctypes.memmove(base, code, len(code))
    fn = ctypes.CFUNCTYPE(None)(base)
    fn()
    vals = struct.unpack("<IIII", ctypes.string_at(out, 16))
    k32.VirtualFree(ctypes.c_void_p(base), 0, 0x8000)
    k32.VirtualFree(ctypes.c_void_p(out), 0, 0x8000)
    return vals


# ---------------------------------------------------------------- machine values
def volume_serial(root: str = "C:\\") -> int:
    serial = wt.DWORD(0)
    ok = k32.GetVolumeInformationA(
        root.encode(), None, 0, ctypes.byref(serial), None, None, None, 0
    )
    if not ok:
        raise OSError(ctypes.get_last_error(), "GetVolumeInformationA failed")
    return serial.value


def machine_guid() -> str:
    import winreg

    with winreg.OpenKey(
        winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography"
    ) as key:
        value, _ = winreg.QueryValueEx(key, "MachineGuid")
    return value


def _adapters():
    size = wt.ULONG(0)
    iphlp.GetAdaptersInfo(None, ctypes.byref(size))
    if size.value == 0:
        return []
    buf = ctypes.create_string_buffer(size.value)
    r = iphlp.GetAdaptersInfo(
        ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_INFO)), ctypes.byref(size)
    )
    if r != 0:
        return []
    out = []
    p = ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_INFO))
    while p:
        a = p.contents
        out.append(a)
        p = a.Next
    return out


def _type_score(adapter) -> int:
    t = adapter.Type
    if t == 6:
        return 4
    if t == 71:
        return 3
    if t == 23:
        return -3
    if t == 24:
        return -8
    return 0


def _score(adapter) -> int:
    score = _type_score(adapter) + (1 if adapter.DhcpEnabled else 0)
    desc = adapter.Description.decode("latin-1", "replace").lower()
    if any(tok in desc for tok in VIRTUAL_TOKENS):
        score -= 6
    if any(tok in desc for tok in VPN_TOKENS):
        score -= 4
    return score


def pick_mac():
    """Return (mac_lower_hex, description, score) of the best adapter."""
    best = None
    for a in _adapters():
        if a.AddressLength <= 5:
            continue
        raw = bytes(a.Address[: min(a.AddressLength, 8)])
        if not raw.strip(b"\x00"):
            continue
        mac = raw[:6].hex()  # lowercase, like the client
        cand = (mac, a.Description.decode("latin-1", "replace"), _score(a))
        if best is None or cand[2] > best[2]:
            best = cand
    return best


def smbios_serial() -> str:
    """Mirror the client's parser (0x70525Fxx).

    The shipped code inspects only the first SMBIOS structure (table + 8).
    That structure is normally Type 0 (BIOS), so the function returns
    NOSMBIOS on real machines.  This was verified indirectly: the live HWID
    only matches with the literal "NOSMBIOS" in the preimage.
    """
    RSMB = 0x52534D42
    size = k32.GetSystemFirmwareTable(RSMB, 0, None, 0)
    if not size or size <= 15:
        return "NOSMBIOS"
    buf = ctypes.create_string_buffer(size)
    n = k32.GetSystemFirmwareTable(RSMB, 0, buf, size)
    if not n:
        return "NOSMBIOS"
    d = buf.raw[8:n]
    if len(d) < 4:
        return "NOSMBIOS"
    t, slen = d[0], d[1]
    if slen < 4 or slen >= len(d):
        return "NOSMBIOS"
    if t != 1 or slen <= 7:
        return "NOSMBIOS"
    if d[slen] != 0:  # strings present: client's loop bails out on non-Type-1
        return "NOSMBIOS"
    idx = d[7]
    if not idx:
        return "NOSMBIOS"
    p = slen
    cur = 1
    while p < len(d):
        end = d.find(b"\x00", p)
        if end < 0:
            break
        if cur == idx:
            text = d[p:end].decode("latin-1", "replace").strip()
            if text and text.lower() not in PLACEHOLDERS:
                return text
            break
        cur += 1
        p = end + 1
    return "NOSMBIOS"


def hwid_preimage(vol, macs, guid, smbios, vendor, leaf1_eax) -> bytes:
    return (
        f"{vol:08X}|{macs}|{guid}|{smbios}|".encode("latin-1")
        + vendor
        + f"{leaf1_eax:08x}".encode()
    )


def hwid(preimage: bytes) -> str:
    return hashlib.sha256(preimage).hexdigest().upper()


def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    ap = argparse.ArgumentParser()
    ap.add_argument("--preimage", action="store_true", help="print the preimage (secrets!)")
    ap.add_argument("--json", action="store_true", help="machine-readable summary")
    ap.add_argument("--write", metavar="PATH", help="write the 64-char HWID to PATH (for hwid.txt)")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        pre = hwid_preimage(
            0xAABBCCDD, "NOMAC", "11111111-2222-3333-4444-555555555555",
            "NOSMBIOS", b"GenuineIntel", 0x000306C4,
        )
        want = "51D57DC95B1F97027C221AC0EE5D608892761E3D6DEC1FD0E520E22FA7B515C0"
        got = hwid(pre)
        print("preimage:", repr(pre))
        print("hwid    :", got)
        print("matches :", got == want)
        return 0 if got == want else 1

    eax0, ebx0, ecx0, edx0 = cpuid(0)
    vendor = struct.pack("<III", ebx0, edx0, ecx0)[:12]
    eax1 = cpuid(1)[0]
    vol = volume_serial()
    guid = machine_guid()
    smb = smbios_serial()
    best = pick_mac()
    macs = best[0] if best else "NOMAC"
    pre = hwid_preimage(vol, macs, guid, smb, vendor, eax1
                        )
    digest = hwid(pre)

    if args.json:
        print(json.dumps({
            "volume": f"{vol:08X}",
            "macs": macs,
            "mac_adapter": best[1] if best else None,
            "smbios": smb,
            "cpu": vendor.decode("latin-1") + f"{eax1:08x}",
            "hwid": digest,
        }, indent=2))
        return 0

    if args.write:
        with open(args.write, "w", encoding="ascii", newline="\n") as fh:
            fh.write(digest + "\n")
        print("wrote", args.write, "(" + str(len(digest)) + " chars)")
        return 0

    print("volume   :", f"{vol:08X}")
    print("macs     :", macs, "(" + (best[1] if best else "none") + ")")
    print("guid     :", guid)
    print("smbios   :", smb)
    print("cpu      :", vendor.decode("latin-1"), f"{eax1:08x}")
    if args.preimage:
        print("preimage :", repr(pre))
    print("hwid     :", digest)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
