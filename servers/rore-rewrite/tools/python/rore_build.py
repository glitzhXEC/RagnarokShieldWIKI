#!/usr/bin/env python3
"""Per-build values read straight from the game folder.

Everything the Rog Shield protocol needs changes when the shield is rebuilt:

  * AttestKey        - table_a ^ table_b ^ sbox[idx], and since build f492a0d4
                       also ^ sha256(.ggk section with its HIGHLOW relocations
                       zeroed) -- the "code-bound" term
  * dll hash         - sha256(rog_shield.dll with its RSDHASH1 slot zeroed)
  * exe / grf hash   - sha256(RoRe_Client.exe) / sha256(rog_shield.grf)

Hard-coding these breaks on every patch (patch 42 did exactly that: the server
answered 0x0C57 "proof mismatch"). This module derives them from the files on
disk, so a new patch only needs the DLL/EXE/GRF replaced.

No third-party modules: the small PE parsing this needs is done here.
"""
from __future__ import annotations

import hashlib
import os
import struct
from dataclasses import dataclass
from pathlib import Path

import _paths

SLOT_MAGIC = b"RSDHASH1"


def default_game_dir() -> Path:
    """RORE_GAME_DIR override, else an auto-detected RoRe client folder."""
    return _paths.game_dir()

# Client key ("server static" point) has been identical in every build so far.
# Verified by decoding the XOR descriptor in both 9e480bbd and f492a0d4.
CLIENT_KEY = bytes.fromhex(
    "8932edac188375553146a10690b0f5f40151341efd62647cafad74f1035fb008"
)


def sha256_file(path: Path) -> bytes:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.digest()


class ClientImage:
    """The game exe as the server expects it in memory.

    RoRe_Client.exe has DYNAMICBASE cleared, so it loads at its preferred base
    and the .text bytes in memory equal the file bytes. That lets a relay answer
    the shield's MemCheck question (SHA-256 of N bytes at a client RVA) without
    running the client.
    """

    def __init__(self, path: Path):
        self.path = Path(path)
        self.data = self.path.read_bytes()
        self.pe = Pe(self.data)

    def read(self, rva: int, n: int) -> bytes:
        try:
            blob = self.pe.read(rva, n)
        except ValueError:
            blob = b""
        if len(blob) < n:
            blob += b"\0" * (n - len(blob))
        return blob

    def sha256_at(self, rva: int, n: int) -> bytes:
        return hashlib.sha256(self.read(rva, n)).digest()

    # -- loaded-image view (for MemCheck / LiveProof) ------------------------
    def image(self) -> bytes:
        """Full SizeOfImage image at the preferred base (headers + sections)."""
        cached = getattr(self, "_image", None)
        if cached is not None:
            return cached
        pe = self.pe
        img = bytearray(pe.size_image)
        size_hdr = struct.unpack_from("<I", pe.data, struct.unpack_from("<I", pe.data, 0x3C)[0] + 4 + 20 + 0x3C)[0]
        img[:min(size_hdr, len(pe.data))] = pe.data[:min(size_hdr, len(pe.data))]
        for s in pe.sections:
            raw = pe.data[s["raw"]:s["raw"] + s["rawsize"]]
            img[s["va"]:s["va"] + len(raw)] = raw
        self._image = bytes(img)
        return self._image

    def image_at(self, base: int) -> bytes:
        """Loaded image at `base`, with base relocations applied (loader-style)."""
        img = bytearray(self.image())
        delta = (base - self.pe.image_base) & 0xFFFFFFFF
        if delta:
            apply_relocations(img, delta, self.pe.reloc_rva, self.pe.reloc_size)
        return bytes(img)


def apply_relocations(img: bytearray, delta: int, reloc_rva: int, reloc_size: int) -> int:
    """Apply IMAGE_REL_BASED_HIGHLOW entries (`img` is modified in place)."""
    if not reloc_size:
        return 0
    done = 0
    p, end = reloc_rva, reloc_rva + reloc_size
    while p + 8 <= end and p + 8 <= len(img):
        page, block = struct.unpack_from("<II", img, p)
        if block < 8:
            break
        for q in range(p + 8, min(p + block, len(img)), 2):
            ent = struct.unpack_from("<H", img, q)[0]
            if (ent >> 12) == 3:
                rva = page + (ent & 0xFFF)
                if rva + 4 <= len(img):
                    struct.pack_into("<I", img, rva,
                                     (struct.unpack_from("<I", img, rva)[0] + delta) & 0xFFFFFFFF)
                    done += 1
        p += block
    return done


_client_cache: dict[str, ClientImage] = {}


def client_image(path: Path) -> ClientImage:
    key = str(Path(path).resolve()).lower()
    if key not in _client_cache:
        _client_cache[key] = ClientImage(path)
    return _client_cache[key]


class Pe:
    """Just enough PE32 to map RVAs, sections and the base-reloc directory."""

    def __init__(self, data: bytes):
        self.data = data
        if data[:2] != b"MZ":
            raise ValueError("not a PE image")
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
            raise ValueError("no PE signature")
        coff = e_lfanew + 4
        self.n_sections = struct.unpack_from("<H", data, coff + 2)[0]
        opt = coff + 20
        self.image_base = struct.unpack_from("<I", data, opt + 0x1C)[0]
        # PE32 optional header +0x38 = SizeOfImage
        self.size_image = struct.unpack_from("<I", data, opt + 0x38)[0]
        # DataDirectory[5] = base relocation table.
        # PE32: optional header + 0x60 + 5*8 = optional header + 0x88.
        self.reloc_rva, self.reloc_size = struct.unpack_from("<II", data, opt + 0x88)
        self.sections = []
        sec = opt + struct.unpack_from("<H", data, coff + 16)[0]
        for i in range(self.n_sections):
            o = sec + i * 40
            self.sections.append({
                "name_raw": data[o:o + 8],
                "name": data[o:o + 8].rstrip(b"\0").decode("latin1"),
                "vsize": struct.unpack_from("<I", data, o + 8)[0],
                "va": struct.unpack_from("<I", data, o + 12)[0],
                "rawsize": struct.unpack_from("<I", data, o + 16)[0],
                "raw": struct.unpack_from("<I", data, o + 20)[0],
                "chars": struct.unpack_from("<I", data, o + 36)[0],
            })

    def section_of(self, rva: int):
        for s in self.sections:
            if s["va"] <= rva < s["va"] + max(s["vsize"], s["rawsize"]):
                return s
        return None

    def read(self, rva: int, n: int) -> bytes:
        s = self.section_of(rva)
        if s is None:
            raise ValueError(f"rva 0x{rva:X} unmapped")
        rel = rva - s["va"]
        avail = max(0, s["rawsize"] - rel)
        off = s["raw"] + rel
        take = min(n, avail)
        raw_bytes = self.data[off:off + take] if take > 0 else b""
        if len(raw_bytes) < n:
            raw_bytes += b"\x00" * (n - len(raw_bytes))
        return raw_bytes


def _attest_tables(pe: Pe):
    """Locate table_a / table_b / table_idx / sbox from the AttestKey loop."""
    data = pe.data
    for i in range(len(data) - 24):
        if data[i:i + 3] != b"\x0f\xb6\x8a" or data[i + 7:i + 10] != b"\x83\xf9\x60":
            continue
        idx_va = struct.unpack_from("<I", data, i + 3)[0]
        sbox = b = a = None
        win = data[i + 10:i + 50]
        for j in range(len(win) - 6):
            if win[j:j + 2] == b"\x8a\x89":
                sbox = struct.unpack_from("<I", win, j + 2)[0]
            elif win[j:j + 2] == b"\x32\x8a":
                b = struct.unpack_from("<I", win, j + 2)[0]
            elif win[j:j + 2] == b"\x8a\x82":
                a = struct.unpack_from("<I", win, j + 2)[0]
        if None in (sbox, b, a):
            continue
        base = pe.image_base
        idx = pe.read(idx_va - base, 32)
        if any(x >= 0x60 for x in idx):
            continue
        return (pe.read(a - base, 32), pe.read(b - base, 32), idx,
                pe.read(sbox - base, 0x60))
    raise ValueError("AttestKey tables not found (unknown shield layout)")


def _attest_mode(pe: Pe) -> int:
    data = pe.data
    base = pe.image_base
    for i in range(len(data) - 12):
        if data[i:i + 2] == b"\x8a\x1d" and data[i + 6:i + 8] == b"\x84\xdb":
            rva = struct.unpack_from("<I", data, i + 2)[0] - base
        elif (data[i:i + 2] == b"\x80\x3d" and data[i + 6:i + 9] == b"\x00\x0f\x57"
              and data[i + 9] == 0xC0):
            rva = struct.unpack_from("<I", data, i + 2)[0] - base
        else:
            continue
        mode = pe.read(rva, 1)[0]
        if mode <= 2:
            return mode
    raise ValueError("AttestKey mode byte not found")


def _code_bound_section(pe: Pe):
    """Section the code-bound key term hashes (name is compared in the helper)."""
    data = pe.data
    base = pe.image_base
    for i in range(len(data) - 12):
        # cmp eax, dword [name]; jne ...
        if data[i:i + 2] != b"\x3b\x05" or data[i + 6] != 0x0F or data[i + 7] != 0x85:
            continue
        va = struct.unpack_from("<I", data, i + 2)[0]
        try:
            name8 = pe.read(va - base, 8)
        except ValueError:
            continue
        for s in pe.sections:
            if s["name_raw"] == name8 and (s["chars"] & 0x20000000):
                return s
    raise ValueError("code-bound section not found")


def code_bound_hash(path: Path) -> bytes:
    data = Path(path).read_bytes()
    pe = Pe(data)
    sec = _code_bound_section(pe)
    size = min(sec["vsize"], sec["rawsize"])
    buf = bytearray(data[sec["raw"]:sec["raw"] + size])
    start = sec["va"]
    end = start + size
    if pe.reloc_rva and pe.reloc_size:
        blob = pe.read(pe.reloc_rva, pe.reloc_size)
        off = 0
        while off + 8 <= len(blob):
            page, bsize = struct.unpack_from("<II", blob, off)
            if bsize < 8 or off + bsize > len(blob):
                break
            for k in range(8, bsize, 2):
                e = struct.unpack_from("<H", blob, off + k)[0]
                if (e & 0xF000) != 0x3000:  # IMAGE_REL_BASED_HIGHLOW
                    continue
                tgt = page + (e & 0x0FFF)
                for m in range(4):
                    if start <= tgt + m < end:
                        buf[tgt + m - start] = 0
            off += bsize
    return hashlib.sha256(bytes(buf)).digest()


def attest_key_from_dll(path: Path) -> bytes:
    data = Path(path).read_bytes()
    pe = Pe(data)
    a, b, idx, sbox = _attest_tables(pe)
    key = bytes(a[i] ^ b[i] ^ sbox[idx[i]] for i in range(32))
    if _attest_mode(pe) == 2:
        code = code_bound_hash(path)
        key = bytes(x ^ y for x, y in zip(key, code))
    return key


def self_hash_from_dll(path: Path) -> bytes:
    """The dll hash the proof carries: sha256(file with the RSDHASH1 slot zeroed)."""
    data = Path(path).read_bytes()
    off = data.find(SLOT_MAGIC)
    if off < 0:
        raise ValueError("RSDHASH1 slot not found")
    slot = data[off:off + 0x48]
    expected = bytes(x ^ y for x, y in zip(slot[40:72], slot[8:40]))
    image = bytearray(data)
    image[off:off + 0x48] = b"\0" * 0x48
    actual = hashlib.sha256(bytes(image)).digest()
    if expected != actual:
        raise ValueError("RSDHASH1 mismatch (slot is stale for this build)")
    return expected


@dataclass
class Build:
    game_dir: Path
    dll: Path
    exe: Path
    client_key: bytes
    attest_key: bytes
    exe_hash: bytes
    dll_hash: bytes
    grf_hash: bytes
    mode: int

    def summary(self) -> str:
        return (
            f"shield mode={self.mode} attest={self.attest_key.hex()[:16]}.. "
            f"dll={self.dll_hash.hex()[:16]}.. exe={self.exe_hash.hex()[:12]}.. "
            f"grf={self.grf_hash.hex()[:12]}.."
        )


def load_build(game_dir: str | Path | None = None,
               dll: str | Path | None = None) -> Build:
    """Resolve every per-build value from the game folder (or explicit dll)."""
    if dll is not None:
        dll_path = Path(dll)
        game_dir = dll_path.parent
    else:
        game_dir = Path(game_dir) if game_dir else default_game_dir()
        dll_path = game_dir / "rog_shield.dll"
    exe = game_dir / "RoRe_Client.exe"
    grf = game_dir / "rog_shield.grf"
    for p in (dll_path, exe, grf):
        if not p.exists():
            raise FileNotFoundError(f"missing {p}")
    pe = Pe(dll_path.read_bytes())
    return Build(
        game_dir=Path(game_dir),
        dll=dll_path,
        exe=exe,
        client_key=CLIENT_KEY,
        attest_key=attest_key_from_dll(dll_path),
        exe_hash=sha256_file(exe),
        dll_hash=self_hash_from_dll(dll_path),
        grf_hash=sha256_file(grf),
        mode=_attest_mode(pe),
    )


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(
        description="Derive every per-build Rog Shield value from the game folder")
    ap.add_argument("game_dir", nargs="?",
                    help="folder with rog_shield.dll / RoRe_Client.exe / rog_shield.grf "
                         "(default: auto-detect, or set RORE_GAME_DIR)")
    ap.add_argument("--game-dir", dest="game_dir_opt", default=None,
                    help="optional alias for the positional game_dir argument")
    ap.add_argument("--dll", help="analyse this rog_shield.dll instead")
    args = ap.parse_args()
    b = load_build(args.game_dir_opt or args.game_dir, args.dll)
    print(f"game_dir   {b.game_dir}")
    print(f"dll        {b.dll}")
    print(f"mode       {b.mode}")
    print(f"client_key {b.client_key.hex()}")
    print(f"attest_key {b.attest_key.hex()}")
    print(f"exe_hash   {b.exe_hash.hex()}")
    print(f"dll_hash   {b.dll_hash.hex()}")
    print(f"grf_hash   {b.grf_hash.hex()}")
