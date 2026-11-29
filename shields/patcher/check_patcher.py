#!/usr/bin/env python3
"""Standard 2-stage read-only patch checker for Ragnarok Online private servers.

Stage 1 (Offline / Local Folder):
  - Decodes local patcher status file (*.dat):
      * Thor Patcher format (49 B: 10 B gzip/header + zlib -> patch_id u32be)
      * Raw u32le counter (4 B, e.g. Rune.dat)
  - Hashes core client/shield binaries and patch GRFs.

Stage 2 (Read-Only HTTP / Patcher Feed — never executes any patcher .exe):
  - Thor Patcher (external *.conf OR embedded ELY\\x00 overlay in *Patcher*.exe):
      Extracts RootURL + RemoteConfigFile -> fetches main.ini -> fetches plist.txt
      and lists any active patches newer than the local patch_id.
  - Custom .NET / Native Patcher (e.g. Rune Patcher.exe):
      Extracts patch_list.txt URL from UTF-16LE/ASCII strings, fetches with a
      standard User-Agent, and lists entries newer than the local patch_id.

Usage:
    python shields/patcher/check_patcher.py <CLIENT_DIR> [--offline] [--inspect]
"""
from __future__ import annotations

import argparse
import hashlib
import re
import struct
import urllib.error
import urllib.parse
import urllib.request
import zlib
from pathlib import Path

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
THOR_MAGIC = b"ASSF (C) 2007 Aeomin DEV"


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def decode_status_dat(client_dir: Path) -> tuple[str | None, int | None, str]:
    """Detect and decode local *.dat patch status file."""
    candidates = sorted(
        p for p in client_dir.iterdir()
        if p.is_file() and p.suffix.lower() == ".dat"
        and p.name.lower() not in {"key.dat", "key2.dat", "playguard_assist.dat"}
    )
    for p in candidates:
        raw = p.read_bytes()
        # Thor Patcher status file (typically 49 B: 10 B prefix + zlib)
        if len(raw) >= 16 and raw[10:12] in (b"\x78\x9c", b"\x78\x01", b"\x78\xda"):
            try:
                dec = zlib.decompress(raw[10:], 15)
                idx = dec.find(b"patch_id")
                if idx != -1 and idx + 12 <= len(dec):
                    pid = struct.unpack_from(">I", dec, idx + 8)[0]
                    return p.name, pid, f"Thor zlib ({len(raw)} B)"
            except Exception:
                pass
        # Raw 4-byte u32le counter (e.g. Rune.dat)
        if len(raw) == 4:
            pid = struct.unpack("<I", raw)[0]
            return p.name, pid, "u32le (4 B)"
    return None, None, "not found"


def extract_thor_config(client_dir: Path) -> tuple[str, dict[str, str]] | None:
    """Locate ELY\\x00 + zlib Thor config in *.conf or *Patcher*.exe."""
    targets = sorted(client_dir.glob("*.conf")) + sorted(
        p for p in client_dir.glob("*.exe")
        if any(k in p.name.lower() for k in ("patch", "launch", "update"))
    )
    for p in targets:
        data = p.read_bytes()
        pos = 0
        while True:
            i = data.find(b"ELY\x00", pos)
            if i == -1:
                break
            zoff = i + 18
            if zoff + 2 <= len(data) and data[zoff:zoff + 2] in (b"\x78\x9c", b"\x78\x01", b"\x78\xda"):
                try:
                    text = zlib.decompress(data[zoff:]).decode("utf-8", "replace")
                    if "RootURL" in text or "[Config:Main]" in text:
                        cfg: dict[str, str] = {}
                        for key in ("RootURL", "RemoteConfigFile", "StatusFile", "DefaultGRF", "ClientEXE"):
                            m = re.search(rf"^\s*{key}\s*=\s*['\"]?([^'\"\r\n]+)", text, re.M | re.I)
                            if m:
                                cfg[key] = m.group(1).strip()
                        return p.name, cfg
                except Exception:
                    pass
            pos = i + 4
    return None


def extract_custom_patch_urls(client_dir: Path) -> tuple[str, list[str]] | None:
    """Fallback: scan *Patcher*.exe for ASCII / UTF-16LE patch_list URLs."""
    for p in sorted(client_dir.glob("*.exe")):
        if not any(k in p.name.lower() for k in ("patch", "launch", "update")):
            continue
        data = p.read_bytes()
        urls: set[str] = set()
        for m in re.findall(rb"https?://[A-Za-z0-9._:/?=&%-]{8,}", data):
            urls.add(m.decode("ascii", "ignore"))
        for m in re.findall(rb"(?:h\x00t\x00t\x00p\x00(?:s\x00)?:\x00/\x00/\x00)(?:[\x21-\x7e]\x00){6,}", data):
            urls.add(m.decode("utf-16le", "ignore"))
        good = sorted(
            u for u in urls
            if any(k in u.lower() for k in ("patch_list", "plist", "patchlist", "main.ini"))
            and not any(bad in u.lower() for bad in ("example.com", "localhost", "127.0.0.1"))
        )
        if good:
            return p.name, good
    return None


def http_get(url: str, timeout: int = 15) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def parse_plist(text: str) -> list[tuple[int, str]]:
    """Parse active (non-commented) '<id> <filename>' lines."""
    out: list[tuple[int, str]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("//", "#", ";")):
            continue
        m = re.match(r"^(\d+)\s+(\S+)", line)
        if m:
            out.append((int(m.group(1)), m.group(2)))
    return out


def list_thor_bytes(data: bytes) -> list[tuple[str, int, str]]:
    """List (name, uncomp_size, sha256[:16]) entries from a mode-0x30 .thor archive."""
    if len(data) < 0x20 or not data.startswith(THOR_MAGIC):
        return [("<not ASSF/Thor>", len(data), sha256_file_bytes(data)[:16])]
    use_grf = data[0x18]
    mode = struct.unpack_from("<H", data, 0x1D)[0]
    grf_len = data[0x1F]
    pos = 0x20 + grf_len
    if pos + 8 > len(data):
        return [("<truncated Thor header>", len(data), sha256_file_bytes(data)[:16])]
    grf_name = data[0x20:pos].decode("latin1")
    if mode != 0x30:
        return [(f"<unsupported Thor mode {mode:#x}>", len(data), sha256_file_bytes(data)[:16])]
    idx_size, idx_off = struct.unpack_from("<II", data, pos)
    if idx_off + idx_size > len(data):
        return [("<truncated Thor index>", len(data), sha256_file_bytes(data)[:16])]
    try:
        idx = zlib.decompress(data[idx_off:idx_off + idx_size])
    except zlib.error as exc:
        return [(f"<corrupt Thor index: {exc}>", len(data), sha256_file_bytes(data)[:16])]
    entries: list[tuple[str, int, str]] = []
    i = 0
    prefix = f"[{grf_name}] " if use_grf else "[root] "
    while i < len(idx):
        n = idx[i]
        i += 1
        if not n or i + n >= len(idx):
            break
        name = idx[i:i + n].decode("latin1")
        i += n
        flags = idx[i]
        i += 1
        if flags & 1:
            entries.append((prefix + name, 0, "DELETED"))
        else:
            if i + 12 > len(idx):
                entries.append((prefix + name + " <truncated index>", 0, "ERROR"))
                break
            off, comp, uncomp = struct.unpack_from("<III", idx, i)
            i += 12
            if off + comp > len(data):
                entries.append((prefix + name + " <truncated payload>", uncomp, "ERROR"))
                continue
            try:
                payload = zlib.decompress(data[off:off + comp])
            except zlib.error:
                entries.append((prefix + name + " <corrupt payload>", uncomp, "ERROR"))
                continue
            entries.append((prefix + name, uncomp, hashlib.sha256(payload).hexdigest()[:16]))
    return entries


def sha256_file_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description="Standard 2-stage RO patch checker (Local -> Patcher Feed)")
    ap.add_argument("client_dir", help="Path to local RO client folder")
    ap.add_argument("--offline", action="store_true", help="Run Stage 1 (local files) only")
    ap.add_argument("--inspect", action="store_true", help="Download and list contents of new .thor patches (in memory)")
    args = ap.parse_args()

    cdir = Path(args.client_dir)
    if not cdir.is_dir():
        print(f"ERROR: directory not found: {cdir}")
        return 2

    print(f"=== Stage 1: Local Folder Audit ({cdir}) ===")
    dat_name, local_pid, dat_fmt = decode_status_dat(cdir)
    if dat_name is not None and local_pid is not None:
        print(f"  Status file : {dat_name} -> patch_id = {local_pid} (0x{local_pid:X}) [{dat_fmt}]")
    else:
        print("  Status file : NOT FOUND")

    key_patterns = (
        "rog_shield.dll", "playguard.dll", "gepard.dll", "cps.dll", "bind.dll",
        "map_cache.grf", "ro-map.grf", "retro_patch.grf", "ro-patch.grf", "patch.grf",
        "rore_client.exe", "rag.exe", "rune-ro.exe",
    )
    for p in sorted(cdir.iterdir(), key=lambda x: x.name.lower()):
        if p.is_file() and p.name.lower() in key_patterns:
            print(f"  {p.name:20s} {p.stat().st_size:>11} B  sha256:{sha256_file(p)[:16]}")

    if args.offline:
        return 0

    print("\n=== Stage 2: Remote Patcher Feed (Read-Only HTTP) ===")
    thor = extract_thor_config(cdir)
    if thor:
        src_name, cfg = thor
        root_url = cfg.get("RootURL", "").strip()
        if not root_url:
            print(f"  Patcher Type: Thor Patcher (config from {src_name})")
            print("  ERROR       : RootURL missing from Thor config")
            return 1
        if not root_url.endswith("/"):
            root_url += "/"
        remote_cfg = cfg.get("RemoteConfigFile", "main.ini")
        main_url = urllib.parse.urljoin(root_url, remote_cfg)
        print(f"  Patcher Type: Thor Patcher (config from {src_name})")
        print(f"  RootURL     : {root_url}")
        print(f"  Main INI    : {main_url}")

        try:
            main_txt = http_get(main_url).decode("utf-8", "replace")
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            print(f"  Fetch Error : {exc}")
            return 1

        m_pl = re.search(r"^\s*PatchList\s*=\s*(\S+)", main_txt, re.M | re.I)
        m_fu = re.search(r"^\s*file_url\s*=\s*(\S+)", main_txt, re.M | re.I)
        plist_ref = m_pl.group(1) if m_pl else "plist.txt"
        plist_url = urllib.parse.urljoin(root_url, plist_ref)
        file_url = (m_fu.group(1) if m_fu else root_url).rstrip("/") + "/"
        print(f"  PatchList   : {plist_url}")
        print(f"  File URL    : {file_url}")

        try:
            entries = parse_plist(http_get(plist_url).decode("utf-8", "replace"))
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            print(f"  Fetch Error : {exc}")
            return 1
        if not entries:
            print("  Remote list : EMPTY")
            return 0
        latest_id, latest_fn = entries[-1]
        print(f"  Remote Head : patch_id = {latest_id} (0x{latest_id:X}) -> {latest_fn}")
        pending = [(pid, fn) for pid, fn in entries if local_pid is None or pid > local_pid]
        if not pending:
            print("  Result      : UP TO DATE (no newer patches on feed)")
            return 0
        print(f"  Result      : {len(pending)} NEWER PATCH(ES) ON FEED:")
        for pid, fn in pending:
            url = urllib.parse.urljoin(file_url, fn)
            print(f"    - {pid} (0x{pid:X}): {fn}  [{url}]")
            if args.inspect and fn.lower().endswith(".thor"):
                try:
                    blob = http_get(url, timeout=30)
                except (urllib.error.URLError, TimeoutError, OSError) as exc:
                    print(f"      Fetch Error: {exc}")
                    continue
                print(f"      .thor {len(blob)} B  sha256:{sha256_file_bytes(blob)[:16]}")
                for ename, usize, eh in list_thor_bytes(blob):
                    print(f"        * {ename} ({usize} B, sha256:{eh})")
        return 0

    custom = extract_custom_patch_urls(cdir)
    if custom:
        src_name, urls = custom
        print(f"  Patcher Type: Custom Patcher (URLs from {src_name})")
        for u in urls:
            print(f"  Feed URL    : {u}")
            if any(k in u.lower() for k in ("patch_list", "plist", "patchlist")):
                try:
                    entries = parse_plist(http_get(u).decode("utf-8", "replace"))
                except Exception as exc:
                    print(f"  Fetch Error : {exc}")
                    continue
                if entries:
                    latest_id, latest_fn = entries[-1]
                    print(f"  Remote Head : patch_id = {latest_id} (0x{latest_id:X}) -> {latest_fn}")
                    pending = [(pid, fn) for pid, fn in entries if local_pid is None or pid > local_pid]
                    if not pending:
                        print("  Result      : UP TO DATE (no newer patches on feed)")
                    else:
                        print(f"  Result      : {len(pending)} NEWER PATCH(ES) ON FEED:")
                        for pid, fn in pending:
                            print(f"    - {pid} (0x{pid:X}): {fn}")
        return 0

    print("  Patcher Type: UNKNOWN (no ELY\\x00 Thor config or patch_list URL found)")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
