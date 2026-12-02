"""Real-client-style LiveProof responder and RoRe HTTP config client.

This module is deliberately self-contained: it does not open a game client,
does not read another process, and does not store credentials.  It models the
parts of the real client that a relay can reproduce from the installed files:

  * LiveProof (0x0C5B): decode + execute the VM blob (liveproof_vm), then build
    the 116-byte RSLP answer (rslp_build).  When the session record keys are
    supplied the MAC uses the on-wire derived key (K2 / "RS-LP-2"), matching the
    real client; otherwise the legacy sync form is used.
  * /userconfig/load and /charconfig/load: multipart POSTs to the RoRe HTTP
    endpoint (35.186.213.204:28313 in the 2026-12-01 capture).

The VM host values are taken from the host clock and an emulated render-frame
counter; module memory comes from the real PE files in the game folder.  Heap
pointers / WALK structures are not modelled.  A WALK or heap read therefore
returns status 2/fault instead of pretending to be a rendered client.
"""
from __future__ import annotations

import http.client
import os
import secrets
import struct
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

import liveproof_vm as VM
import rore_build
import rslp_build

# The live Patch 86 client reports this base for rog_shield.dll (rebased).
DLL_MODULE_BASE = int(os.environ.get("RORE_DLL_BASE", "0x68B30000"), 0)


# ---------------------------------------------------------------------------
# PE module memory (real client files, not process memory)
# ---------------------------------------------------------------------------

@dataclass
class PEModule:
    path: Path
    image_base: int
    image: bytes
    sections: list[tuple[int, int, str]] = field(default_factory=list)


def _u16(b: bytes, o: int) -> int:
    return struct.unpack_from("<H", b, o)[0]


def _u32(b: bytes, o: int) -> int:
    return struct.unpack_from("<I", b, o)[0]


def parse_pe_image(path: Path) -> PEModule:
    """Return the in-memory image of a PE file at its preferred base."""
    data = path.read_bytes()
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError(f"not a PE: {path}")
    pe = _u32(data, 0x3C)
    if data[pe:pe + 4] != b"PE\0\0":
        raise ValueError(f"missing PE signature: {path}")
    coff = pe + 4
    nsec = _u16(data, coff + 2)
    optsz = _u16(data, coff + 16)
    opt = coff + 20
    magic = _u16(data, opt)
    if magic == 0x10B:          # PE32
        image_base = _u32(data, opt + 28)
        size_image = _u32(data, opt + 56)
    elif magic == 0x20B:        # PE32+
        image_base = struct.unpack_from("<Q", data, opt + 24)[0]
        size_image = _u32(data, opt + 56)
    else:
        raise ValueError(f"unknown PE magic 0x{magic:04X}: {path}")

    image = bytearray(max(size_image, optsz + nsec * 40))
    hdr = min(optsz + 24 + nsec * 40, len(data))
    image[:hdr] = data[:hdr]

    sections: list[tuple[int, int, str]] = []
    sec = opt + optsz
    for i in range(nsec):
        o = sec + i * 40
        if o + 40 > len(data):
            break
        name = data[o:o + 8].rstrip(b"\0").decode("latin1", "replace")
        vsize = _u32(data, o + 8)
        vaddr = _u32(data, o + 12)
        rawsz = _u32(data, o + 16)
        rawptr = _u32(data, o + 20)
        if vaddr + max(vsize, rawsz) > len(image):
            image.extend(b"\0" * (vaddr + max(vsize, rawsz) - len(image)))
        image[vaddr:vaddr + rawsz] = data[rawptr:rawptr + rawsz]
        sections.append((image_base + vaddr, max(vsize, rawsz), name))
    return PEModule(path, image_base, bytes(image), sections)


class PEMemory(VM.Memory):
    """BytesAt over real PE images (preferred bases, no process memory)."""

    def __init__(self, modules: Iterable[PEModule] = ()) -> None:
        self.regions: dict[int, bytes] = {}
        for m in modules:
            self.regions[m.image_base] = m.image

    def read(self, addr: int, size: int) -> bytes | None:
        for base, data in self.regions.items():
            if base <= addr and addr + size <= base + len(data):
                return data[addr - base:addr - base + size]
        return None


class OverlayMemory(VM.Memory):
    """Serve a few client-state addresses (session identity) over PEMemory.

    The real client keeps the session struct at 0x15D4700:
        +0x00 index(-1)  +0x04 accountID  +0x08 charID  +0x0C map name[16]
        +0x54 flag(=1)   +0xEC value(=0)
    LiveProof programs read these; a relay that knows its own AID/GID/map can
    reproduce the transcript instead of feeding zeros.
    """

    def __init__(self, base: VM.Memory, overlay: list[tuple[int, bytes]]) -> None:
        self.base = base
        self.overlay = sorted(overlay)

    def read(self, addr: int, size: int) -> bytes | None:
        out = bytearray()
        cur, left = addr, size
        while left > 0:
            for va, data in self.overlay:
                if va <= cur < va + len(data):
                    n = min(left, va + len(data) - cur)
                    out += data[cur - va:cur - va + n]
                    cur += n
                    left -= n
                    break
            else:
                got = self.base.read(cur, left)
                if got is None:
                    return None
                out += got
                break
        return bytes(out)


# ---------------------------------------------------------------------------
# LiveProof responder
# ---------------------------------------------------------------------------

class FrameClock:
    """Emulate the rendered-client frame counter (HOST sel=1)."""

    def __init__(self, fps: float = 26.0) -> None:
        self.fps = float(os.environ.get("RORE_FPS", fps))
        self._t0 = time.monotonic()
        self.last: int | None = None

    def frame(self) -> int:
        return int((time.monotonic() - self._t0) * self.fps) & 0xFFFFFFFF


def get_tick_ms() -> int:
    try:
        import ctypes
        return int(ctypes.windll.kernel32.GetTickCount()) & 0xFFFFFFFF
    except Exception:
        return int(time.monotonic() * 1000) & 0xFFFFFFFF


@dataclass
class LiveProofResult:
    answer: bytes
    status: int
    fault: int
    steps: int
    frame_delta: int
    elapsed_ms: int


class LiveProofResponder:
    def __init__(self, game_dir: str | Path | None = None,
                 dll: str | Path | None = None,
                 fps: float = 26.0,
                 render_flags: int | None = None) -> None:
        self.clock = FrameClock(fps)
        # Capture (all 15 live RSLP answers) shows out0 = 0x07, not 0x0E.
        # `or 0x0E` used to turn an explicit 0 into 0x0E and defaulted to 0x0E.
        _flags = 0x07 if render_flags is None else int(render_flags)
        self.render_flags = int(
            os.environ.get("RORE_RENDER_FLAGS", hex(_flags)), 0
        )
        self.memory = PEMemory()
        self.modules: list[PEModule] = []
        targets: list[tuple[Path, int]] = []
        if game_dir:
            gd = Path(game_dir)
            targets.append((gd / "RoRe_Client.exe", 0x400000))
            targets.append((gd / "rog_shield.dll", DLL_MODULE_BASE))
        if dll:
            targets.append((Path(dll), DLL_MODULE_BASE))
        for p, base in targets:
            if not p.is_file() or any(m.path == p for m in self.modules):
                continue
            try:
                # Loaded-image view: the DLL is rebased exactly like the VM.
                ci = rore_build.client_image(p)
                self.modules.append(PEModule(p, base, ci.image_at(base), []))
            except Exception:  # noqa: BLE001
                pass
        if self.modules:
            self.memory = PEMemory(self.modules)

    def set_render_flags(self, flags: int) -> None:
        """Apply the server's 0x0C5C value (DLL stores payload & 7 at 0x10E55B60)."""
        self.render_flags = int(flags) & 0x7

    def answer(self, request: bytes, attest_key: bytes,
               client_pub: bytes, server_pub: bytes,
               elapsed_ms: int | None = None,
               c2s: bytes | None = None, s2c: bytes | None = None,
               aid: int | None = None, gid: int | None = None,
               map_name: str | None = None) -> LiveProofResult | None:
        """Build the RSLP answer.

        `c2s`/`s2c` are the session record keys.  Supplying them switches the MAC
        to the on-wire form (`K2 = HMAC(AttestKey, "RS-LP-K2"||c2s||s2c)`, then
        `"RS-LP-2"`), which is what the real client sends (verified 15/15 on
        2026-12-02).  Without them the legacy sync form (`"RS-LP-1"`) is used.
        """
        if len(request) < 0x1C or struct.unpack_from("<H", request, 0)[0] != 0x0C5B:
            return None
        total, count = struct.unpack_from("<HH", request, 2)[0], struct.unpack_from("<H", request, 0x18)[0]
        if total != len(request) or total != 0x1C + count or not 1 <= count <= 0x200:
            return None
        slot = struct.unpack_from("<I", request, 4)[0]
        hdr = request[8:24]
        blob = request[0x1C:0x1C + count]
        conn = bytes(client_pub) + bytes(server_pub)
        if len(conn) != 64 or len(attest_key) != 32:
            return None

        t0 = time.monotonic()
        seed = VM.derive_seed(attest_key, conn, slot, hdr)
        frame = self.clock.frame()
        prev = self.clock.last if self.clock.last is not None else 0
        # Session identity the real client keeps at 0x15D4700; LiveProof
        # programs read it, so feed the relay's own values instead of zeros.
        overlay = [
            (0x15D4700, struct.pack("<I", 0xFFFFFFFF)),
            (0x15D4704, struct.pack("<I", (aid or 0) & 0xFFFFFFFF)),
            (0x15D4708, struct.pack("<I", (gid or 0) & 0xFFFFFFFF)),
            (0x15D470C, (map_name or "").encode("ascii", "replace")[:16].ljust(16, b"\0")),
            (0x15D4750, b"\x01"),   # dump: this runtime flag is 1, not 0
            (0x15D4758, b"\x01"),
            (0x15D47F0, b"\x00\x00\x00\x00"),
        ]
        res = VM.run(blob, seed, slot, hdr, memory=OverlayMemory(self.memory, overlay),
                     host=(get_tick_ms(), frame, self.render_flags))
        frame2 = self.clock.frame()
        self.clock.last = frame2
        delta = (frame2 - prev) & 0xFFFFFFFF
        elapsed = 0 if elapsed_ms is None else elapsed_ms
        ans = rslp_build.build_rslp(attest_key, conn, slot, hdr, res,
                                    frame_now=frame2, frame_prev=prev,
                                    elapsed_ms=elapsed, c2s=c2s, s2c=s2c)
        return LiveProofResult(ans, res.status, res.fault, res.steps, delta,
                               elapsed)


# ---------------------------------------------------------------------------
# RoRe HTTP config client (capture 2026-12-01, port 28313)
# ---------------------------------------------------------------------------

def _multipart(fields: list[tuple[str, str]], boundary: str) -> bytes:
    out = bytearray()
    for name, value in fields:
        out += b"--" + boundary.encode() + b"\r\n"
        out += b'Content-Disposition: form-data; name="' + name.encode() + b'"\r\n\r\n'
        out += value.encode() + b"\r\n"
    out += b"--" + boundary.encode() + b"--\r\n"
    return bytes(out)


class RoReHttpConfig:
    """POST the two multipart config loads the real client sends."""

    def __init__(self, host: str = "35.186.213.204", port: int = 28313,
                 world: str = "RoRe Server", timeout: float = 5.0) -> None:
        self.host = host
        self.port = port
        self.world = world
        self.timeout = timeout

    def _post(self, path: str, fields: list[tuple[str, str]]) -> tuple[int, bytes]:
        boundary = "------------------------" + secrets.token_hex(8)
        body = _multipart(fields, boundary)
        conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        try:
            conn.request("POST", path, body=body, headers={
                "Host": f"{self.host}:{self.port}",
                "Accept": "*/*",
                "Connection": "keep-alive",
                "Content-Type": f"multipart/form-data; boundary={boundary}",
                "Content-Length": str(len(body)),
            })
            resp = conn.getresponse()
            return resp.status, resp.read()
        finally:
            conn.close()

    def userconfig(self, aid: int | str) -> tuple[int, bytes]:
        return self._post("/userconfig/load", [
            ("AID", str(aid)),
            ("WorldName", self.world),
        ])

    def charconfig(self, aid: int | str, gid: int | str,
                   auth_token: str | bytes) -> tuple[int, bytes]:
        if isinstance(auth_token, (bytes, bytearray)):
            auth_token = bytes(auth_token).hex()
        return self._post("/charconfig/load", [
            ("AID", str(aid)),
            ("GID", str(gid)),
            ("AuthToken", auth_token),
            ("WorldName", self.world),
        ])


class SessionMeta:
    """Best-effort parse of AID/GID/AuthToken from the RO char connection.

    Offsets follow the 2021 AC_ACCEPT_LOGIN3 / char-list layout:
      0x0AC4: +4 sessionID(4), +8 accountID(4), +12 sessionID2(4)
      0x006B: +4 first character ID (175-byte blocks)
      0x0066: +2 selected slot (2 bytes, 0-based)
    """

    def __init__(self, http: RoReHttpConfig | None = None) -> None:
        self.http = http
        self.aid: int | None = None
        self.auth: bytes | None = None
        self.char_ids: list[int] = []
        self.user_sent = False
        self.char_sent = False
        self._lock = threading.Lock()

    def _send(self, fn) -> None:
        if self.http is None:
            return
        def run():
            try:
                fn()
            except Exception:
                pass
        threading.Thread(target=run, daemon=True).start()

    def observe_server(self, role: int, buf: bytes) -> None:
        if len(buf) < 4:
            return
        pid = struct.unpack_from("<H", buf, 0)[0]
        if pid == 0x0AC4 and len(buf) >= 16:
            with self._lock:
                self.aid = struct.unpack_from("<I", buf, 8)[0]
                # 0x0AC4: +4 sessionID, +8 accountID, +12 sessionID2.
                # The real client's /charconfig AuthToken is 8 bytes; use
                # sessionID + sessionID2 (not the account ID in the middle).
                self.auth = bytes(buf[4:8]) + bytes(buf[12:16])
        elif pid == 0x006B and len(buf) >= 8:
            with self._lock:
                if not self.char_ids:
                    self.char_ids = [struct.unpack_from("<I", buf, 4)[0]]
            if not self.user_sent and self.aid is not None:
                self.user_sent = True
                self._send(lambda: self.http.userconfig(self.aid))

    def observe_client(self, role: int, buf: bytes) -> None:
        if len(buf) < 3:
            return
        pid = struct.unpack_from("<H", buf, 0)[0]
        if pid == 0x0066 and self.aid is not None and self.char_ids:
            slot = buf[2] & 0xFF
            if slot >= len(self.char_ids):
                return
            with self._lock:
                if self.char_sent:
                    return
                self.char_sent = True
                gid = self.char_ids[slot]
                aid = self.aid
                auth = self.auth or b""
            self._send(lambda: self.http.charconfig(aid, gid, auth))

