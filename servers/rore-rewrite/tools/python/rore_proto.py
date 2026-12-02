#!/usr/bin/env python3
"""RoRe / Rog Shield client protocol — pure Python, no rog_shield.dll.

This is the first concrete step toward a no-shield XKore 0 helper:

  * X25519 handshake + server-tag verification
  * HKDF-Expand key schedule
  * ChaCha20-Poly1305 record layer with counters/direction AAD
  * attestation proof (AttestKey + 175-byte block)

It does not implement OpenKore packet parsing or the three-listener proxy yet;
those are separate layers. `loopback_patch70.py` proves the protocol offline.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import os
import socket
import struct
import sys
import threading
import time
from dataclasses import dataclass
from typing import Optional

from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

import patch70_q as Q
import patch86_q as Q86
import rore_build
import liveproof_vm as VM
import rslp_build


# --- LiveProof (0x0C5B) host model ------------------------------------------
# The VM programs read fixed addresses inside RoRe_Client.exe.  A relay can
# serve them from the real PE images (preferred bases); the .data tail is zero,
# which reproduces the real client's step counts but not its runtime globals.
LIVEPROOF_FPS = float(os.environ.get("RORE_FPS", "180"))
RENDER_FLAGS = int(os.environ.get("RORE_RENDER_FLAGS", "0x07"), 0)
# Module base the real Patch 86 client reports for rog_shield.dll (rebased).
DLL_MODULE_BASE = int(os.environ.get("RORE_DLL_BASE", "0x68B30000"), 0)


def _tick_ms() -> int:
    try:
        import ctypes
        return int(ctypes.windll.kernel32.GetTickCount()) & 0xFFFFFFFF
    except Exception:
        return int(time.monotonic() * 1000) & 0xFFFFFFFF


class _FrameClock:
    """Emulated render frame counter (HOST sel=1)."""

    def __init__(self, fps: float) -> None:
        self.fps = fps
        self.t0 = time.monotonic()
        self.last: Optional[int] = None

    def frame(self) -> int:
        return int((time.monotonic() - self.t0) * self.fps) & 0xFFFFFFFF


_FRAME_CLOCK = _FrameClock(LIVEPROOF_FPS)


class _PeMemory(VM.Memory):
    """VM memory over loaded client images (preferred / rebased bases)."""

    def __init__(self, regions) -> None:
        self.regions = [(int(base), bytes(data)) for base, data in regions]

    def read(self, addr: int, size: int) -> Optional[bytes]:
        for base, data in self.regions:
            if base <= addr and addr + size <= base + len(data):
                return data[addr - base:addr - base + size]
        return None


def _liveproof_memory(build) -> _PeMemory:
    regions = []
    if build is not None:
        for path, base in ((getattr(build, "exe", None), 0x400000),
                           (getattr(build, "dll", None), DLL_MODULE_BASE)):
            if not path:
                continue
            try:
                ci = rore_build.client_image(path)
                regions.append((base, ci.image_at(base)))
            except Exception:  # noqa: BLE001 - a missing image just faults the VM
                pass
    return _PeMemory(regions)

# --- constants from the RoRe case -------------------------------------------
# These are the values of build 9e480bbd (before patch 42). They are kept for
# reference / offline vectors only: from patch 42 on the AttestKey and the dll
# hash are per-build, so RoreClient resolves them from rog_shield.dll through
# rore_build.load_build(). Passing the old values is what made the server answer
# 0x0C57 "proof mismatch" after the patch.
DEFAULT_CLIENT_KEY = bytes.fromhex(
    "8932edac188375553146a10690b0f5f40151341efd62647cafad74f1035fb008"
)
LEGACY_ATTEST_KEY = bytes.fromhex(
    "c9778dfc7f97321fb1e7c8e19817f332dc747c4d131d9c73e3ca88911a717317"
)
LEGACY_EXE_HASH = bytes.fromhex(
    "c867872634ca3401cefed53531d515d264b8df166e1d6d594e527c62d913d730"
)
LEGACY_DLL_HASH = bytes.fromhex(
    "498387f5689835f6572d3b65f95812cab4bb34085cc280dae51270e92d6e435c"
)
# Patch 70: first client hello is 48 bytes = client_pub(32) + token(16).
P70_ATTEST_KEY = bytes.fromhex(
    "1b0a15db9ff228912d4a8164b3f6eddcdcfe09adc8e142c860618eb10baef33e"
)
# Patch 86: same 48-byte RSHS2 hello, but the HMAC key A and the |q= model
# were regenerated (11 variants). Verified offline against 783a6b6f.
P86_ATTEST_KEY = bytes.fromhex(
    "2a41b6fea1c26435d7cc62b2b2c8921ff7690d91105348b992f3cbefa5ab4ad2"
)
P86_HELLO_KEY = bytes.fromhex("b22d47395bb0b857b7b7f8e58ed90e57")
HELLO48_BUILDS = (P70_ATTEST_KEY, P86_ATTEST_KEY)
HELLO_LABEL = b"RSHS2"
HELLO_HMAC_KEY = bytes.fromhex("865830d1385d27e87d516492bca9dd9c")
DEFAULT_GRF_HASH = bytes.fromhex(
    "741f84fbd81a10508cf862afd2ead7aef593e8518d0264f29d7c0134531608a2"
)
DEFAULT_HWID = "cc8db00d01327571"
DEFAULT_PARTS = (
    "05a64f3120,8842e7bf10,452a71392d,a08ef51801,30ea28c18b,afbebf24db98532d,0"
)
DEFAULT_S = "80"
ATTEST_SALT = b"RS-ATTEST-1"
ATTEST_VERSION = 1
# Transport heartbeat (server -> 0x0C54, client -> 52-byte "RSHB" frame).
# Reverse-engineered from rog_shield.dll: rog_shield!0x10009410 (answer build)
# and the 0x0C54 handler at 0x10029ccb. Label "RS-HB-1" is the 7-byte prefix
# produced by rog_shield!0x10009590 (verified: decodes to the ASCII "RS-HB-1").
HB_LABEL = b"RS-HB-1"
UNITPOS_LABEL = b"RS-UP-1"
MEMCHECK_LABEL = b"RS-MC-1"
HB_MAGIC = b"RSHB"
UNITPOS_MAGIC = b"RSUP"
MEMCHECK_MAGIC = b"RSMC"
LABEL_NOISE = b"rog_shield-noise-nk-v1"
LABEL_C2S = b"rog_shield c2s"
LABEL_S2C = b"rog_shield s2c"
DIR_C2S = 0
DIR_S2C = 1

_build_cache: Optional[rore_build.Build] = None


def build_info(game_dir: str | None = None, dll: str | None = None) -> rore_build.Build:
    """Per-build keys/hashes read from the game folder (cached)."""
    global _build_cache
    if game_dir or dll or _build_cache is None:
        env_dir = os.environ.get("RORE_GAME_DIR")
        _build_cache = rore_build.load_build(game_dir or env_dir, dll)
    return _build_cache


def dh(private: bytes, point: bytes) -> bytes:
    return x25519.X25519PrivateKey.from_private_bytes(private).exchange(
        x25519.X25519PublicKey.from_public_bytes(point)
    )


def pub(private: bytes) -> bytes:
    return x25519.X25519PrivateKey.from_private_bytes(private).public_key().public_bytes_raw()


def hkdf_expand(prk: bytes, info: bytes, length: int = 32) -> bytes:
    out = b""
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        out += t
        counter += 1
    return out[:length]


@dataclass
class Keys:
    c2s: bytes
    s2c: bytes
    shared1: bytes
    shared2: bytes
    noise: bytes


def derive_keys(client_priv: bytes, client_key: bytes, server_pub: bytes) -> Keys:
    shared1 = dh(client_priv, client_key)
    shared2 = dh(client_priv, server_pub)
    noise = hmac.new(LABEL_NOISE, shared1 + shared2, hashlib.sha256).digest()
    return Keys(
        c2s=hkdf_expand(noise, LABEL_C2S),
        s2c=hkdf_expand(noise, LABEL_S2C),
        shared1=shared1,
        shared2=shared2,
        noise=noise,
    )


def hello_token(client_priv: bytes, client_pub: bytes, client_key: bytes,
                hmac_key: bytes = HELLO_HMAC_KEY) -> bytes:
    """16-byte hello token: HMAC(A, "RSHS2"||client_pub||shared1)[:16]."""
    shared1 = dh(client_priv, client_key)
    return hmac.new(hmac_key, HELLO_LABEL + client_pub + shared1,
                    hashlib.sha256).digest()[:16]


def server_hello_tag(s2c: bytes) -> bytes:
    return ChaCha20Poly1305(s2c).encrypt(b"\0" * 12, b"", b"\x01" + b"\0" * 8)


def nonce(counter: int) -> bytes:
    return b"\0" * 4 + struct.pack(">Q", counter)


def aad(counter: int, direction: int) -> bytes:
    return bytes([direction]) + struct.pack(">Q", counter)


def seal_frame(key: bytes, counter: int, direction: int, plaintext: bytes) -> bytes:
    ct_tag = ChaCha20Poly1305(key).encrypt(nonce(counter), plaintext, aad(counter, direction))
    return struct.pack(">I", len(plaintext) + 16) + ct_tag


def open_frame(key: bytes, counter: int, direction: int, frame: bytes) -> bytes:
    total = struct.unpack(">I", frame[:4])[0]
    if len(frame) != total + 4 or total < 16:
        raise ValueError("bad frame length")
    ct = frame[4:4 + total - 16]
    tag = frame[4 + total - 16:4 + total]
    return ChaCha20Poly1305(key).decrypt(nonce(counter), ct + tag, aad(counter, direction))


def attest_proof(
    attest_key: bytes,
    client_pub: bytes,
    server_pub: bytes,
    exe_hash: bytes,
    dll_hash: bytes,
    grf_hash: bytes,
    version: int = ATTEST_VERSION,
) -> bytes:
    data = (
        ATTEST_SALT
        + client_pub
        + server_pub
        + struct.pack("<I", version)
        + exe_hash
        + dll_hash
        + grf_hash
    )
    assert len(data) == 175
    return hmac.new(attest_key, data, hashlib.sha256).digest()


def attestation_plaintext(
    proof: bytes,
    hwid: str = DEFAULT_HWID,
    parts: str = DEFAULT_PARTS,
    s_byte: str = DEFAULT_S,
    *,
    q_hex: str = "-",
    sv: int = 1,
    lp: int = 1,
    relic: bool = True,
    lockdeal: bool = True,
    # All three default to 1 in .rdata: 0x10131CCC, 0x101295E4, 0x101318C8.
    pramool: bool = True,
) -> bytes:
    text = (
        f"{hwid}|1|{proof.hex()}|1|p={parts}|s={s_byte}"
        f"|q={q_hex}|sv={sv}|lp={lp}|id=1|up=1|conn=1|mc=1"
    )
    if relic:
        text += "|relic=1"
    if lockdeal:
        text += "|lockdeal=1"
    if pramool:
        text += "|pramool=1"
    return text.encode("ascii")


def heartbeat_answer(
    attest_key: bytes,
    client_pub: bytes,
    server_pub: bytes,
    challenge: bytes,
    exe_hash: bytes,
    dll_hash: bytes,
    grf_hash: bytes,
) -> bytes:
    """Build the 52-byte answer to a server heartbeat challenge (packet 0x0C54).

    Layout (from rog_shield!0x10009410):
        [0:4]    b"RSHB"                       magic
        [4:20]   challenge                      echo of 0x0C54 payload[4:20]
        [20:52]  HMAC-SHA256(attest_key, data)  32 bytes

    data (183 bytes) = b"RS-HB-1" + client_pub(32) + server_pub(32)
                       + challenge(16) + exe_hash(32) + dll_hash(32) + grf_hash(32)

    The same attest_key and file hashes already used by the attestation proof
    are reused here, so the server can verify the answer without extra state.
    """
    if len(challenge) != 16:
        raise ValueError("heartbeat challenge must be 16 bytes")
    data = (
        HB_LABEL
        + client_pub
        + server_pub
        + challenge
        + exe_hash
        + dll_hash
        + grf_hash
    )
    assert len(data) == 183
    mac = hmac.new(attest_key, data, hashlib.sha256).digest()
    return HB_MAGIC + challenge + mac


def recv_exact(sock: socket.socket, n: int) -> bytes:
    out = b""
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            raise EOFError(f"connection closed after {len(out)}/{n} bytes")
        out += chunk
    return out


def parse_question(plain: bytes):
    """UnitPos question 0x0C58 (28 B): id, question id, unit id, 16-byte nonce.

    Returns (question_id, unit_id, nonce) or None.
    """
    if len(plain) != 0x1C or struct.unpack_from("<H", plain, 0)[0] != 0x0C58:
        return None
    return (
        struct.unpack_from("<I", plain, 4)[0],
        struct.unpack_from("<I", plain, 8)[0],
        plain[12:28],
    )


def unitpos_answer(
    attest_key: bytes,
    client_pub: bytes,
    server_pub: bytes,
    question_id: int,
    unit_id: int,
    nonce: bytes,
    *,
    status: int = 2,
    elapsed_ms: int = 0,
    counter: int = 0,
) -> bytes:
    """Build the 100-byte "RSUP" answer to a UnitPos question (0x0C58).

    Layout (from rog_shield!0x1008e6a0):
        [0:4]    "RSUP"
        [4:8]    question id            (question[4:8])
        [8:12]   unit id                (question[8:12])
        [12:28]  nonce echo             (question[12:28])
        [28]     status                 2 = not measured (shield's own fallback)
        [30:32]  u16 range/arg          0
        [32:36]  elapsed ms
        [40:44]  measure result 1       0 when not measured
        [44:48]  measure result 2       0
        [48:52]  f32 x                  0
        [52:56]  f32 y                  0
        [56:60]  f32 z                  0
        [58:60]  u16 y                  0
        [60:62]  u16 x                  0
        [64:68]  answer-thread counter
        [68:100] HMAC-SHA256(AttestKey,
                            "RS-UP-1" + client_pub + server_pub + answer[0:68])
    """
    p = bytearray(100)
    p[0:4] = UNITPOS_MAGIC
    struct.pack_into("<I", p, 4, question_id)
    struct.pack_into("<I", p, 8, unit_id)
    p[12:28] = bytes(nonce)[:16]
    p[28] = status & 0xFF
    struct.pack_into("<H", p, 30, 0)
    struct.pack_into("<I", p, 32, elapsed_ms & 0xFFFFFFFF)
    struct.pack_into("<I", p, 64, counter & 0xFFFFFFFF)
    mac = hmac.new(
        attest_key,
        UNITPOS_LABEL + client_pub + server_pub + bytes(p[:68]),
        hashlib.sha256,
    ).digest()
    p[68:100] = mac
    return bytes(p)


def parse_memcheck(plain: bytes):
    """MemCheck question 0x0C5A (36 B): seq, kind, rva, size, 16-byte nonce.

    Returns (seq, kind, rva, size, nonce) or None.
    """
    if len(plain) != 0x24 or struct.unpack_from("<H", plain, 0)[0] != 0x0C5A:
        return None
    seq, kind, rva, size = struct.unpack_from("<IIII", plain, 4)
    return seq, kind, rva, size, plain[20:36]


def memcheck_answer(
    attest_key: bytes,
    client_pub: bytes,
    server_pub: bytes,
    seq: int,
    rva: int,
    size: int,
    nonce: bytes,
    digest: bytes,
    *,
    kind: int = 1,
    status: int = 3,
    region: int = 0,
    elapsed_ms: int = 0,
    flags: int = 0x0E,
    module_base: Optional[int] = None,
    image_size: Optional[int] = None,
) -> bytes:
    """Build the 116-byte "RSMC" answer to a MemCheck question (0x0C5A).

    Layout taken store-by-store from rog_shield!0x1008ee90 (build f492a0d4):

        [0:4]    "RSMC"
        [4:8]    question id / seq        (builder: edx)
        [8]      kind (arg0 byte)
        [9]      status: 0 ok, 1 default, 2 module unresolved, 3 read/hash failed
        [12:16]  rva                      (builder: [ebp+0xc])
        [16:20]  size                     (builder: [ebp+0x10])
        [20:24]  rva                      (builder: module address)
        [24:28]  region size
        [28:44]  nonce echo               (builder: *arg3)
        [44:60]  sha256(bytes)[0:16]
        [60:76]  sha256(bytes)[16:32]
        [76:80]  flags
        [80:84]  elapsed ms
        [84:116] HMAC-SHA256(AttestKey,
                            "RS-MC-1" + client_pub + server_pub + answer[0:84])
    """
    p = bytearray(116)
    p[0:4] = MEMCHECK_MAGIC
    struct.pack_into("<I", p, 4, seq & 0xFFFFFFFF)
    p[8] = kind & 0xFF
    p[9] = status & 0xFF
    struct.pack_into("<I", p, 12, rva & 0xFFFFFFFF)
    struct.pack_into("<I", p, 16, size & 0xFFFFFFFF)
    struct.pack_into("<I", p, 20,
                     (rva if module_base is None else module_base) & 0xFFFFFFFF)
    struct.pack_into("<I", p, 24,
                     (region or size if image_size is None else image_size) & 0xFFFFFFFF)
    p[28:44] = bytes(nonce)[:16]
    p[44:60] = digest[:16]
    p[60:76] = digest[16:32]
    struct.pack_into("<I", p, 76, flags & 0xFFFFFFFF)
    struct.pack_into("<I", p, 80, elapsed_ms & 0xFFFFFFFF)
    mac = hmac.new(
        attest_key,
        MEMCHECK_LABEL + client_pub + server_pub + bytes(p[:84]),
        hashlib.sha256,
    ).digest()
    p[84:116] = mac
    return bytes(p)


def notice_text(plain: bytes) -> Optional[str]:
    """Decode the server's 0x0C57 notice: u16 id, u16 len, u16 code, text."""
    if len(plain) < 7 or struct.unpack_from("<H", plain, 0)[0] != 0x0C57:
        return None
    code = struct.unpack_from("<H", plain, 4)[0]
    text = plain[6:].split(b"\0")[0].decode("latin1", "replace").rstrip()
    return f'0x0C57 code={code} "{text}"'


class RoreClient:
    """Client side of the Rog Shield protocol. No DLL calls."""

    def __init__(
        self,
        sock: socket.socket,
        *,
        client_key: Optional[bytes] = None,
        attest_key: Optional[bytes] = None,
        exe_hash: Optional[bytes] = None,
        dll_hash: Optional[bytes] = None,
        grf_hash: Optional[bytes] = None,
        hwid: str = DEFAULT_HWID,
        parts: str = DEFAULT_PARTS,
        s_byte: str = DEFAULT_S,
        client_priv: Optional[bytes] = None,
        build: Optional[rore_build.Build] = None,
        host_exe: Optional[str] = None,
        hello48: Optional[bool] = None,
        q_override: Optional[str] = None,
    ) -> None:
        if build is None and None in (client_key, attest_key, exe_hash, dll_hash, grf_hash):
            build = build_info()
        if build is not None:
            client_key = client_key or build.client_key
            attest_key = attest_key or build.attest_key
            exe_hash = exe_hash or build.exe_hash
            dll_hash = dll_hash or build.dll_hash
            grf_hash = grf_hash or build.grf_hash
        self.build = build
        self.host_exe = host_exe
        self.attest_key = attest_key
        self.is_p86 = attest_key == P86_ATTEST_KEY
        self.hello48 = (hello48 if hello48 is not None
                        else attest_key in HELLO48_BUILDS)
        self.q_override = q_override
        self.sock = sock
        self.client_key = client_key
        self.exe_hash = exe_hash
        self.dll_hash = dll_hash
        self.grf_hash = grf_hash
        self.hwid = hwid
        self.parts = parts
        self.s_byte = s_byte
        self.client_priv = client_priv or os.urandom(32)
        self.client_pub = b""
        self.server_pub = b""
        self.keys: Optional[Keys] = None
        self.tx_counter = 0
        self.rx_counter = 1
        self.attestation_sent = False
        # Both relay directions may send now (heartbeat answers are produced by
        # the s->c thread), so keep counter + frame write atomic.
        self._tx_lock = threading.Lock()

    @classmethod
    def connect(cls, host: str, port: int, timeout: float = 10.0, **kwargs) -> "RoreClient":
        sock = socket.create_connection((host, port), timeout=timeout)
        obj = cls(sock, **kwargs)
        obj.handshake()
        obj.send_attestation()
        return obj

    def handshake(self) -> None:
        self.client_pub = pub(self.client_priv)
        hello = self.client_pub
        if self.hello48:
            hello += hello_token(self.client_priv, self.client_pub, self.client_key,
                                 P86_HELLO_KEY if self.is_p86 else HELLO_HMAC_KEY)
        self.sock.sendall(hello)
        reply = recv_exact(self.sock, 48)
        self.server_pub = reply[:32]
        tag = reply[32:48]
        self.keys = derive_keys(self.client_priv, self.client_key, self.server_pub)
        expected = server_hello_tag(self.keys.s2c)
        if not hmac.compare_digest(expected, tag):
            raise ValueError("server tag mismatch")
        self.tx_counter = 0
        self.rx_counter = 1

    def send_attestation(self) -> None:
        if self.keys is None:
            raise RuntimeError("handshake not done")
        proof = attest_proof(
            self.attest_key,
            self.client_pub,
            self.server_pub,
            self.exe_hash,
            self.dll_hash,
            self.grf_hash,
        )
        q_hex = "-"
        host = self.host_exe or (str(self.build.exe) if self.build is not None else None)
        if self.q_override is not None:
            q_hex = self.q_override
        elif host:
            try:
                quote = Q86.q_quote if self.is_p86 else Q.q_quote
                q_hex = quote(self.server_pub, self.client_pub, host)
            except Exception as exc:  # noqa: BLE001 - keep the frame buildable
                print(f"[rore_proto] |q= failed ({exc}); sending |q=-", file=sys.stderr)
                q_hex = "-"
        if self.server_pub:
            if self.is_p86:
                self.q_variant = self.server_pub[0x0D] % 11
                self.q_nibble = self.server_pub[0x16] & 0x0F
            else:
                self.q_variant = self.server_pub[0x17] % 12
                self.q_nibble = self.server_pub[0x03] & 0x0F
        plain = attestation_plaintext(
            proof, self.hwid, self.parts, self.s_byte, q_hex=q_hex
        )
        self.sock.sendall(seal_frame(self.keys.c2s, 0, DIR_C2S, plain))
        self.tx_counter = 1
        self.attestation_sent = True

    def send_plain(self, data: bytes) -> None:
        if self.keys is None:
            raise RuntimeError("handshake not done")
        with self._tx_lock:
            self.sock.sendall(seal_frame(self.keys.c2s, self.tx_counter, DIR_C2S, data))
            self.tx_counter += 1

    def answer_heartbeat(self, challenge: bytes) -> bytes:
        """Answer a 0x0C54 challenge and return the 52-byte plaintext packet sent."""
        answer = heartbeat_answer(
            self.attest_key,
            self.client_pub,
            self.server_pub,
            challenge,
            self.exe_hash,
            self.dll_hash,
            self.grf_hash,
        )
        self.send_plain(answer)
        return answer

    def answer_unitpos(self, question_id: int, unit_id: int, nonce: bytes,
                       elapsed_ms: int = 0) -> bytes:
        """Answer a 0x0C58 UnitPos question and return the 100-byte packet sent."""
        with self._tx_lock:
            self._unitpos_counter = getattr(self, "_unitpos_counter", 0) + 1
            counter = self._unitpos_counter
        answer = unitpos_answer(
            self.attest_key, self.client_pub, self.server_pub,
            question_id, unit_id, nonce,
            elapsed_ms=elapsed_ms, counter=counter,
        )
        self.send_plain(answer)
        return answer

    def answer_memcheck(self, seq: int, rva: int, size: int, nonce: bytes,
                        kind: int = 1, elapsed_ms: int = 0,
                        flags: int = 0x07) -> bytes:
        """Answer a 0x0C5A MemCheck question and return the 116-byte packet sent.

        The digest is SHA-256 of the **loaded** image at `rva`
        (kind=0: RoRe_Client.exe at its preferred `0x400000`; kind=1:
        rog_shield.dll **rebased** to `DLL_MODULE_BASE`, default `0x68B30000`,
        with base relocations applied).  The live Patch 86 client reports that
        rebased base and hashes the relocated image (verified 11/11 against the
        2026-12-02 capture), so a relay that wants to look like the VM must do
        the same.

        `flags` reports the renderer facts the official client had: d3d9 +
        ddraw + visible window (`0x07`).  It travels inside the HMAC'd body, so
        the server cannot verify it; keep it consistent anyway.
        """
        digest = b"\0" * 32
        module_base = None
        image_size = None
        # Builder (rog_shield!0x93EA0): status is 0 on success, 3 when the
        # read/hash failed, 2 when the module could not be resolved, 1 default.
        status = 1
        if self.build is not None:
            try:
                # kind 0 = the game exe, kind 1 = the shield module. Patch 57
                # validates both the status and the digest.
                img = self.build.exe if kind == 0 else self.build.dll
                ci = rore_build.client_image(img)
                base = ci.pe.image_base if kind == 0 else DLL_MODULE_BASE
                mapped = ci.image_at(base)
                if size <= 0 or rva < 0 or rva + size > len(mapped):
                    raise ValueError("rva/size outside the image")
                digest = hashlib.sha256(mapped[rva:rva + size]).digest()
                module_base = base
                image_size = ci.pe.size_image
                status = 0
            except Exception:  # noqa: BLE001 - fall back to zeros
                digest = b"\0" * 32
                status = 3
        answer = memcheck_answer(
            self.attest_key, self.client_pub, self.server_pub,
            seq, rva, size, nonce, digest, kind=kind, status=status,
            elapsed_ms=elapsed_ms, flags=flags, module_base=module_base,
            image_size=image_size,
        )
        self.send_plain(answer)
        return answer

    # --- 0x0C5B LiveProof ---------------------------------------------------
    def answer_liveproof(self, plain: bytes) -> Optional[bytes]:
        """Answer a 0x0C5B LiveProof question with a VM-built RSLP.

        Body: the VM is executed over the installed PE images (exe at
        `0x400000`, DLL rebased to `DLL_MODULE_BASE`), so `status`/`fault`/
        `steps` reproduce the real client; the transcript reflects the file
        images (the real client's runtime `.data` globals are not available).
        MAC: the on-wire derived key `K2 = HMAC(AttestKey,"RS-LP-K2"||c2s||s2c)`
        then `"RS-LP-2"`, i.e. a genuine session-bound tag, not a forgery.
        """
        if self.build is None or self.keys is None:
            raise RuntimeError("liveproof needs a build and established keys")
        if len(plain) < 0x1C or struct.unpack_from("<H", plain, 0)[0] != 0x0C5B:
            return None
        total = struct.unpack_from("<H", plain, 2)[0]
        count = struct.unpack_from("<H", plain, 0x18)[0]
        if total != len(plain) or total != 0x1C + count or not 1 <= count <= 0x200:
            return None
        slot = struct.unpack_from("<I", plain, 4)[0]
        hdr = plain[8:24]
        blob = plain[0x1C:0x1C + count]
        conn = self.client_pub + self.server_pub

        seed = VM.derive_seed(self.attest_key, conn, slot, hdr)
        memory = _liveproof_memory(self.build)
        clock = _FRAME_CLOCK
        frame = clock.frame()
        prev = clock.last if clock.last is not None else (frame - 1) & 0xFFFFFFFF
        t0 = time.monotonic()
        res = VM.run(blob, seed, slot, hdr, memory=memory,
                     host=(_tick_ms(), frame, RENDER_FLAGS))
        frame2 = clock.frame()
        clock.last = frame2
        elapsed = max(1, int((time.monotonic() - t0) * 1000))

        answer = rslp_build.build_rslp(
            self.attest_key, conn, slot, hdr, res,
            frame_now=frame2, frame_prev=prev, elapsed_ms=elapsed,
            c2s=self.keys.c2s, s2c=self.keys.s2c,
        )
        self.send_plain(answer)
        return answer

    def recv_frame(self) -> bytes:
        if self.keys is None:
            raise RuntimeError("handshake not done")
        hdr = recv_exact(self.sock, 4)
        total = struct.unpack(">I", hdr)[0]
        if total < 16 or total > 4 * 1024 * 1024:
            raise ValueError(f"invalid record frame length: {total}")
        body = recv_exact(self.sock, total)
        plain = open_frame(self.keys.s2c, self.rx_counter, DIR_S2C, hdr + body)
        self.rx_counter += 1
        return plain

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def _cli() -> int:
    ap = argparse.ArgumentParser(description="RoRe protocol self-test (offline)")
    ap.add_argument("--selftest", action="store_true", help="run the loopback test")
    args, rest = ap.parse_known_args()
    if args.selftest:
        import loopback_patch70

        return loopback_patch70.main(rest)
    ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(_cli())
