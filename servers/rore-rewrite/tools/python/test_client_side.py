#!/usr/bin/env python3
"""Offline checks for rore_client_side.py (no network, no client, no login)."""
from __future__ import annotations

import os
import struct
import time
from pathlib import Path

import liveproof_vm as VM
import rslp_build
import rore_client_side as C

ATTEST = bytes.fromhex("2a41b6fea1c26435d7cc62b2b2c8921ff7690d91105348b992f3cbefa5ab4ad2")
CP = bytes(range(0x00, 0x20))
SP = bytes(range(0x20, 0x40))
SLOT = 0x12345678
HDR = bytes.fromhex("00112233445566778899aabbccddeeff")
# Synthetic identities for this offline test only -- NOT a live account.
TEST_AID = 0x11223344
TEST_GID = 0x55667788
TEST_AUTH = "0011223344556677"


def build_request() -> bytes:
    seed = VM.derive_seed(ATTEST, CP + SP, SLOT, HDR)
    ops = [
        VM.OP_LDI, 0, 0x44, 0x33, 0x22, 0x11,
        VM.OP_HASHREG, 0,
        VM.OP_HOST, 1, 1,
        VM.OP_HASHREG, 0,
        VM.OP_SETOUT, 0, 0,
        VM.OP_HALT,
    ]
    blob = VM.encode_blob(VM.assemble(ops, seed), seed)
    return struct.pack("<HH", 0x0C5B, 0x1C + len(blob)) + \
        struct.pack("<I", SLOT) + HDR + struct.pack("<HH", len(blob), 0) + blob


def test_liveproof() -> None:
    req = build_request()
    resp = C.LiveProofResponder()
    out = resp.answer(req, ATTEST, CP, SP)
    assert out is not None, "responder returned None"
    ans = out.answer
    assert len(ans) == 116 and ans[:4] == b"RSLP"
    mac = rslp_build.build_rslp(ATTEST, CP + SP, SLOT, HDR,
                                VM.run(req[0x1C:], VM.derive_seed(ATTEST, CP + SP, SLOT, HDR),
                                       SLOT, HDR,
                                       host=(0, 0, resp.render_flags)),
                                frame_now=0, frame_prev=0, elapsed_ms=1)[84:]
    # The responder's own MAC must be self-consistent.
    import hashlib, hmac
    want = hmac.new(ATTEST, b"RS-LP-1" + CP + SP + ans[:84], hashlib.sha256).digest()
    assert want == ans[84:], "RSLP HMAC mismatch"
    assert out.status == 0, f"VM status {out.status}"
    print(f"liveproof OK len={len(ans)} status={out.status} steps={out.steps} delta={out.frame_delta}")


def test_http_body() -> None:
    body = C._multipart([("AID", str(TEST_AID)), ("GID", str(TEST_GID)),
                         ("AuthToken", TEST_AUTH), ("WorldName", "RoRe Server")],
                        "------------------------0123456789abcdef")
    assert b'name="AID"' in body and str(TEST_AID).encode() in body
    assert b'name="GID"' in body and str(TEST_GID).encode() in body
    assert b'name="AuthToken"' in body and TEST_AUTH.encode() in body
    assert body.endswith(b"--\r\n")
    print(f"http multipart OK len={len(body)}")


class FakeHttp:
    def __init__(self):
        self.calls = []

    def userconfig(self, aid):
        self.calls.append(("user", aid))
        return 200, b"{}"

    def charconfig(self, aid, gid, auth):
        self.calls.append(("char", aid, gid, auth.hex() if isinstance(auth, bytes) else auth))
        return 200, b"{}"


def test_session_meta() -> None:
    fake = FakeHttp()
    meta = C.SessionMeta(fake)
    p = bytearray(224)
    struct.pack_into("<H", p, 0, 0x0AC4)
    struct.pack_into("<I", p, 4, 0x11111111)
    struct.pack_into("<I", p, 8, TEST_AID)
    struct.pack_into("<I", p, 12, 0x22222222)
    meta.observe_server(1, bytes(p))
    c = bytearray(202)
    struct.pack_into("<H", c, 0, 0x006B)
    struct.pack_into("<I", c, 4, TEST_GID)
    meta.observe_server(1, bytes(c))
    time.sleep(0.1)
    sel = struct.pack("<HB", 0x0066, 0)
    meta.observe_client(1, sel)
    time.sleep(0.1)
    assert ("user", TEST_AID) in fake.calls, fake.calls
    assert any(x[0] == "char" and x[2] == TEST_GID and x[3] == "1111111122222222"
               for x in fake.calls), fake.calls
    print("session meta OK", fake.calls)


def test_pe_memory() -> None:
    import _paths
    try:
        gd = _paths.game_dir(os.environ.get("RORE_GAME_DIR"))
    except FileNotFoundError:
        print("PE memory SKIP (game folder absent)")
        return
    if not (gd / "RoRe_Client.exe").is_file():
        print("PE memory SKIP (game folder absent)")
        return
    r = C.LiveProofResponder(gd)
    assert r.modules, "no PE modules loaded"
    # Preferred image base is readable and non-zero.
    m = r.modules[0]
    assert r.memory.read(m.image_base, 2) == m.image[:2]
    print(f"PE memory OK modules={[(x.path.name, hex(x.image_base), len(x.image)) for x in r.modules]}")


if __name__ == "__main__":
    test_liveproof()
    test_http_body()
    test_session_meta()
    test_pe_memory()
    print("ALL OFFLINE CHECKS PASS")
