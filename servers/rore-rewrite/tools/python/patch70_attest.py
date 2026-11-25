#!/usr/bin/env python3
"""Patch-70 attestation frame (offline model).

Builds the frame the patch-70 client sends:

    <hwid>|1|<proof>|1|p=<parts>|s=<s>|q=<32 hex>|sv=1|lp=1|id=1|up=1|conn=1|mc=1
    [|relic=1] [|lockdeal=1] [|pramool=1]

`q` = 16-byte quote from patch70_q.q_variant(); B is read from the official
RoRe_Client.exe main module, not from this Python process.

No network code in this file; loopback_patch70.py drives it against a local
fake server.
"""
from __future__ import annotations

from pathlib import Path

import rore_proto as R
import patch70_q as Q

P70_CLIENT_KEY = bytes.fromhex(
    "8932edac188375553146a10690b0f5f40151341efd62647cafad74f1035fb008"
)
P70_ATTEST_KEY = bytes.fromhex(
    "1b0a15db9ff228912d4a8164b3f6eddcdcfe09adc8e142c860618eb10baef33e"
)
P70_EXE_HASH = bytes.fromhex(
    "c867872634ca3401cefed53531d515d264b8df166e1d6d594e527c62d913d730"
)
P70_DLL_HASH = bytes.fromhex(
    "23cb125fa48f0c4fe176c1f9c03d79e4e60e629781fa0c10d35262cdb8a9fa0a"
)
P70_GRF_HASH = bytes.fromhex(
    "741f84fbd81a10508cf862afd2ead7aef593e8518d0264f29d7c0134531608a2"
)


def q_quote(server_pub: bytes, client_pub: bytes, host_exe: Path) -> tuple[str, int, int]:
    """Return (q_hex, variant, nibble) using the official client exe as B."""
    if len(server_pub) != 32 or len(client_pub) != 32:
        raise ValueError("public keys must be 32 bytes")
    host = Path(host_exe).read_bytes()
    nibble = server_pub[3] & 0x0F
    variant = server_pub[0x17] % 12
    b = Q.b_value(host, nibble)
    q = Q.q_variant(variant, server_pub, client_pub, b)
    return q.hex(), variant, nibble


def attestation_plaintext_p70(
    proof: bytes,
    q_hex: str,
    *,
    hwid: str,
    parts: str,
    s_byte: str,
    relic: bool = True,
    lockdeal: bool = True,
    # All three default to 1 in .rdata: 0x10131CCC, 0x101295E4, 0x101318C8.
    pramool: bool = True,
) -> bytes:
    text = (
        f"{hwid}|1|{proof.hex()}|1|p={parts}|s={s_byte}"
        f"|q={q_hex}|sv=1|lp=1|id=1|up=1|conn=1|mc=1"
    )
    if relic:
        text += "|relic=1"
    if lockdeal:
        text += "|lockdeal=1"
    if pramool:
        text += "|pramool=1"
    return text.encode("ascii")


def parse_p70_plaintext(plain: bytes) -> dict:
    text = plain.decode("ascii", "replace")
    fields = text.split("|")
    out = {"text": text, "fields": fields}
    for f in fields:
        if "=" in f:
            k, v = f.split("=", 1)
            out[k] = v
    out["proof"] = fields[2] if len(fields) > 2 else ""
    out["hwid"] = fields[0] if fields else ""
    return out


class P70Client(R.RoreClient):
    """RoreClient with the patch-70 attestation frame and q quote."""

    def __init__(self, *args, host_exe: Path, q_override: str | None = None,
                 **kwargs):
        kwargs.setdefault("client_key", P70_CLIENT_KEY)
        kwargs.setdefault("attest_key", P70_ATTEST_KEY)
        kwargs.setdefault("exe_hash", P70_EXE_HASH)
        kwargs.setdefault("dll_hash", P70_DLL_HASH)
        kwargs.setdefault("grf_hash", P70_GRF_HASH)
        kwargs.setdefault("hello48", True)
        super().__init__(*args, **kwargs)
        self.host_exe = Path(host_exe)
        self.q_override = q_override
        self.q_variant = None
        self.q_nibble = None

    def send_attestation(self) -> None:
        if self.keys is None:
            raise RuntimeError("handshake not done")
        proof = R.attest_proof(
            self.attest_key,
            self.client_pub,
            self.server_pub,
            self.exe_hash,
            self.dll_hash,
            self.grf_hash,
        )
        if self.q_override is None:
            q_hex, variant, nibble = q_quote(self.server_pub, self.client_pub,
                                              self.host_exe)
        else:
            q_hex, variant, nibble = self.q_override, -1, -1
        self.q_variant = variant
        self.q_nibble = nibble
        plain = attestation_plaintext_p70(
            proof, q_hex, hwid=self.hwid, parts=self.parts, s_byte=self.s_byte
        )
        self.sock.sendall(R.seal_frame(self.keys.c2s, 0, R.DIR_C2S, plain))
        self.tx_counter = 1
        self.attestation_sent = True
