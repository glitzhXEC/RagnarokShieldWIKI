#!/usr/bin/env python3
"""RoRe / Rog Shield client protocol — pure Python, no rog_shield.dll.

This is the first concrete step toward a no-shield XKore 0 helper:

  * X25519 handshake + server-tag verification
  * HKDF-Expand key schedule
  * ChaCha20-Poly1305 record layer with counters/direction AAD
  * attestation proof (AttestKey + 175-byte block)

It does not implement OpenKore packet parsing or the three-listener proxy yet;
those are separate layers. `loopback_test.py` proves the protocol offline.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import os
import socket
import struct
import sys
from dataclasses import dataclass
from typing import Optional

from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

# --- constants from the RoRe case (patch build 9e480bbd) -------------------
DEFAULT_CLIENT_KEY = bytes.fromhex(
    "8932edac188375553146a10690b0f5f40151341efd62647cafad74f1035fb008"
)
DEFAULT_ATTEST_KEY = bytes.fromhex(
    "c9778dfc7f97321fb1e7c8e19817f332dc747c4d131d9c73e3ca88911a717317"
)
DEFAULT_EXE_HASH = bytes.fromhex(
    "c867872634ca3401cefed53531d515d264b8df166e1d6d594e527c62d913d730"
)
DEFAULT_DLL_HASH = bytes.fromhex(
    "498387f5689835f6572d3b65f95812cab4bb34085cc280dae51270e92d6e435c"
)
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
# Patch 70: first client hello is 48 bytes = client_pub(32) + token(16).
HELLO_LABEL = b"RSHS2"
HELLO_HMAC_KEY = bytes.fromhex("865830d1385d27e87d516492bca9dd9c")
LABEL_NOISE = b"rog_shield-noise-nk-v1"
LABEL_C2S = b"rog_shield c2s"
LABEL_S2C = b"rog_shield s2c"
DIR_C2S = 0
DIR_S2C = 1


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


def hello_token(client_priv: bytes, client_pub: bytes, client_key: bytes) -> bytes:
    """Patch-70 16-byte hello token: HMAC(A, "RSHS2"||client_pub||shared1)[:16]."""
    shared1 = dh(client_priv, client_key)
    return hmac.new(HELLO_HMAC_KEY, HELLO_LABEL + client_pub + shared1,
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
) -> bytes:
    text = (
        f"{hwid}|1|{proof.hex()}|1|p={parts}|s={s_byte}"
        "|id=1|up=1|conn=1|mc=1|relic=1|lockdeal=1"
    )
    return text.encode("ascii")


def recv_exact(sock: socket.socket, n: int) -> bytes:
    out = b""
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            raise EOFError(f"connection closed after {len(out)}/{n} bytes")
        out += chunk
    return out


class RoreClient:
    """Client side of the Rog Shield protocol. No DLL calls."""

    def __init__(
        self,
        sock: socket.socket,
        *,
        client_key: bytes = DEFAULT_CLIENT_KEY,
        attest_key: bytes = DEFAULT_ATTEST_KEY,
        exe_hash: bytes = DEFAULT_EXE_HASH,
        dll_hash: bytes = DEFAULT_DLL_HASH,
        grf_hash: bytes = DEFAULT_GRF_HASH,
        hwid: str = DEFAULT_HWID,
        parts: str = DEFAULT_PARTS,
        s_byte: str = DEFAULT_S,
        client_priv: Optional[bytes] = None,
        hello48: bool = False,
    ) -> None:
        self.sock = sock
        self.client_key = client_key
        self.attest_key = attest_key
        self.exe_hash = exe_hash
        self.dll_hash = dll_hash
        self.grf_hash = grf_hash
        self.hwid = hwid
        self.parts = parts
        self.s_byte = s_byte
        self.client_priv = client_priv or os.urandom(32)
        self.hello48 = hello48
        self.client_pub = b""
        self.server_pub = b""
        self.keys: Optional[Keys] = None
        self.tx_counter = 0
        self.rx_counter = 1
        self.attestation_sent = False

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
            hello += hello_token(self.client_priv, self.client_pub, self.client_key)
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
        plain = attestation_plaintext(proof, self.hwid, self.parts, self.s_byte)
        self.sock.sendall(seal_frame(self.keys.c2s, 0, DIR_C2S, plain))
        self.tx_counter = 1
        self.attestation_sent = True

    def send_plain(self, data: bytes) -> None:
        if self.keys is None:
            raise RuntimeError("handshake not done")
        self.sock.sendall(seal_frame(self.keys.c2s, self.tx_counter, DIR_C2S, data))
        self.tx_counter += 1

    def recv_frame(self) -> bytes:
        if self.keys is None:
            raise RuntimeError("handshake not done")
        hdr = recv_exact(self.sock, 4)
        total = struct.unpack(">I", hdr)[0]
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
    args = ap.parse_args()
    if args.selftest:
        import loopback_test

        return loopback_test.main()
    ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(_cli())
