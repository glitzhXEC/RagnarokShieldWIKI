#!/usr/bin/env python3
"""Pure-Python reference for the RoRe / Rog Shield wire protocol.

This is the "own protocol" form: no rog_shield.dll is called. It implements the
handshake, the record layer, and the per-build attestation key/proof.

Verified offline against the real shield DLL on 2026-11-15:
  * verify() accepted a synthetic server hello built by this file;
  * seal() produced byte-identical frames;
  * unseal() accepted a frame built by this file.
See tools/handshake_vector.py and evidence/record-vector.txt.
"""
import hashlib
import hmac
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

LABEL_NOISE = b"rog_shield-noise-nk-v1"
LABEL_C2S = b"rog_shield c2s"
LABEL_S2C = b"rog_shield s2c"
DIR_C2S = 0
DIR_S2C = 1
ATTEST_SALT = b"RS-ATTEST-1"  # 11-byte value produced by the static tables
ATTEST_VERSION = 1            # u32 at proof-data offset 75


def dh(private: bytes, point: bytes) -> bytes:
    return x25519.X25519PrivateKey.from_private_bytes(private).exchange(
        x25519.X25519PublicKey.from_public_bytes(point)
    )


def pub(private: bytes) -> bytes:
    return x25519.X25519PrivateKey.from_private_bytes(private).public_key().public_bytes_raw()


def hkdf_expand(prk: bytes, info: bytes, length: int = 32) -> bytes:
    """HKDF-Expand (RFC 5869), first block."""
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


def derive_keys(client_priv: bytes, client_key_point: bytes, server_pub: bytes) -> Keys:
    shared1 = dh(client_priv, client_key_point)
    shared2 = dh(client_priv, server_pub)
    noise = hmac.new(LABEL_NOISE, shared1 + shared2, hashlib.sha256).digest()
    return Keys(
        c2s=hkdf_expand(noise, LABEL_C2S),
        s2c=hkdf_expand(noise, LABEL_S2C),
        shared1=shared1,
        shared2=shared2,
        noise=noise,
    )


def server_hello_tag(s2c: bytes) -> bytes:
    """Tag over empty ciphertext, zero nonce, 9-byte AD 01 00...00."""
    return ChaCha20Poly1305(s2c).encrypt(b"\0" * 12, b"", b"\x01" + b"\0" * 8)


def nonce(counter: int) -> bytes:
    return b"\0" * 4 + struct.pack(">Q", counter)


def aad(counter: int, direction: int) -> bytes:
    return bytes([direction]) + struct.pack(">Q", counter)


def seal_frame(key: bytes, counter: int, direction: int, plaintext: bytes) -> bytes:
    """be32(len+16) || ciphertext || tag (standard RFC 8439 ChaCha20-Poly1305)."""
    ct_tag = ChaCha20Poly1305(key).encrypt(nonce(counter), plaintext, aad(counter, direction))
    return struct.pack(">I", len(plaintext) + 16) + ct_tag


def open_frame(key: bytes, counter: int, direction: int, frame: bytes) -> bytes:
    total = struct.unpack(">I", frame[:4])[0]
    if len(frame) != total + 4 or total < 16:
        raise ValueError("bad frame length")
    ct = frame[4:4 + total - 16]
    tag = frame[4 + total - 16:4 + total]
    return ChaCha20Poly1305(key).decrypt(nonce(counter), ct + tag, aad(counter, direction))


def _rva_reader(data: bytes, pe):
    def rva(r, n):
        for s in pe.sections:
            if s.VirtualAddress <= r < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
                o = s.PointerToRawData + (r - s.VirtualAddress)
                return data[o:o + n]
        raise ValueError(hex(r))
    return rva


def _attest_tables(data: bytes, pe):
    """Locate table_a / table_b / table_idx / sbox by the AttestKey loop code.

    The loop is stable across builds:
        movzx ecx, byte ptr [edx + idx]   ; 0f b6 8a <idx>
        cmp   ecx, 0x60                   ; 83 f9 60
        mov   cl,  byte ptr [ecx + sbox]  ; 8a 89 <sbox>
        xor   cl,  byte ptr [edx + b]     ; 32 8a <b>
        mov   al,  byte ptr [edx + a]     ; 8a 82 <a>
    """
    import struct
    base = pe.OPTIONAL_HEADER.ImageBase
    for i in range(len(data) - 24):
        if data[i:i + 3] != b"\x0f\xb6\x8a" or data[i + 7:i + 10] != b"\x83\xf9\x60":
            continue
        idx_rva = struct.unpack_from("<I", data, i + 3)[0] - base
        win = data[i + 10:i + 10 + 40]
        sbox = b = a = None
        j = 0
        while j < len(win) - 6:
            if win[j:j + 2] == b"\x8a\x89":
                sbox = struct.unpack_from("<I", win, j + 2)[0] - base
            elif win[j:j + 2] == b"\x32\x8a":
                b = struct.unpack_from("<I", win, j + 2)[0] - base
            elif win[j:j + 2] == b"\x8a\x82":
                a = struct.unpack_from("<I", win, j + 2)[0] - base
            j += 1
        if sbox is None or a is None or b is None:
            continue
        rva = _rva_reader(data, pe)
        idx = rva(idx_rva, 32)
        if any(x >= 0x60 for x in idx):
            continue
        return rva(a, 32), rva(b, 32), idx, rva(sbox, 0x60), (a, b, idx_rva, sbox)
    raise ValueError("AttestKey tables not found")


def _attest_flag(data: bytes, pe) -> tuple[int, int]:
    """Find the AttestKey mode byte.

    New builds:  mov bl, byte ptr [flag] ; test bl, bl    (8a 1d .. 84 db)
    Old builds:  cmp byte ptr [flag], 0 ; xorps xmm0,xmm0 (80 3d .. 00 0f 57 c0)
    """
    import struct
    base = pe.OPTIONAL_HEADER.ImageBase
    rva = _rva_reader(data, pe)
    for i in range(len(data) - 12):
        if data[i:i + 2] == b"\x8a\x1d" and data[i + 6:i + 8] == b"\x84\xdb":
            flag_rva = struct.unpack_from("<I", data, i + 2)[0] - base
        elif (data[i:i + 2] == b"\x80\x3d" and data[i + 6:i + 8] == b"\x00\x0f"
              and data[i + 8:i + 10] == b"\x57\xc0"):
            flag_rva = struct.unpack_from("<I", data, i + 2)[0] - base
        else:
            continue
        mode = rva(flag_rva, 1)[0]
        if mode <= 2:
            return flag_rva, mode
    raise ValueError("AttestKey mode byte not found")


def _code_bound_section(data: bytes, pe):
    """Section whose raw bytes feed the code-bound AttestKey term."""
    rva = _rva_reader(data, pe)
    rdata = next((s for s in pe.sections
                  if s.Name.rstrip(b"\0") == b".rdata"), None)
    if rdata is None:
        raise ValueError("no .rdata")
    blob = rva(rdata.VirtualAddress, rdata.Misc_VirtualSize)
    for s in pe.sections:
        name = s.Name.rstrip(b"\0")
        if not name or name == b".text":
            continue
        if not (s.Characteristics & 0x20000000):  # IMAGE_SCN_MEM_EXECUTE
            continue
        if s.Name in blob:  # the 8-byte zero-padded name is stored in .rdata
            return s
    raise ValueError("code-bound section not found")


def code_bound_hash(path: str) -> bytes:
    """SHA-256 of the code-bound section with its HIGHLOW relocations zeroed."""
    import hashlib
    import struct

    import pefile
    pe = pefile.PE(path)
    data = open(path, "rb").read()
    sec = _code_bound_section(data, pe)
    size = min(sec.Misc_VirtualSize, sec.SizeOfRawData)
    buf = bytearray(data[sec.PointerToRawData:sec.PointerToRawData + size])
    start, end = sec.VirtualAddress, sec.VirtualAddress + size

    rel = pe.OPTIONAL_HEADER.DATA_DIRECTORY[5]
    if rel.VirtualAddress and rel.Size:
        rva = _rva_reader(data, pe)
        blob = rva(rel.VirtualAddress, rel.Size)
        off = 0
        while off + 8 <= len(blob):
            page, bsize = struct.unpack_from("<II", blob, off)
            if bsize < 8:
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


def attest_key_from_dll(path: str) -> bytes:
    """Per-build AttestKey, including the code-bound XOR term when enabled.

    Build 9e480bbd (mode 1): key = a ^ b ^ sbox[idx]
    Build f492a0d4 (mode 2): key = a ^ b ^ sbox[idx] ^ sha256(normalized section)
    """
    from pefile import PE

    pe = PE(path)
    data = open(path, "rb").read()
    a, b, idx, sbox, _addrs = _attest_tables(data, pe)
    key = bytes(a[i] ^ b[i] ^ sbox[idx[i]] for i in range(32))
    flag_rva, mode = _attest_flag(data, pe)
    if mode == 2:
        code = code_bound_hash(path)
        key = bytes(x ^ y for x, y in zip(key, code))
    elif mode not in (0, 1):
        raise ValueError(f"unknown AttestKey mode {mode} at rva 0x{flag_rva:X}")
    return key


def attest_proof(
    attest_key: bytes,
    client_pub: bytes,
    server_pub: bytes,
    exe_hash: bytes,
    dll_hash: bytes,
    grf_hash: bytes,
    version: int = ATTEST_VERSION,
) -> bytes:
    """HMAC-SHA256(AttestKey, 175-byte proof block)."""
    data = (
        ATTEST_SALT
        + client_pub
        + server_pub
        + struct.pack("<I", version)
        + exe_hash
        + dll_hash
        + grf_hash
    )
    assert len(data) == 175, len(data)
    return hmac.new(attest_key, data, hashlib.sha256).digest()


def self_test() -> None:
    client_priv = bytes(range(0x40, 0x60))
    client_key = bytes.fromhex(
        "8932edac188375553146a10690b0f5f40151341efd62647cafad74f1035fb008"
    )
    server_priv = bytes(range(0x80, 0xa0))
    server_pub = pub(server_priv)
    k = derive_keys(client_priv, client_key, server_pub)
    assert k.c2s.hex() == "e113f4ac8c026a8dfb20c6847b0b0c4bfcf805ee8072f3aaa064d4de63cca703"
    assert k.s2c.hex() == "0203587a5bef4691ef69aa5e85d8d0d2184383f50d341cbc9e6a11483691c7d5"
    tag = server_hello_tag(k.s2c)
    assert tag.hex() == "9d79d30fb07ffa690c9cf9afc50ee94a"
    wire = seal_frame(k.c2s, 0, DIR_C2S, b"RECASE-HANDSHAKE-RECORD-VECTOR")
    assert wire.hex() == (
        "0000002e861b2f6d6f11ebe8e0df54236172a816aa1c57c5856510a6d13230349f"
        "64eab599ef8332744449714a0cfaa86275"
    )
    assert open_frame(k.c2s, 0, DIR_C2S, wire) == b"RECASE-HANDSHAKE-RECORD-VECTOR"
    print("PASS: keys, server tag, seal frame, open frame")
    print("c2s =", k.c2s.hex())
    print("s2c =", k.s2c.hex())
    print("wire=", wire.hex())


if __name__ == "__main__":
    self_test()
