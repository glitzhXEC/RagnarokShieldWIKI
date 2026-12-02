#!/usr/bin/env python3
"""rog_runtime_keys.py -- recover a live rog_shield c2s/s2c key pair from guest RAM.

Why this exists
    After `verify()` the session slot no longer holds the ephemeral private scalar
    (`+0x08`) or the compiled `client_key` (`+0x28`): both are zeroed.  The record
    keys at `+0x88`/`+0xA8` are stored XOR-masked with a per-slot 64-byte
    BCryptGenRandom block that rotates about once per second, so a single dump
    yields `stored_key`, not the real key.

    The mask buffer is VirtualAlloc(0, 0x3000), so its base is page aligned and
    slot `i` uses `base + i*0x40`.  We therefore try every page-aligned 64-byte
    block as a candidate mask and accept the one that satisfies a cryptographic
    oracle: the empty-plaintext Poly1305 tag the server sent in its hello
    (01-architecture-and-protocol.md section 2.4).  A 16-byte match is 2^-128.

Inputs
    --vmem  guest RAM image (VMware .vmem while the VM is suspended)
    --pub   32-byte client hello public key (hex)
    --tag   16-byte server hello tag (hex, reply[32:48])

Output
    mask, true c2s, true s2c.  Nothing is written to the image.

Example
    python rog_runtime_keys.py --vmem D:\\vm\\guest.vmem ^
        --pub 0177a004...6c156 --tag f5290406...3e62c

Only standard library plus `cryptography` (ChaCha20-Poly1305).
"""
import argparse
import mmap
import struct
import sys

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

ZERO12 = b"\0" * 12
AAD0 = b"\x01" + b"\0" * 8
SLOT_PUB_OFF = 0x48      # client_pub
SLOT_CPUB_OFF = 0x88     # stored c2s
SLOT_SPUB_OFF = 0xA8     # stored s2c
SLOT_STATE_OFF = 0x04    # 2 = established
MASK_BLOCK = 0x40


def find_all(mm, size, needle, limit=16):
    hits = []
    off = 0
    chunk = 256 * 1024 * 1024
    tail = b""
    while off < size and len(hits) < limit:
        buf = mm[off:off + chunk]
        if not buf:
            break
        data = tail + buf
        base = off - len(tail)
        i = data.find(needle)
        while i >= 0 and len(hits) < limit:
            hits.append(base + i)
            i = data.find(needle, i + 1)
        tail = data[-(len(needle) - 1):]
        off += len(buf)
    return hits


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--vmem", required=True)
    ap.add_argument("--pub", required=True, help="client hello public key (64 hex)")
    ap.add_argument("--tag", required=True, help="server hello tag (32 hex)")
    ap.add_argument("--slot-index", type=int, default=0, help="mask block index (default 0)")
    ap.add_argument("--align", type=lambda s: int(s, 0), default=0x1000, help="candidate mask alignment")
    args = ap.parse_args()

    pub = bytes.fromhex(args.pub)
    tag = bytes.fromhex(args.tag)

    f = open(args.vmem, "rb")
    f.seek(0, 2)
    size = f.tell()
    mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)

    hits = find_all(mm, size, pub)
    print("client_pub hits: %s" % ", ".join("0x%X" % h for h in hits))
    slot = None
    for h in hits:
        cand = h - SLOT_PUB_OFF
        if cand < 0:
            continue
        if struct.unpack_from("<I", mm, cand + SLOT_STATE_OFF)[0] == 2:
            slot = cand
            break
    if slot is None:
        print("no established slot (state == 2) at client_pub - 0x48")
        return 2

    stored_c2s = bytes(mm[slot + SLOT_CPUB_OFF:slot + SLOT_CPUB_OFF + 32])
    stored_s2c = bytes(mm[slot + SLOT_SPUB_OFF:slot + SLOT_SPUB_OFF + 32])
    print("slot 0x%X  stored c2s=%s" % (slot, stored_c2s.hex()))
    print("            stored s2c=%s" % stored_s2c.hex())

    step = MASK_BLOCK
    off = args.slot_index * MASK_BLOCK
    mask = None
    for pa in range(0, size - 65, args.align):
        cand = mm[pa + off + 0x20:pa + off + 0x40]
        if len(cand) != 32:
            continue
        key = bytes(a ^ b for a, b in zip(stored_s2c, cand))
        try:
            if ChaCha20Poly1305(key).encrypt(ZERO12, b"", AAD0)[-16:] == tag:
                mask = bytes(mm[pa + off:pa + off + MASK_BLOCK])
                break
        except Exception:
            pass
    if mask is None:
        print("no mask matched the server tag (try --slot-index 1..191 or --align 0x40)")
        return 4

    c2s = bytes(a ^ b for a, b in zip(stored_c2s, mask[:32]))
    s2c = bytes(a ^ b for a, b in zip(stored_s2c, mask[32:64]))
    print("\n*** mask  = %s" % mask.hex())
    print("*** c2s   = %s" % c2s.hex())
    print("*** s2c   = %s" % s2c.hex())
    print("\nverify c2s by opening frame 0 (counter 0, direction 0); the plaintext must be")
    print("the ASCII attestation string <hwid>|1|<proof>|1|p=...")
    mm.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
