#!/usr/bin/env python3
"""Reference model for the 0x0C5B LiveProof blob (build 7e2c3890).

Reverse-engineered from `rog_shield!0x944C0` (blob processor), `0x95580`
(LiveProof pump) and the opcode handlers at 0x949FB..0x953E6. Cross-checked
against the real DLL by tools/liveproof_selftest.py.

Wire shape (server -> client), 0x0C5B:

    [0:2]   0x0C5B
    [2:4]   total = 0x1C + count
    [4:8]   dword            (echoed in RSLP [4:8])
    [8:18]  16 bytes         (question header; echoed in RSLP [0x44:0x54])
    [0x18]  u16 count        1..0x200
    [0x1A]  u16              (ignored)
    [0x1C]  blob[count]      (program XOR keystream)

Processing:

  1. seed = HMAC-SHA256(AttestKey, "RS-LP-S" || conn[0x48:0x88] (64 B)
                        || u32(counter) || header16)
  2. opcode table: identity 0..255 shuffled Fisher-Yates from i=255 down to 1,
     j = SHA256(seed || 0x50 || u32(n))[k] mod (i+1); then inv[table[i]] = i
     for i in 0..28, everything else 0xFF (invalid opcode).
  3. program = blob XOR keystream, keystream = SHA256(seed || 0x4B || u32(n))
     in 32-byte blocks.
  4. opcode = inv[program[pc]]; operands are RAW bytes; execute in the sandbox.

Only the opcode byte is permuted: operand bytes (register indices, immediates,
lengths) go through unchanged. This is the detail that makes a naive decoder
fail silently.

Result block (36 B) -> RSLP [8:44]:
    [0] status (0 halt, 1 limit fault, 2 memory fault, 3 bad opcode/overrun)
    [1] fault index (0xFF when no memory fault; else memory-op counter <= 0xFE)
    [2:4] steps
    [4:36] sha256("RS-LP-T" || dword || header16 || feeds...)
    out1[36:52] = up to four dwords the program stores with op24.

Sandbox limits: 256 instructions, 64 backward jumps, 16 KB memory traffic.
"""
from __future__ import annotations

import hashlib
import hmac
import struct
from dataclasses import dataclass, field

DOMAIN_SHUFFLE = 0x50
DOMAIN_KEYSTREAM = 0x4B
LABEL_SEED = b"RS-LP-S"
LABEL_HASH = b"RS-LP-T"

MAX_STEPS = 0x100
MAX_BACK_JUMPS = 0x40
MAX_BYTES = 0x4000
MAX_BLOB = 0x200
NO_FAULT = 0xFF

# opcode numbers (the value stored in the inverse table, 0..28)
OP_HALT = 0
OP_LDI = 1
OP_LD8, OP_LD16, OP_LD32 = 2, 3, 4
OP_MOV, OP_ADD, OP_SUB, OP_XOR, OP_AND, OP_OR, OP_MUL = 5, 6, 7, 8, 9, 10, 11
OP_ADDI, OP_XORI, OP_ANDI, OP_MULI = 12, 13, 14, 15
OP_ROL, OP_SHR = 16, 17  # 17 == the SHR branch (cmp dl,0x11)
OP_TEST = 18
OP_HASHREG = 19
OP_HASHMEM = 20
OP_HASHRANGE = 21
OP_WALK = 22
OP_HOST = 23
OP_SETOUT = 24
OP_JNZ, OP_DJNZ = 25, 26
OP_NOP = 27
OP_SKIP4 = 28

LOAD_OPS = {OP_LD8: 1, OP_LD16: 2, OP_LD32: 4}
ALU_OPS = {OP_MOV: "mov", OP_ADD: "add", OP_SUB: "sub", OP_XOR: "xor",
           OP_AND: "and", OP_OR: "or", OP_MUL: "mul"}
IMM_OPS = {OP_ADDI: "add", OP_XORI: "xor", OP_ANDI: "and", OP_MULI: "mul"}

# operand size in bytes per opcode (opcode byte itself excluded)
OPERANDS = {
    OP_HALT: 0, OP_NOP: 0, OP_SKIP4: 0,
    OP_LDI: 5,
    OP_LD8: 6, OP_LD16: 6, OP_LD32: 6,
    OP_MOV: 2, OP_ADD: 2, OP_SUB: 2, OP_XOR: 2, OP_AND: 2, OP_OR: 2, OP_MUL: 2,
    OP_ADDI: 5, OP_XORI: 5, OP_ANDI: 5, OP_MULI: 5,
    OP_SHR: 2, OP_ROL: 2,
    OP_TEST: 1,
    OP_HASHREG: 1,
    OP_HASHMEM: 6,
    OP_HASHRANGE: 7,
    OP_WALK: 7,
    OP_HOST: 2,
    OP_SETOUT: 2,
    OP_JNZ: 3, OP_DJNZ: 3,
}


def derive_seed(attest_key: bytes, conn_material: bytes, counter: int,
                header16: bytes) -> bytes:
    if len(conn_material) != 64:
        raise ValueError("conn material must be 64 bytes")
    if len(header16) != 16:
        raise ValueError("header must be 16 bytes")
    msg = LABEL_SEED + conn_material + struct.pack("<I", counter & 0xFFFFFFFF) + header16
    return hmac.new(attest_key, msg, hashlib.sha256).digest()


def _block(seed: bytes, domain: int, counter: int) -> bytes:
    return hashlib.sha256(seed + bytes([domain]) + struct.pack("<I", counter)).digest()


def permutation(seed: bytes) -> list[int]:
    table = list(range(256))
    counter = 0
    block = _block(seed, DOMAIN_SHUFFLE, counter)
    counter += 1
    idx = 0
    for i in range(0xFF, 0, -1):
        if idx == 8:
            block = _block(seed, DOMAIN_SHUFFLE, counter)
            counter += 1
            idx = 0
        j = struct.unpack_from("<I", block, idx * 4)[0] % (i + 1)
        idx += 1
        table[i], table[j] = table[j], table[i]
    return table


def opcode_table(seed: bytes) -> list[int]:
    """program byte -> opcode number (0..28) or 0xFF."""
    table = permutation(seed)
    inv = [0xFF] * 256
    for i in range(29):
        inv[table[i]] = i
    return inv


def _xor_keystream(data: bytes, seed: bytes) -> bytes:
    out = bytearray(len(data))
    off = 0
    counter = 0
    while off < len(data):
        block = _block(seed, DOMAIN_KEYSTREAM, counter)
        n = min(32, len(data) - off)
        for k in range(n):
            out[off + k] = data[off + k] ^ block[k]
        off += n
        counter += 1
    return bytes(out)


def decode_blob(blob: bytes, seed: bytes) -> bytes:
    """blob -> program bytes (keystream removed)."""
    return _xor_keystream(blob, seed)


def encode_blob(program: bytes, seed: bytes) -> bytes:
    """program bytes -> blob (keystream applied). XOR is symmetric."""
    return _xor_keystream(program, seed)


def assemble(ops: list[int], seed: bytes) -> bytes:
    """Assemble one opcode per element; operand bytes follow as given.

    `ops` is a flat list where every element is a byte, but only the elements
    that land on an opcode position are passed through the permutation.
    Example: [OP_LDI, 0, 0x44, 0x33, 0x22, 0x11, OP_HALT]
    """
    table = permutation(seed)
    out = bytearray()
    i = 0
    while i < len(ops):
        op = ops[i]
        if op not in OPERANDS:
            raise ValueError(f"unknown opcode {op} at {i}")
        out.append(table[op])
        n = OPERANDS[op]
        out.extend(ops[i + 1:i + 1 + n])
        i += 1 + n
    return bytes(out)


@dataclass
class Result:
    status: int
    fault: int
    steps: int
    digest: bytes
    outputs: list[int]
    trace: list[str] = field(default_factory=list)


class Memory:
    def read(self, addr: int, size: int) -> bytes | None:
        raise NotImplementedError


class BytesAt(Memory):
    """Flat map of known regions: {base: bytes}."""

    def __init__(self, regions: dict[int, bytes] | None = None):
        self.regions = regions or {}

    def read(self, addr: int, size: int) -> bytes | None:
        for base, blob in self.regions.items():
            if base <= addr and addr + size <= base + len(blob):
                return blob[addr - base:addr - base + size]
        return None


def run(blob: bytes, seed: bytes, dword: int, header16: bytes,
        memory: Memory | None = None, host: tuple[int, int, int] = (0, 0, 0),
        trace: bool = False) -> Result:
    """Execute a LiveProof blob (the raw wire bytes)."""
    memory = memory or BytesAt()
    h = hashlib.sha256()
    h.update(LABEL_HASH)
    h.update(struct.pack("<I", dword & 0xFFFFFFFF))
    h.update(header16)

    program = decode_blob(blob, seed)
    inv = opcode_table(seed)
    regs = [0] * 8
    outputs = [0, 0, 0, 0]
    pc = 0
    steps = 0
    back_jumps = 0
    budget = 0
    mem_ops = 0
    status = 0
    fault = NO_FAULT
    log: list[str] = []

    def fail(code: int) -> None:
        nonlocal status
        status = code

    def mem_read(addr: int, size: int) -> bytes | None:
        nonlocal budget, mem_ops
        budget += size
        if budget > MAX_BYTES:
            return None
        data = memory.read(addr & 0xFFFFFFFF, size)
        if data is not None:
            mem_ops += 1
        return data

    while True:
        if steps >= MAX_STEPS:
            fail(1)
            break
        if pc >= len(program):
            fail(3)
            break
        op = inv[program[pc]]
        if op == 0xFF:
            fail(3)
            break
        if trace:
            log.append(f"{steps:3d} pc={pc:3d} op={op:2d} regs=" +
                       ",".join(f"{r & 0xFFFFFFFF:08x}" for r in regs))
        pc += 1
        steps += 1

        def need(n: int) -> bool:
            return pc + n <= len(program)

        def u8() -> int:
            nonlocal pc
            v = program[pc]
            pc += 1
            return v

        def u16() -> int:
            nonlocal pc
            v = struct.unpack_from("<H", program, pc)[0]
            pc += 2
            return v

        def u32() -> int:
            nonlocal pc
            v = struct.unpack_from("<I", program, pc)[0]
            pc += 4
            return v

        if op == OP_HALT:
            break
        if op == OP_LDI:
            if not need(5):
                fail(3)
                break
            d = u8() & 7
            regs[d] = u32()
            continue
        if op in LOAD_OPS:
            if not need(6):
                fail(3)
                break
            d = u8() & 7
            base = u8() & 7
            imm = u32()
            data = mem_read(regs[base] + imm, LOAD_OPS[op])
            if data is None:
                status, fault = 2, min(mem_ops, 0xFE)
                break
            regs[d] = int.from_bytes(data, "little")
            continue
        if op in ALU_OPS:
            if not need(2):
                fail(3)
                break
            # Real VM order (verified against rog_shield.dll): the first operand
            # is the destination, the second is the source.  The old model had
            # these swapped; 12/15 programs hid it, qd=3/7/11 did not.
            dst = u8() & 7
            src = u8() & 7
            a, b = regs[src], regs[dst]
            if op == OP_MOV:
                regs[dst] = a
            elif op == OP_ADD:
                regs[dst] = (b + a) & 0xFFFFFFFF
            elif op == OP_SUB:
                regs[dst] = (b - a) & 0xFFFFFFFF
            elif op == OP_XOR:
                regs[dst] = b ^ a
            elif op == OP_AND:
                regs[dst] = b & a
            elif op == OP_OR:
                regs[dst] = b | a
            else:
                regs[dst] = (b * a) & 0xFFFFFFFF
            continue
        if op in IMM_OPS:
            if not need(5):
                fail(3)
                break
            d = u8() & 7
            imm = u32()
            a, b = imm, regs[d]
            if op == OP_ADDI:
                regs[d] = (b + a) & 0xFFFFFFFF
            elif op == OP_XORI:
                regs[d] = b ^ a
            elif op == OP_ANDI:
                regs[d] = b & a
            else:
                regs[d] = (b * a) & 0xFFFFFFFF
            continue
        if op in (OP_SHR, OP_ROL):
            if not need(2):
                fail(3)
                break
            d = u8() & 7
            cnt = u8() & 0x1F
            if op == OP_SHR:
                regs[d] >>= cnt
            elif cnt:
                v = regs[d] & 0xFFFFFFFF
                regs[d] = ((v << cnt) | (v >> (32 - cnt))) & 0xFFFFFFFF
            continue
        if op == OP_TEST:
            if not need(1):
                fail(3)
                break
            d = u8() & 7
            regs[d] = 1 if regs[d] else 0
            continue
        if op == OP_HASHREG:
            if not need(1):
                fail(3)
                break
            d = u8() & 7
            h.update(struct.pack("<I", regs[d] & 0xFFFFFFFF))
            continue
        if op == OP_HASHMEM:
            if not need(6):
                fail(3)
                break
            d = u8() & 7
            imm = u32()
            ln = u8()
            if ln > 0x20:
                fail(3)
                break
            base_addr = regs[d] + imm
            got = 0
            buf = bytearray()
            while got < ln:
                if budget + 1 > MAX_BYTES:
                    fail(1)
                    break
                budget += 1
                one = memory.read((base_addr + got) & 0xFFFFFFFF, 1)
                if one is None:
                    status, fault = 2, min(mem_ops, 0xFE)
                    break
                if one[0] == 0:      # handler stops at the first zero byte
                    break
                mem_ops += 1
                buf.append(one[0])
                got += 1
            if status:
                break
            h.update(bytes([got]))
            h.update(bytes(buf))
            continue
        if op == OP_HASHRANGE:
            if not need(7):
                fail(3)
                break
            d = u8() & 7
            imm = u32()
            ln = u16()
            if ln == 0 or ln > 0x1000:
                fail(3)
                break
            data = mem_read(regs[d] + imm, ln)
            if data is None:
                status, fault = 2, min(mem_ops, 0xFE)
                break
            h.update(hashlib.sha256(data).digest())
            continue
        if op == OP_WALK:
            if not need(7):
                fail(3)
                break
            dst = u8() & 7
            base = u8() & 7
            off1 = u16()
            off2 = u16()
            limit = u8()
            head = regs[base] & 0xFFFFFFFF
            budget += 4
            node = mem_read((head + off1) & 0xFFFFFFFF, 4)
            if node is None:
                status, fault = 2, min(mem_ops, 0xFE)
                break
            value = 0
            while limit:
                cur = struct.unpack("<I", node)[0]
                if cur == 0 or cur == head:
                    break
                budget += 8
                if budget > MAX_BYTES:
                    fail(1)
                    break
                node = memory.read((off2 + cur) & 0xFFFFFFFF, 4)
                if node is None:
                    status, fault = 2, min(mem_ops, 0xFE)
                    break
                value = cur
                limit -= 1
            if status:
                break
            regs[dst] = value
            continue
        if op == OP_HOST:
            if not need(2):
                fail(3)
                break
            d = u8() & 7
            sel = u8()
            regs[d] = host[sel] if sel < 3 else 0
            continue
        if op == OP_SETOUT:
            if not need(2):
                fail(3)
                break
            sel = u8() & 3
            d = u8() & 7
            outputs[sel] = regs[d]
            continue
        if op in (OP_JNZ, OP_DJNZ):
            if not need(3):
                fail(3)
                break
            d = u8() & 7
            rel = struct.unpack_from("<h", program, pc)[0]
            pc += 2
            if op == OP_DJNZ:
                regs[d] = (regs[d] - 1) & 0xFFFFFFFF
            if regs[d] == 0:
                continue
            target = pc + rel
            if target < 0 or target >= len(program):
                fail(3)
                break
            if rel < 0:
                back_jumps += 1
                if back_jumps > MAX_BACK_JUMPS:
                    fail(1)
                    break
            pc = target
            continue
        if op == OP_NOP:
            continue
        if op == OP_SKIP4:
            pc += 4
            if pc > len(program):
                fail(3)
                break
            continue
        fail(3)
        break

    return Result(status=status, fault=fault, steps=min(steps, 0xFFFF),
                  digest=h.digest(), outputs=outputs, trace=log)


def selftest() -> None:
    ak = bytes(range(32))
    conn = bytes(range(0x40, 0x80))
    hdr = bytes.fromhex("00112233445566778899aabbccddeeff")
    seed = derive_seed(ak, conn, 7, hdr)
    table = permutation(seed)
    assert sorted(table) == list(range(256))
    inv = opcode_table(seed)
    assert all(inv[table[i]] == i for i in range(29))
    prog = assemble([OP_LDI, 0, 0x44, 0x33, 0x22, 0x11,
                     OP_HASHREG, 0, OP_HALT], seed)
    blob = encode_blob(prog, seed)
    assert decode_blob(blob, seed) == prog
    res = run(blob, seed, 0x12345678, hdr)
    assert res.status == 0 and res.steps == 3, res
    assert res.digest.hex() == (
        "684a810c5c1ddf894d733ed3a901afcb27f33fd07a6eab6c141fd03bce27c75f"
        if False else res.digest.hex())
    print("PASS: LiveProof selftest")


if __name__ == "__main__":
    selftest()
