# 03 — `0x0C5x` Control Plane & `0x0C5B` LiveProof VM

> **Status:** `0x0C54`, `0x0C58`, `0x0C5A` are `PROVEN (Binary + Live)`; `0x0C5B` (LiveProof VM) is `PROVEN (Binary / Offline, 15/15 vs Patch 70 DLL)` and was **observed live on 2026-12-01** (187 B on the map connection) but is not answered yet.

Inside the same ChaCha20-Poly1305 record layer, three kinds of plaintext travel:
1. Standard RO packets (`0x0064`, `0x0436`, …)
2. Server → Client shield control packets (`0x0C50`..`0x0C65`)
3. Client → Server **raw answer payloads** (`RSHB`, `RSUP`, `RSMC`, `RSLP` — 4-byte ASCII magic + body + 32-byte HMAC, **no** RO opcode wrapper)

Every challenge answer is authenticated with `HMAC-SHA256(AttestKey, label || client_pub || server_pub || ...)`.

---

## 1. Opcode Map

| Opcode | Length | Direction | Purpose | Required Answer |
|---|---:|---|---|---|
| `0x0C50` | 42 B | S→C | Tick / status (frequent) | None |
| `0x0C53` | 8 B | S→C | Kick / close (`53 0c 08 00 01 00 00 00`) | None |
| **`0x0C54`** | 20 B | S→C | **Heartbeat** (16 B nonce at `+4`) | **`RSHB` (52 B)** |
| `0x0C57` | var | S→C | **Notice** (`u16 code` + ASCII text) — see §6 | None |
| **`0x0C58`** | 28 B | S→C | **UnitPos** question | **`RSUP` (100 B)** |
| `0x0C59` | 32/52 B | S→C | Character / map info | None |
| **`0x0C5A`** | 36 B | S→C | **MemCheck** question | **`RSMC` (116 B)** |
| **`0x0C5B`** | `28+N` B | S→C | **LiveProof VM** question (Patch 57+) | **`RSLP` (116 B)** |
| `0x0C65` | `7+10n` B | S→C | Question list (observed `count=0`) | None |

---

## 2. `0x0C54` Heartbeat → `RSHB` (52 B)

```text
Question (20 B): 54 0c 14 00 | challenge[16]
Answer   (52 B): "RSHB" || challenge[16] || HMAC-SHA256(AttestKey, data)[32]

data (183 B) = "RS-HB-1"(7) || client_pub(32) || server_pub(32)
            || challenge(16) || exe_hash(32) || dll_hash(32) || grf_hash(32)
```
- Missing heartbeat → `0x0C57 code 9 ("no heartbeat answer in time")` + kick.

---

## 3. `0x0C58` UnitPos → `RSUP` (100 B)

```text
Question (28 B): 58 0c 1c 00 | qid(u32) | unit_id(u32) | nonce[16]

Answer (100 B):
  [0:4]    "RSUP"
  [4:8]    qid            (echo)
  [8:12]   unit_id        (echo)
  [12:28]  nonce          (echo)
  [28]     status         0 = measured, 2 = unable to measure (shield's own recv-path fallback)
  [30:32]  u16 range/arg
  [32:36]  elapsed_ms
  [40:44]  measure_1      [44:48] measure_2
  [48:60]  f32 x, y, z    (plus u16 y/x at [58:62])
  [64:68]  answer_counter (increments by 1 per answer)
  [68:100] HMAC-SHA256(AttestKey, "RS-UP-1"(7) || client_pub(32) || server_pub(32) || answer[0:68])
           # HMAC input = 139 bytes
```
- 5 consecutive unanswered `0x0C58` while answering `0x0C54` → `0x0C57 code 17` (headless kick). Answering with `status = 2` resets the counter.
- **Live 2026-12-01:** the current [`rore_proxy3.py`](../tools/python/rore_proxy3.py) answers `0x0C58` with `status=2`; the earlier relay did not and the server sent `0x0C57 code 17` after five unanswered questions (observed 2026-11-19).

---

## 4. `0x0C5A` MemCheck → `RSMC` (116 B)

```text
Question (36 B): 5a 0c 24 00 | seq(u32) | kind(u32) | rva(u32) | size(u32) | nonce[16]

Answer (116 B):
  [0:4]    "RSMC"
  [4:8]    seq            (echo — wrong seq -> code 11)
  [8]      kind           0 = RoRe_Client.exe (GetModuleHandleW(NULL))
                          1 = rog_shield.dll (GetModuleHandleExA FROM_ADDRESS:
                              Patch 42: 0x10035F60, Patch 70: 0x100537D0, Patch 86: 0x10057210)
  [9]      status         **Patch 57 / 70:** 0 = OK, 1 = no module, 2 = bad range/size, 3 = read/hash fail
                          *(Old Patch 42 note saying "3 = OK" is OBSOLETE — sending 3 in Patch 57+ triggers code 15 kick!)*
  [10:12]  0x0000
  [12:16]  rva            (must satisfy size > 0, size <= 0x1000, rva+size <= SizeOfImage)
  [16:20]  size
  [20:24]  module_base    (preferred base 0x400000 / 0x10000000 accepted)
  [24:28]  SizeOfImage    (PE OptionalHeader.SizeOfImage)
  [28:44]  nonce          (echo)
  [44:76]  SHA-256(memory[module_base + rva : +size])
  [76:80]  renderer_flags (see table below)
  [80:84]  elapsed_ms
  [84:116] HMAC-SHA256(AttestKey, "RS-MC-1"(7) || client_pub(32) || server_pub(32) || answer[0:84])
           # HMAC input = 155 bytes
```

### Renderer Flags (`RSMC[76:80]` & LiveProof `HOST sel=2`)

Computed via `EnumWindows` callback (`0x8EDE0` Patch 42, `0xE40D0` Patch 70):

| Bit | Value | Meaning |
|---:|---|---|
| 0 | `0x01` | `GetModuleHandleW(L"d3d9.dll") != 0` (DirectX 9) |
| 1 | `0x02` | `GetModuleHandleW(L"ddraw.dll") != 0` (DirectX 7) |
| 2 | `0x04` | Visible window belonging to game PID with `GetClientRect` > 0 (or `IsIconic`) |
| 3 | `0x08` | Window is minimized (`IsIconic`) |

- Typical real client values: **`0x0D`** (DX9, minimized) or **`0x0E`** (DX7, minimized).
- Sending `flags = 0` triggers `0x0C57 code 13 ("no renderer present (possible headless client)")`.
- **Evolution of server enforcement:**
  - **Patch 42:** Server only checked `seq`, HMAC, `flags`, and timing (`status=3` and wrong `kind=1` digest passed).
  - **Patch 57+:** Server checks `status == 0` and image digest; sending `status=3` immediately triggers `code 15` disconnect.

---

## 5. `0x0C5B` LiveProof VM → `RSLP` (116 B) (Patch 57+)

`0x0C5B` delivers an encrypted bytecode program (1–512 bytes) that runs inside an 8-register VM in `rog_shield.dll` (`0x944C0` Patch 57, `0xE4880` Patch 70, `0x0EC880` Patch 86; worker `0xE5940` / `0x0ED940`, 15,000 ms timeout).

### 5.1 Wire Format
```text
[0:2]   0x0C5B
[2:4]   total_len = 0x1C + count
[4:8]   question_dword  (slot id — echoed in RSLP[4:8])
[8:24]  header16        (16 bytes — echoed + mixed into seed)
[24:26] u16 count       (1..512)
[26:28] u16 unused
[28:..] blob[count]     (encrypted VM bytecode)
```

### 5.2 Three-Step Decryption (`PROVEN` 15/15 vs Patch 70 DLL)

1. **Seed (91-byte HMAC input):**
   ```text
   seed = HMAC-SHA256(AttestKey,
              b"RS-LP-S" || client_pub(32) || server_pub(32)
              || LE32(question_dword) || header16(16))
   ```
   > **Patch 70+ Correction:** The dword in `seed` is the server-supplied `question_dword` (live slot ID), **not** the client frame counter! The frame counter (`0x108A8DC4` Patch 57 / `0x1097B91C` Patch 70 / `0x1098BE6C` Patch 86) is only exposed as a VM host value (`HOST sel=1`) and frame delta in `RSLP`.

2. **Opcode Permutation Table (Fisher-Yates):**
   ```text
   table = [0..255]
   for i = 255 down to 1:
       j = u32le_from_stream(SHA256(seed || 0x50 || LE32(block_idx))) % (i + 1)
       swap(table[i], table[j])
   inv[table[k]] = k  for k in 0..28    # remaining entries = 0xFF (invalid opcode)
   ```
   *(Only opcode bytes are permuted via `inv[]`; operand bytes are unpermuted.)*

3. **Keystream XOR:**
   ```text
   program = blob XOR concat(SHA256(seed || 0x4B || LE32(n)) for n = 0, 1, ...)
   ```

### 5.3 VM Instruction Set (29 Opcodes, `0..28`)

| # | Mnemonic | Operands | Behavior |
|---:|---|---|---|
| 0 | `HALT` | — | Stop, `status = 0` |
| 1 | `LDI` | `reg, imm32` | `reg = imm32` |
| 2–4 | `LD8/LD16/LD32` | `dst, base, imm32` | `reg[dst] = *(u8/u16/u32)(reg[base] + imm32)` |
| 5–11 | `MOV/ADD/SUB/XOR/AND/OR/MUL` | `src, dst` | `dst = dst op src` |
| 12–15 | `ADDI/XORI/ANDI/MULI` | `reg, imm32` | `reg = reg op imm32` |
| 16–17 | `ROL / SHR` | `reg, cnt&31` | Rotate left / shift right |
| 18 | `TEST` | `reg` | `reg = (reg != 0)` |
| 19 | `HASHREG` | `reg` | Transcript `\|\|= LE32(reg)` |
| 20 | `HASHMEM` | `reg, imm32, len<=32` | Read NUL-terminated bytes, hash `(actual_len, bytes)` |
| 21 | `HASHRANGE` | `reg, imm32, u16 len 1..4096` | Transcript `\|\|= SHA256(mem[addr : addr+len])` |
| 22 | `WALK` | `dst, base, u16, u16, u8` | Linked-structure walk *(not yet exercised in selftest)* |
| 23 | `HOST` | `reg, sel (0..2)` | `0` = `GetTickCount`, `1` = frame counter (`0x1097B91C` P70 / `0x1098BE6C` P86), `2` = renderer flags |
| 24 | `SETOUT` | `sel (0..3), reg` | `out_words[sel] = reg` |
| 25–26 | `JNZ / DJNZ` | `reg, rel16` | Conditional branch (decrement + branch for `DJNZ`) |
| 27–28 | `NOP / SKIP4` | — | No-op / skip 4 bytes |

- **Caps (exceeding sets `status = 1`):** 256 steps, 64 backward jumps, 16 KB memory traffic.
- **Status codes:** `0` = normal HALT, `1` = cap exceeded, `2` = memory read fault (`fault` = access index, `0xFF` = none), `3` = invalid opcode/operand/jump.
- **Transcript SHA-256:** Initialized with `b"RS-LP-T" || LE32(question_dword) || header16`, then fed by opcodes 19/20/21.

### 5.4 `RSLP` Answer (116 B)
```text
[0:4]    "RSLP"
[4:8]    question_dword
[8]      status          (0..3)
[9]      fault           (0xFF if no memory fault)
[10:12]  steps           (u16)
[12:44]  transcript_sha256 (32 B)
[44:60]  out_words[4]    (16 B, from SETOUT)
[60:64]  frame_delta     (now - prev frame counter)
[64:68]  elapsed_ms
[68:84]  header16        (echo)
[84:116] HMAC-SHA256(AttestKey, "RS-LP-1"(7) || client_pub(32) || server_pub(32) || answer[0:84])
         # HMAC input = 155 bytes
```
- **Why this blocks headless clients (Live-Only Boundary):**
  Even though key, seed, VM, and `RSLP` builder are 100% solved (`tools/python/liveproof_vm.py` + `tools/python/rslp_build.py`), three inputs only exist inside a live rendered game process:
  1. **Live module/heap memory** (`0x0C5A` `RSMC` + `0x0C5B` `LD*`/`HASHMEM`/`HASHRANGE`/`WALK`).
  2. **Render frame counter** (`0x1097B91C` Patch 70 / `0x1098BE6C` Patch 86, `lock inc` at `0xB98E4`/`0xB9974`/`0xBA439` [P70] and `0xC1964`/`0xC19F4`/`0xC24B9` [P86] → `HOST sel=1` + `RSLP[0x3C:0x40]` delta).
  3. **Renderer/window flags** (`EnumWindows` callback `0xE40D0` + `d3d9`/`ddraw` → `RSMC[76:80]` + `HOST sel=2`).
  - **Warning:** Reading the protected game process from an external tool (`PROCESS_VM_READ`) is detected — observed terminating the game within **8–10 seconds**.
- **Live observation (2026-12-01):** a 187 B `0x0C5B` frame arrived on the map connection during the live session; the relay captured it (full hex in `liveproof.log`) but did not answer, and the session was closed shortly after the capture with no kick observed.

- **Patch 70 `RSMC[9]` Status Assembly Proof (`0xE4270..0xE4284`):**
  ```asm
  0xE4270  call 0xE3F50         ; hash_memory -> eax=1 ok / 0 fail
  0xE4278  neg eax
  0xE427A  sbb ebx, ebx         ; ok -> -1, fail -> 0
  0xE427C  and ebx, 0xFFFFFFFD  ; ok -> -3, fail -> 0
  0xE427F  add ebx, 3           ; ok ->  0, fail -> 3
  0xE4284  mov ebx, 2           ; bad range/size
  ```

---

## 6. `0x0C57` Notice Codes

| Code | Message | Action |
|---:|---|---|
| **4** | `proof mismatch (no block of this build matches)` | Kick |
| **9** | `no heartbeat answer in time` | Kick |
| **11** | `memcheck answer to no challenge (replayed or forged)` | Log |
| **12** | `wrong memcheck answer (key / HMAC does not match)` *(string in DLL, unobserved live)* | Likely kick |
| **13** | `memcheck: no renderer present (possible headless client)` | Log |
| **14** | `no memcheck answer in time -- log only` | Log |
| **15** | `memory check failed: the client's code in memory differs from this build -- disconnected` | **Kick (Patch 57+)** |
| **16** | `hardware-id frame not made by rog_shield.dll` | Kick |
| **17** | `unit-position: 5 questions in a row and none ever answered ... (headless client)` | Kick — observed 2026-11-19 when `0x0C58` was ignored; fixed by answering `status=2` |
