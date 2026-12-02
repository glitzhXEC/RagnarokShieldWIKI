# 03 — `0x0C5x` Control Plane & `0x0C5B` LiveProof VM

> **Status:** `0x0C54`, `0x0C58`, `0x0C5A` are `PROVEN (Binary + Live)`. `0x0C5B` (LiveProof VM) is `PROVEN (Binary / Offline)`: the VM is decoded, the `RSLP` MAC key derivation is recovered and verified (2/2, then 15/15), and the corrected model reproduces the real client's **transcript 15/15** and MemCheck **22/22** from a 31.5 min capture (§7.9). The remaining unknown is **server policy for a relay**, not the protocol.
>
> **⚠ LIVE WARNING (2026-12-02):** a relay that answered **every** `0x0C5B` was disconnected with `0x0C57 code 20` ("Cannot connect. Please update or reinstall…") plus `0x0C53` after **≈4 m 40 s** in **three consecutive runs**, after 3 answers each. The cause is **not resolved** (time-based vs. transcript content — §7.6/§7.8), so answering `0x0C5B` from a relay is **not yet proven safe**. Test only with a throwaway account and keep `0x0C57` decoding on.

Inside the same ChaCha20-Poly1305 record layer, three kinds of plaintext travel:
1. Standard RO packets (`0x0064`, `0x0436`, …)
2. Server → Client shield control packets (`0x0C50`..`0x0C65`)
3. Client → Server **raw answer payloads** (`RSHB`, `RSUP`, `RSMC`, `RSLP` — 4-byte ASCII magic + body + 32-byte HMAC, **no** RO opcode wrapper)

Every challenge answer is authenticated with `HMAC-SHA256(AttestKey, label || client_pub || server_pub || ...)`.

---

## 1. Opcode Map

| Opcode | Length | Direction | Purpose | Required Answer |
|---|---:|---|---|---|
| `0x0C50` | 42 B | S→C | Unit/actor name broadcast — `u32` id at `+4`, NUL-terminated name at `+19` (e.g. `BOBbe`, `orzshop.com_2`). **Not** a tick. | None |
| `0x0C52` | 42 B | S→C | Same shape as `0x0C50` (id at `+4`, name at `+19`, e.g. `AURA`); observed live 2026-12-02, absent from earlier tables | None |
| `0x0C53` | 8 B | S→C | Kick / close (`53 0c 08 00 01 00 00 00`) | None |
| **`0x0C54`** | 20 B | S→C | **Heartbeat** (16 B nonce at `+4`) | **`RSHB` (52 B)** |
| `0x0C57` | var | S→C | **Notice** (`u16 code` + ASCII text) — see §6 | None |
| **`0x0C58`** | 28 B | S→C | **UnitPos** question | **`RSUP` (100 B)** |
| `0x0C59` | 32/52 B | S→C | Character / map info | None |
| **`0x0C5A`** | 36 B | S→C | **MemCheck** question | **`RSMC` (116 B)** |
| **`0x0C5B`** | `28+N` B | S→C | **LiveProof VM** question (Patch 57+) | **`RSLP` (116 B)** |
| `0x0C5C` | 8 B | S→C | **Renderer-flag setter** (a command, not a challenge): `dword[+4] & 7` → `0x10E55B60`; bit `0x10000` → `0x10E55B64 = 1`. The new value is used by the next `0x0C5A`/`0x0C5B`. | None — apply and drop |
| `0x0C67` | 105 B | S→C | Currency list for the custom UI — `Zeny`, `CP`/"Cash Point", `CC`/"Cash Coin". **Not** a shield challenge; the relay drops it so OpenKore does not print `Unknown switch: 0C67` | None |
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

- Typical real client values: **`0x0D`** (DX9, minimized) or **`0x0E`** (DX7, minimized). A live Patch 86 client answered **`0x07`** (d3d9 + ddraw + visible window, not minimized) in all three 2026-12-02 samples, so these are not the only valid values.
- Sending `flags = 0` triggers `0x0C57 code 13 ("no renderer present (possible headless client)")`.
- **Runtime override:** `0x0C5C` (8 B) carries the value the client must use from then on:
  `flags = dword[+4] & 7` (stored at `0x10E55B60`), with bit `0x10000` setting `0x10E55B64 = 1`.
  It is a **setter, not a challenge** — do not answer it. A relay that drops it without applying it
  keeps using its old flags (the previous relay kept `0x0E` although the server had sent `0x07`).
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
| 5–11 | `MOV/ADD/SUB/XOR/AND/OR/MUL` | `dst, src` | `reg[dst] = reg[dst] op reg[src]` |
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
- **Operand order (corrected 2026-12-02):** the **first** ALU operand byte is the **destination**, the second is the **source**. An earlier model had them reversed; because `ADD/XOR/AND/OR/MUL` are commutative, 12/15 live programs still matched, but `SUB` (`qd = 3/7/11`) did not. With the corrected order all 15 transcripts match (§7.9).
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
> **Correction (Binary + Live, 2026-12-02):** the live client does **not** MAC with `AttestKey`/`"RS-LP-1"`.
> The async answer path (`rog_shield!0x0FBE80`) first derives a per-session key from the record keys:
>
> ```text
> K2  = HMAC-SHA256(AttestKey, "RS-LP-K2"(8) || c2s_key(32) || s2c_key(32))   # 72-byte input
> tag = HMAC-SHA256(K2, "RS-LP-2"(7) || client_pub(32) || server_pub(32) || answer[0:84])
> ```
>
> Verified against two live `RSLP` answers (**2/2**), then across the 31.5 min capture (**15/15**). Both labels are runtime-decoded and never appear
> as strings: `"RS-LP-K2"` from tables `0x135094`/`0x13513C` (`imul 0x6B`), `"RS-LP-2"` from
> `0x13514C`/`0x135184` (`imul 0x67`); `key_mask(slot, dir)` supplies `c2s` then `s2c`.
> The `"RS-LP-1"` + `AttestKey` form above is the **sync** branch (`[ebp-0x45C] & 1 == 0`) and is not
> used on the wire — keep it only for offline VM selftests.

- **What still requires live state (corrected 2026-12-02):** the key, seed, VM, opcode table, decoder,
  MAC and `RSLP` builder are fully solved, and most inputs that were once called "live-only" are
  reproducible from the installed files:
  1. **Module memory** — `RSMC` and `LD*`/`HASHMEM`/`HASHRANGE` read the **files** (`RoRe_Client.exe`
     at `0x400000`, `rog_shield.dll` rebased to `0x68B30000`), not process memory. The relay maps them
     with `rore_build.ClientImage.image_at()`.
  2. **Renderer/window flags** — the live value is `0x07` (not `0x0D`/`0x0E`); the server's `0x0C5C`
     overrides it at runtime.
  3. **Render frame counter** — emulated from a monotonic clock (`RORE_FPS`, default 26 fps) and
     reported as `HOST sel=1` / `RSLP[60:64]`.
  4. **Session identity** — AID/GID/map are overlaid from `0x0436`/`0x006B`/`0x0091` at `0x15D4700`.
  The only remaining live-only input is the **heap pointer `0x15D4728`** (and any `WALK`/heap program);
  the relay reports `status=2`/fault there instead of pretending to read a live heap.
  - **Warning:** reading the protected game process from an external tool (`PROCESS_VM_READ`) is detected — observed terminating the game within **8–10 seconds**.
- **Live observation (2026-12-01, relay):** a 187 B `0x0C5B` frame arrived on the map connection during the relay session; the relay captured it (full hex in `liveproof.log`) but did not answer, and the session was closed shortly after the capture with no kick observed. **This describes the relay, not the client** — a real Patch 86 client answers every `0x0C5B` with `RSLP` `status = 0` (see §7.2).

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
| **20** | `Cannot connect. Please update or reinstall the game from the official link (code <random>)` | Kick — observed 2026-12-02 on relay runs that answered every `0x0C5B`; the trailing token is random, not a reason code (§7.8) |

---

## 7. Live Decrypted Samples (Patch 86, 2026-12-02)

> **Status:** `PROVEN (Live / decrypted)` — captured from the **real `RoRe_Client.exe`** (not a relay) on
> `35.186.213.204:23684`, then decrypted with the session keys recovered from the client's own slot
> ([`08-runtime-memory-and-key-recovery.md`](08-runtime-memory-and-key-recovery.md)). Every answer had
> `status = 0` and the session stayed alive.
>
> Sampling window ≈ 3.5 min of map traffic; the character was idle in `prontera.gat`.

| Question | Count | Answer |
|---|---:|---|
| `0x0C54` heartbeat | 3 | `RSHB` 52 B |
| `0x0C58` unit position | 3 | `RSUP` 100 B |
| `0x0C5A` memcheck | 3 | `RSMC` 116 B |
| `0x0C5B` liveproof | 2 | `RSLP` 116 B |

### 7.1 `0x0C5A` → `RSMC`

| seq | kind | rva | size | module_base | SizeOfImage | flags |
|---:|---:|---:|---:|---:|---:|---:|
| 17 | 1 (dll) | `0x0FC712` | `0x40` | `0x68B30000` | `0x1CBA000` | `0x07` |
| 18 | 0 (exe) | `0x89C674` | `0x579` | `0x400000` | `0x1FF7000` | `0x07` |
| 19 | 0 (exe) | `0x3E7C03` | `0x51F` | `0x400000` | `0x1FF7000` | `0x07` |

- The server checks **both** the DLL (`kind=1`) and the game EXE (`kind=0`); `rva 0x0FC712` falls in the
  record-layer/dispatch region (`seal` `0x0FC090` … `AttestKey` `0x100560`).
- `module_base = 0x68B30000` proves the live DLL is **rebased** (preferred base is `0x10000000`).
- `flags = 0x07` = d3d9 + ddraw + visible window (not minimized).

### 7.2 `0x0C5B` → `RSLP`

| question_dword | blob | status | fault | steps | out_words | frame_delta |
|---:|---:|---:|---:|---:|---|---:|
| 12 | 150 B | 0 | `0xFF` | 49 | `[7, 38677, 0, 0]` | 4461 |
| 13 | 193 B | 0 | `0xFF` | 42 | `[7, 42505, 0, 0]` | 3828 |

- `question_dword` increments per question (12 → 13), confirming it is a server-side slot id.
- Blob length is variable (150/193), so the frame is `28 + count`.
- `header16` is echoed exactly; `out_words[0]` was `7` in both samples.

### 7.3 `0x0C58` → `RSUP`

| qid | unit_id | status | arg | elapsed_ms | answer_counter |
|---:|---|---:|---:|---:|---:|
| 8 | `0x1EFC24` | 0 | 31 | 31 | 38842 |
| 9 | `0x1EB819` | 0 | 31 | 31 | 41292 |
| 10 | `0x1EB1A4` | 0 | 31 | 31 | 42533 |

### 7.4 HMAC verification against `AttestKey = 2a41b6fe…`

| Answer | Input | Result |
|---|---|---|
| `RSHB` | `"RS-HB-1" \|\| cpub \|\| spub \|\| challenge \|\| exe_hash \|\| dll_hash \|\| grf_hash` (183 B) | **MATCH** |
| `RSMC` | `"RS-MC-1" \|\| cpub \|\| spub \|\| answer[0:84]` (155 B) | **MATCH** |
| `RSUP` | `"RS-UP-1" \|\| cpub \|\| spub \|\| answer[0:68]` (139 B) | **MATCH** |
| `RSLP` | `HMAC(K2, "RS-LP-2" \|\| cpub \|\| spub \|\| answer[0:84])`, `K2 = HMAC(AttestKey, "RS-LP-K2" \|\| c2s \|\| s2c)` | **MATCH (2/2, 15/15 in §7.9)** |

The four matches independently confirm the documented `AttestKey`, `exe_hash`, `grf_hash` and
`DllSelfHash` for Patch 86, and show that `RSLP` is bound to the **record-layer keys** rather than
to `AttestKey` directly (§5.4).

### 7.5 Attestation frame (for reference)

Frame 0 on the map connection is 252 B and starts with the documented shape:

```text
<hwid>|1|<64 hex proof>|1|p=<guid>,<vol>,<smbios>,<disk>,<mac>,<id8>,<vm>|s=<byte>|q=<32 hex>|sv=1|lp=1|id=1|up=1|conn=1|mc=1|relic=1|lockdeal=1|pramool=1
```

The real values are redacted (SCHEMA §1, Sanitization).

### 7.6 What the live LiveProof programs actually read

> **Status:** `PROVEN (Live / decrypted + offline re-execution)` — both 2026-12-02 programs were decoded
> from the wire and re-run offline against the build files.

The two questions (`count = 150` and `193`) decode to programs that read **absolute addresses inside
`RoRe_Client.exe`** (image base `0x400000`):

| Program | Reads |
|---|---|
| qdword 12 | `.data` `0x015D4704` (u16), `0x015D4758` (u8), `0x015D47F0` (u32) |
| qdword 13 | same three, plus `.text` `0x006AB101` (2322 B) |

Re-executing them offline with the decrypted seed (`RS-LP-S` schedule, §5.2) and the file image
reproduces **`status = 0` and the exact step counts (49 / 42)**, and shows the structure:

- `HOST sel=1/2` values are written to `out_words` only (never hashed);
- `HASHREG` covers the memory-derived values, so the transcript depends on the **runtime contents**
  of those `.data` globals, not on the file image alone (the file-backed replay diverges there).

**What the 15 live programs actually read (2026-12-02 RAM dump):** the programs read
`0x15D4704` (AID, 11×), `0x15D4708` (charID, 6×), `0x15D470C` (first byte of the map name, 9×),
`0x15D4728` (a runtime heap pointer — `0x40E24630` in the snapshot, 6×), `0x15D4750`, `0x15D4758`,
and `0x15D47F0`. The identity struct at `0x15D4700` is
`{ -1, accountID, charID, mapName[16], …, flag=1 at +0x54, value=0 at +0xEC }`.

Overlaying the relay's own AID/GID/map/flags (from `0x0436`/`0x0091`) is necessary but was **not**
the whole gap: with the old ALU operand order the match was **3/15**. The other 12 divergences were
the reversed operands, not missing memory. With the corrected order — first operand = destination —
the transcript matches **15/15** (§7.9). Programs that dereference the runtime heap pointer
`0x15D4728` remain the only inputs that cannot be reconstructed from the files alone.

**Implication (`PROVEN (Binary / Offline)`):** the transcript **is** reproducible for this capture
when the relay feeds its own identity (AID/GID/map), the `0x15D4750`/`0x15D4758` runtime flags, and a
render frame counter. It is **not proven** that the server accepts a relay's `RSLP`; the three live
relay runs were kicked at a consistent ≈4 m 40 s (§7.8), which is equally consistent with a
time-based check. Do not assume either way — see the live warning at the top of this page.

### 7.7 Second live session (2026-12-02, 31.5 min, full login → map)

A second capture started before the login handshake and ran 31.5 minutes on the map connection:

- 319 C2S / 2,067 S2C frames decrypted with **0 failures** (counters from 0/1, whole connection).
- **63 challenge answers, 63/63 MAC valid**: `RSHB` ×20, `RSMC` ×22, `RSLP` ×15, `RSUP` ×6 — an
  independent confirmation of the `K2`/`"RS-LP-2"` `RSLP` MAC on a different session.
- `0x0C5A` ×22: `kind=0` (`RoRe_Client.exe`, base `0x400000`) and `kind=1` (DLL, base `0x68B30000`),
  every answer `status=0`, `flags=0x07`.
- `0x0C5B` ×15: with the corrected ALU order (first operand = destination) and the per-question
  identity overlay, all 15 transcripts match the real client (**15/15**); `out_words[1]` is the render
  frame counter (`30652 → 46660`, ≈ +3.3 k per question).
- `0x0C52` ×1 (42 B, unit name `AURA`) and `0x0C5C` ×2 (8 B, `u32 = 7`, both immediately before a
  `0x0C5x` answer batch) were observed. `0x0C5C` receives no reply.

### 7.8 Relay live-answer experiment (2026-12-02) — kicked at ~4 m 40 s

> **Status:** `PROVEN (Live / negative)` — the relay answered every `0x0C5B` and was disconnected.

| Run | map entry | disconnect | duration | answers before kick |
|---|---|---|---|---:|
| 1 | 02:35:54 | 02:40:36 | 4 m 42 s | 3 |
| 2 | 03:04:46 | 03:09:08 | 4 m 22 s | 3 |
| 3 | 03:13:2x | 03:17:53 | ~4 m 30 s | 3 |

- Each disconnect was `0x0C57 code 20` ("Cannot connect. Please update or reinstall the game from the
  official link (code <random>)") followed by `0x0C53`; the token changed every time (`2WAA`, `EE63`,
  `SH2A`) so it is not a reason code.
- Answers had `status=0`, the correct `steps`, the `K2`/`"RS-LP-2"` MAC, and (after the fps fix)
  `frame_delta ≈ 3300` / `elapsed=0`. Those runs used the **old ALU operand order**, so the transcript
  differed; with the corrected order the same model matches **15/15** offline (§7.9).
- The real client in the 31.5 min capture never received code 20, and answered 15 `0x0C5B`s.
- `CZ_PING` (`0x0B1C`) is **not a request that expects a pong.** rAthena declares
  `PACKET_CZ_PING_LIVE` but has **no** `clif_parse` handler for it; `ZC_PING_LIVE` (`0x0B1D`) is the
  server's own write-idle keepalive (`clif_ping_timer` → `clif_ping`, checked every
  `ping_timer_interval` = 30 s against `wdata_tick + ping_time`). The capture shows **58 × C2S
  `0x0B1C`** (2 B, ~25/35 s) and **63 × S2C `0x0B1D`** (2 B, exactly 30.0 s apart) — the streams are
  **not paired**. The relay's 12 pings / **0 pongs** is therefore expected, not a fault, and not the
  cause of the kick.
- **Cause: open.** The 4 m 20–42 s spread is consistent with a **time-based** check (the 3rd answer
  simply happens to land at ~4.5 min because questions arrive every ~2 min), but a transcript verdict
  cannot be excluded. Do not treat relay `RSLP` answering as safe yet.

### 7.9 Offline re-validation after the ALU fix (2026-12-02)

> **Status:** `PROVEN (Binary / Offline)` — replayed against the same 31.5 min real-client capture;
> no game-server connection. The verifier scripts stay in the research workspace rather than this
> wiki because they embed the capture's session keys (SCHEMA §1, Sanitization).

| Check | What was compared | Result |
|---|---|---|
| LiveProof transcript | 15 × `0x0C5B`: VM `status`/`fault`/`steps`/`transcript_sha256` vs the real `RSLP` | **15/15** |
| MemCheck fields | 22 × `0x0C5A`: `kind`/`rva`/`size`/`nonce` vs `RSMC` | **22/22** |
| MemCheck digest | `SHA-256(loaded image[rva : rva+size])` at the reported base | **22/22** |
| MemCheck MAC | `HMAC(AttestKey, "RS-MC-1" \|\| cpub \|\| spub \|\| ans[0:84])` | **22/22** |
| Bases / kinds | EXE `0x400000`, DLL `0x68B30000`; `kind 0` and `1` | both present |
| Flags / elapsed | `RSMC[76:80]` / `RSMC[80:84]` | `0x07` / `0` |

The ALU operand order in [`tools/python/liveproof_vm.py`](../tools/python/liveproof_vm.py) is the
whole difference: the old model reproduced the step counts but hashed the source register for `SUB`
(`qd = 3/7/11`). Two inputs still require live state: the frame counter (`HOST sel=1` /
`RSLP[60:64]`) and any program that dereferences the runtime heap pointer `0x15D4728`.

In-wiki offline smoke test (no network, no client):

```powershell
cd servers\rore-rewrite\tools\python
python test_client_side.py      # -> ALL OFFLINE CHECKS PASS
```
