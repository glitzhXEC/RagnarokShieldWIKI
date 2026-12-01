# Patch 42 (`f492a0d4`, `patch_id 0x2A`, 2026-11-16)

> **Status:** `PROVEN (Binary + Live)`. Superseded by Patch 57 → 70 → 86.
> **Headline Changes:** Introduced the executable **`.ggk`** section, **code-bound `AttestKey` Mode 2**, **BotWatch W1–W10**, and **`0x0C5A` MemCheck**.

---

## 1. Build Identity & Changed Files

| Field | Before (`9e480bbd`) | Patch 42 (`f492a0d4`) |
|---|---|---|
| `rore.dat` `patch_id` | `0x29` (41) | **`0x2A` (42)** |
| `rog_shield.dll` Size | `1,169,408 B` | **`1,246,208 B`** |
| `rog_shield.dll` SHA-256 | `9e480bbd…65bf6` | **`f492a0d4c0d10ae65078ec001449573cafdaf9761295fffef81ab0c85e75df31`** |
| PE Timestamp | `2026-11-14 10:53 UTC` | **`2026-11-16 08:10 UTC`** |
| Build Path | `…\repos\rog_shield\gg_*.c` | **`…\repos\rog_shield_w15\gg_*.c`** |
| Changed Game Files | — | `rog_shield.dll`, `rore.dat`, `rog_shield/rog_shield_lgp.txt` |

Unchanged: `RoRe_Client.exe` (`c8678726…`), `rog_shield.grf` (`741f84fb…`), `retro_patch.grf` (`70777534…`), `data.grf`.

---

## 2. Structural & Crypto Delta

- **New `.ggk` section (`RVA 0x8E000`, `VSize 0xF346`, `CODE|EXECUTE`):** Moved crypto core (`setup`, `verify`, `seal`, `unseal`, `derive_keys`, `AttestKey`, `DllSelfHash`) plus process enumeration and code-bound key logic out of `.text`.
- **Wire protocol, KDF, ChaCha20-Poly1305, 32 B client hello, and 175 B proof layout:** **Unchanged.**
- **`AttestKey` upgraded to Mode 2 (`0xA5098 = 2`):**
  ```text
  table_key    = 3041001b2f91d9a4234bddb893a4a38a4b2a54e1bf8d6bfef3ef7e9f3ad1486a
  sha256(.ggk) = 753694516d694fcacc2de950d0e60442697ad26999b0ec772e14c054ffdd68f0  (HIGHLOW relocs zeroed)
  AttestKey    = 4577944a42f8966eef6634e84342a7c822508688263d8789ddfbbecbc50c209a
  ```
- **`DllSelfHash` (`RSDHASH1` at `0xA4E50`, file offset `0xA3250`):**
  `3e97db89cf49f8b753bbb2afa047af8dc368cf506413fe7ec90f5c3436217de4`

---

## 3. RVA Map (`f492a0d4`)

| Function / Global | RVA | Section |
|---|---:|---|
| `handshake` | `0x008910` | `.text` |
| `expected_decode` / `file_hasher` | `0x024BD0` / `0x0250F0` | `.text` |
| `RSUP` builder / `RSMC` builder / `EnumWindows` cb | `0x08E6A0` / `0x08EE90` / `0x08EDE0` | `.text` / `.ggk` |
| `derive_keys` / `setup` / `verify` | `0x097930` / `0x097A50` / `0x097BD0` | `.ggk` |
| `seal` / `unseal` | `0x098120` / `0x098350` | `.ggk` |
| `DllSelfHash` / `AttestKey` | `0x09AF20` / `0x09BA00` | `.ggk` |
| `RSDHASH1` slot / mode byte | `0x0A4E50` / `0x0A5098` | `.rdata` |
| Attest tables `a/b/idx/sbox` | `0x0A4FD8` / `0x0A4FF8` / `0x0A5018` / `0x0A5038` | `.rdata` |
| `critical_section` / `slot_array` | `0xA78190` / `0xA781A8` | `.data` |
| Accepted hashes (`exe` / `dll` / `grf`) | `0xAB8EB8` / `0xAB8E98` / `0xAB8E78` | `.data` |

---

## 4. `0x0C5x` & Anti-Cheat Delta

- **`0x0C54` (`RSHB` 52 B), `0x0C58` (`RSUP` 100 B), `0x0C5A` (`RSMC` 116 B):** All three mapped and answered live by pure-Python relay (56 heartbeat / 58 UnitPos / 63 MemCheck with zero notices).
- **MemCheck server behavior in Patch 42:** Checked `seq`, HMAC, renderer `flags` (`0x0E` passed), and timing; did **not** yet enforce `kind=1` digest or `status=0` (that changed in Patch 57).
- **BotWatch W1–W10 introduced:** Module capture, TCP/UDP/loopback listener census (capturing executable metadata of processes listening on loopback), `SENT` packet origin, W4 action-vs-input heuristic, IAT/hook map, and Discord report fallback (`REPORT ONLY` header).
