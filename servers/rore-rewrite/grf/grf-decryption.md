# RoRe GRF Decryption & Extraction Guide

> **Status:** `PROVEN (Offline)` — All 7 GRF containers (both v2 `Master of Magic` and v3 `Event Horizon`, plus both content ciphers) are completely solved and verified with [`../tools/grftool/Program.cs`](../tools/grftool/Program.cs).

---

## 1. `DATA.ini` Load Order & GRF Inventory

RoRe's `DATA.ini` loads archives in this priority order (lower index wins):

```ini
[Data]
0=retro_route.grf
1=retro_patch.grf
3=retro_data.grf
4=retro_costume.grf
5=retro_palette.grf
6=data.grf
```
*(Plus `rog_shield.grf`, loaded/hashed separately by `rog_shield.dll`.)*

| GRF File | Format | Table Ptr | Records | Files (`flags&1`) | Content Encryption |
|---|---|---:|---:|---:|---|
| `retro_patch.grf` *(p70)* | **v2** (`0x200`) | `0x6856DE` *(p57: `0x5DDD16`)* | 72 *(varies/patch)* | 72 | Plain zlib (unencrypted) |
| `retro_palette.grf` | **v2** (`0x200`) | `0x90168` | 1,046 | 1,046 | Plain zlib |
| `rog_shield.grf` | **v2** (`0x200`) | `0x1892750` | 601 | 594 | Plain zlib (`SHA-256 = 741f84fb…08a2`, used in attestation) |
| `retro_route.grf` | **v2** (`0x200`) | `0x828` | 4 | 4 | **GRF Editor keyed PRGA** (`__encryption.info`, CRC `0xF9C38A6D`) |
| `retro_data.grf` | **v3** (`0x300`) | `0x1F39390` | 1,218 | 1,218 | **GRF Editor keyed PRGA** (`__encryption.info`, CRC `0xF9C38A6D`) |
| `retro_costume.grf` | **v3** (`0x300`) | `0x309CEE60` | 308,618 | 308,618 | **GRF Editor keyed PRGA** (`__encryption.info`, CRC `0xF9C38A6D`) |
| `data.grf` (`4.38 GB`) | **v3** (`0x300`) | `0x104C8FFF7` | 223,620 | 223,035 | **Mixed:** 181,754 plain zlib (`0x01`), **41,281 Gravity keyless DES** (`0x03`/`0x05`) |

---

## 2. Container Format: GRF v2 vs GRF v3 (`Event Horizon`)

Both versions use a **46-byte (`0x2E`) header**:

| Offset | Size | Meaning |
|---:|---:|---|
| `0x00` | 16 | Magic: `"Master of Magic\0"` (v2) or `"Event Horizon\0"` + 2 bytes (v3: `c\x00` in `data.grf`, `RL` in `retro_data.grf`/`retro_costume.grf` — match prefix `"Event Horizon\0"`) |
| `0x10` | 14 | Header key (`01 02 .. 0E`) |
| `0x1E` | 8 | File table pointer (**u64**, relative to `0x2E`; v2 uses low u32) |
| `0x26` | 4 | File count (`u32`): v3 = exact record count; v2 = count including folder entries |
| `0x2A` | 4 | Version (`u32`): `0x200` = v2, `0x300` = v3 |

### File Table Differences

| Property | GRF v2 (`0x200`) | GRF v3 (`0x300`, `Event Horizon`) |
|---|---|---|
| Table start | `table_ptr + 0x2E` | `table_ptr + 0x2E + 4` *(preceded by a 4-byte `u32 = 0` prefix)* |
| Sizes header | `u32 compressed`, `u32 uncompressed` | `u32 compressed`, `u32 uncompressed` |
| Table compression | Plain zlib | Plain zlib if first byte is `0x78`; else single-DES ECB (key = header `[0x10:0x18]`) + zlib *(all RoRe v3 files use plain zlib)* |
| Record layout | `name\0` + `comp u32` + `align u32` + `dec u32` + `flags u8` + **`offset u32`** (17 B after NUL) | `name\0` + `comp u32` + `align u32` + `dec u32` + `flags u8` + **`offset u64`** (21 B after NUL) |
| Entry file offset | `offset + 0x2E` (u32) | `offset + 0x2E` (**64-bit `long`** — required because `data.grf` > 4 GB!) |

> **Pitfalls Corrected:**
> 1. v3 filenames are variable-length NUL-terminated (CP949), **not** fixed 16-byte fields.
> 2. Never apply Rune-style filename-based PRGA to v3 `data.grf` — RoRe's `data.grf` is a v3 container with standard per-entry flags.

---

## 3. Content Cipher #1 — `data.grf` (Gravity Keyless DES)

Entries in `data.grf` with flag bit `0x02` (`flags == 0x03`, 30,621 entries) or `0x04` (`flags == 0x05`, 10,660 entries) use **Gravity's keyless single-round Feistel cipher** (`utilities.dll!DesDecryption`, **not** standard 16-round DES):
- Fixed S-boxes, single round per 8-byte block, plus block-shuffle every 7th non-decoded block.
- After Gravity DES decryption, standard `zlib` decompression yields the exact `Decompressed` byte length (`verifycrypt`: 200/200 PASS).

---

## 4. Content Cipher #2 — `retro_data.grf` / `retro_costume.grf` / `retro_route.grf` (GRF Editor PRGA)

These archives carry a special entry named **`__encryption.info`** containing the 4-byte CRC32 of the 256-byte PRGA S-box (**`0xF9C38A6D`**). Every other entry in the archive is encrypted with GRF Editor's keyed PRGA even though its `flags` byte is `0x01`.

### Key Recovery from `cps.dll` (`PROVEN`)
- **Location:** `RoRe_v6\cps.dll` at file offset **`0x296A4`**, length **260 bytes** (`int32 seed` + 256 obfuscated S-box bytes).
- **Extracted Key Blob:** Stored in [`../tools/grftool/rore_grf_key.bin`](../tools/grftool/rore_grf_key.bin).
- **De-obfuscation Formula:**
  ```csharp
  int seed = BitConverter.ToInt32(blob, 0);
  byte[] sbox = new byte[256];
  int n = seed;
  for (int i = 0; i < 256; i++)
  {
      sbox[i] = (byte)(blob[4 + i] ^ (n & 0xFF));
      n = unchecked(n * 47);
  }
  // Result: valid 0..255 permutation with CRC32 == 0xF9C38A6D
  ```
- Note: `cps.dll` exports `compress` and `gojyvasdax` (renamed `uncompress`).

---

## 5. Using `grftool` (Actual Working Tool)

Source and key live in [`../tools/grftool/`](../tools/grftool/) (`.NET` C# project, self-contained `Program.cs` + `rore_grf_key.bin`).

```powershell
cd servers\rore-rewrite\tools\grftool

# 1) Verify unencrypted entries in a GRF
dotnet run -- verify "C:\path\to\RoRe_v6\data.grf"

# 2) Verify ciphered entries (Gravity DES / GRF Editor PRGA)
dotnet run -- verifycrypt "C:\path\to\RoRe_v6\data.grf" 200
dotnet run -- verifycrypt "C:\path\to\RoRe_v6\retro_data.grf" 200

# 3) Search for files inside a GRF
dotnet run -- find "C:\path\to\RoRe_v6\data.grf" iteminfo

# 4) Extract a single file
dotnet run -- get "C:\path\to\RoRe_v6\data.grf" "data\iz_int03.gat" "out\iz_int03.gat"

# 5) Extract matching files to a directory
dotnet run -- extract "C:\path\to\RoRe_v6\retro_patch.grf" "out_patch"

# 6) Serve decrypted GRF assets over local HTTP (optional asset inspection)
dotnet run -- serve "C:\path\to\RoRe_v6\retro_route.grf" "C:\path\to\RoRe_v6\retro_patch.grf" "C:\path\to\RoRe_v6\retro_data.grf" "C:\path\to\RoRe_v6\retro_costume.grf" "C:\path\to\RoRe_v6\retro_palette.grf" "C:\path\to\RoRe_v6\data.grf" --port 8123
```
