# Rune Classic GRF Decryption & Extraction Guide

> **Status:** `PROVEN (Offline)` — Verified directly against live `C:\Users\glitz\OneDrive\Desktop\Rune-Ro` on **2026-11-25** (`data.grf`, `patch.grf`, `gepard.grf`, `cps.dll`).
> **Key Breakthrough (Updated 2026-11-25):** Earlier notes recovered the 256-byte S-box from an 802 MB process memory dump (`perm_183`). Direct binary verification proved that **`Rune-Ro\cps.dll` stores the exact 260-byte obfuscated S-box at file offset `0x296A4`**, so the key can be extracted **100% statically offline** without ever running the game or taking a memory dump.

---

## 1. GRF Inventory & Priority Order

`DATA.INI` contains only `[Data]`; the client loads GRFs in the hardcoded priority order **`patch.grf` → `gepard.grf` → `data.grf`**.

| GRF File | Version | Size | Table Ptr (`@0x1E`) | Header Count (`@0x26`) | Raw Files (`flags&1`) | Content Encryption |
|---|---|---:|---:|---:|---:|---|
| `patch.grf` | **v2** (`0x200`) | `15,677,810 B` | `0xEF15D8` | 470 | **463** | **RC4-PRGA + zlib** |
| `gepard.grf` | **v2** (`0x200`) | `25,774,137 B` | `0x1892750` | 608 | **594** | **Plain zlib (unencrypted)** |
| `data.grf` | **v2** (`0x200`) | `3,934,000,319 B` | `0xEA3D4CB8` | 207,453 | **207,446** | **RC4-PRGA + zlib** |

> **Pitfall — Never use `GRF.dll`'s entry dictionary:** `GRF.dll` decodes CP949 Korean filenames as UTF-8, collapsing distinct names into `U+FFFD` and losing ~64,000 entries (`143,253` vs `207,446` in `data.grf`). Always parse the raw zlib file table at `fileTableOffset + 46` directly.

---

## 2. Container & File Table Layout (GRF v2)

All three GRFs use the standard 46-byte (`0x2E`) GRF 2.0 header:
- `[0x00:0x10]` Magic `"Master of Magic\0"`
- `[0x10:0x1E]` Header key `01 02 .. 0E`
- `[0x1E:0x22]` `u32le fileTableOffset` (relative to `0x2E`)
- `[0x26:0x2A]` `u32le entryCount` (includes folder entries)
- `[0x2A:0x2E]` `u32le version = 0x200`

At **`fileTableOffset + 46`**:
```text
u32le tableSizeCompressed
u32le tableSizeUncompressed
<plain zlib stream>   (NOT encrypted, NOT RLE)
```
Each record in the inflated table:
```text
filename\0 (CP949) + comp(u32) + align(u32) + dec(u32) + flags(u8) + offset(u32)
# Exact file offset of entry data = offset + 46
```

---

## 3. S-Box Recovery (Static from `cps.dll` — No Memory Dump Needed)

- **Location:** `Rune-Ro\cps.dll` (`176,128 B`, SHA-256 `2df4d0f804573f6d…`) at file offset **`0x296A4`**, length **260 bytes** (`int32le seed` + 256 obfuscated S-box bytes).
- **Static Extraction Formula (same `*47` obfuscation used by RoRe's `cps.dll`):**
  ```python
  import hashlib, struct
  from pathlib import Path

  cps = Path(r"C:\Users\glitz\OneDrive\Desktop\Rune-Ro\cps.dll").read_bytes()
  blob = cps[0x296A4 : 0x296A4 + 260]
  n = struct.unpack_from("<i", blob, 0)[0] & 0xFFFFFFFF
  sbox = bytearray(256)
  for i in range(256):
      sbox[i] = blob[4 + i] ^ (n & 0xFF)
      n = (n * 47) & 0xFFFFFFFF
  # Output matches tools/grftool/rune_grf_sbox.bin byte-for-byte:
  # SHA-256 = 5ADE947125458B44A63D4F2DB24F6AB507E3CB38F5433CEA25962456100077BB
  ```
- **Pre-extracted S-box:** [`../tools/grftool/rune_grf_sbox.bin`](../tools/grftool/rune_grf_sbox.bin) (256-byte `0..255` permutation).
- **Correction / Dead Ends:** `key.dat` (256 B, only 75 unique bytes) and `key2.dat` (256 B permutation) in `Rune-Ro\` are **NOT** the GRF S-box.

---

## 4. Entry Decryption Cipher (GRF Editor RC4-PRGA)

For every entry in `data.grf` and `patch.grf`, read `size_compressed` bytes at `offset + 46`, run RC4-PRGA initialized with **`i = size_decompressed & 0xFF`** and **`j = 0`**, then inflate with zlib:

```python
import zlib

def decrypt_rune_entry(sbox: bytes, size_decompressed: int, encrypted: bytes) -> bytes:
    a = bytearray(sbox)
    i = size_decompressed & 0xFF
    j = 0
    plain = bytearray(len(encrypted))
    for k, b in enumerate(encrypted):
        i = (i + 1) & 0xFF
        j = (j + a[i]) & 0xFF
        a[i], a[j] = a[j], a[i]
        plain[k] = b ^ a[(a[i] + a[j]) & 0xFF]
    data = zlib.decompress(plain)
    assert len(data) == size_decompressed
    return data
```

### Empirical Verification on Live `Rune-Ro` (2026-11-25)
- `data.grf`: **40/40** random entries PASS; `data\sprite\cursors.spr` (`3,591 B` → `15,259 B`, head `53 50 01 02`).
- `patch.grf`: **40/40** random entries PASS; `System\Rune\itemInfo_true.lua` (`1,764,031 B` → `19,080,709 B`, head `2d 2d 20 4f 72 69 67 69` = `-- Origi`).
- `gepard.grf`: **40/40** random entries PASS (plain zlib, no PRGA).

---

## 5. Character Encoding Rules (Important for Tools & Viewers)

- **GRF filenames:** Stored in **CP949 (EUC-KR)**. Index both Unicode CP949 and Latin-1 (`Encoding.Latin1.GetString(rawBytes)`) views so path lookups match roBrowser's built-in Latin-1 path constants.
- **Text contents (Thai client):** `data\msgstringtable.txt`, chat, NPC text, and item display names are **CP874 (`windows-874`)**, even though `clientinfo.xml` says `euc-kr`.
- **Resource paths inside Lua/tables (`*resnametable.txt`, `System/Rune/itemInfo_true.lua`):** Decode as `windows-1252` (Latin-1 view of CP949), **not** CP874. Do **not** transcode `.lub` bytecode files.

---

## 6. `.craft` Patch Container Format (Reference)

`Rune Patcher.exe` (.NET Costura) uses the standard Sitecraft Studio / CraftMaker `.craft` container (`"CRAF" || salt[16] || iv[16] || AES-256-CBC(PKCS7)`, `PBKDF2-HMAC-SHA1` 10,000 iterations with default `CraftCrypto.MASTER_PASSWORD`). Observed `.craft` patches carry loose Lua/UI files (`targetGrf: ""`), never the GRF S-box.

For the full binary layout, key-recovery steps, and extraction CLI (`craft_extract.py`), see the shared guide: [`shields/patcher/02-craftmaker-craft-format.md`](../../../shields/patcher/02-craftmaker-craft-format.md).

---

## 7. Using `grftool` (Actual Working Tool)

Source and S-box live in [`../tools/grftool/`](../tools/grftool/) (`.NET 10` C# project).

```powershell
cd servers\rune-classic\tools\grftool

# 1) Search inside data.grf
dotnet run -- find "C:\Users\glitz\OneDrive\Desktop\Rune-Ro\data.grf" "cursors.spr"

# 2) Extract & decrypt a single file
dotnet run -- get "C:\Users\glitz\OneDrive\Desktop\Rune-Ro\data.grf" "cursors.spr" "out\cursors.spr"

# 3) Extract & decrypt every entry in a GRF
dotnet run -- extract "C:\Users\glitz\OneDrive\Desktop\Rune-Ro\patch.grf" "out\patch_extracted"

# 4) Serve decrypted GRFs over HTTP (priority: patch -> gepard -> data)
dotnet run -- serve `
  "C:\Users\glitz\OneDrive\Desktop\Rune-Ro\patch.grf" `
  "C:\Users\glitz\OneDrive\Desktop\Rune-Ro\gepard.grf" `
  "C:\Users\glitz\OneDrive\Desktop\Rune-Ro\data.grf" `
  --sbox rune_grf_sbox.bin --port 8080
```
