# Eternal-Origin — GRF Case Study & PlayGuard GRF Hash Challenge

> **Status:** `PROVEN (Binary / Offline)` — Verified directly against live `Eternal-Origin` client files (initial audit **2026-11-26**; re-verified through **Patch 26 `0x1A`** on **2026-12-01**).
> **Why This Case Matters:** Unlike `RoRe` and `Rune Classic` (which ship their GRF Editor S-box in an unpacked `cps.dll`), Eternal-Origin embeds its GRF Editor PRGA decryptor inside a **WinLicense/Themida-packed `Rag.exe`**. This page documents what **is** readable statically, where the **static boundary** sits, and how to reproduce the **PlayGuard `0x5564 → 0x5567` GRF hash challenge** offline without needing to decrypt `data.grf`.

---

## 1. GRF Inventory (`DATA.INI` + Live Disk Verification)

`DATA.INI`:
```ini
[Data]
1=ro-patch.grf
2=ro-main.grf
3=data.grf
```

| File | Version | Size | Raw Files (`flags&1`) | First 2 Bytes | `__encryption.info` CRC32 | Status |
|---|---|---:|---:|---|---|---|
| `ro-patch.grf` | **v2** (`0x200`) | `46,316,160 B` | **1,452** | `78 01` | None | **Readable (Plain zlib)** — contains plaintext `data\bind_ip.xml` (`168.222.60.40:6900`) |
| `ro-main.grf` | **v2** (`0x200`) | `291,509,106 B` | **28,294** | `78 01` | None | **Readable (Plain zlib)** |
| `ro-costume.grf` / `ro-exclusive.grf` | **v2** (`0x200`) | `62 B` | **0** | — | None | Empty 62-byte stub GRFs |
| `ro-map.grf` | **v2** (`0x200`) | `853,403 B` | **4** | `78 01` | None | Updated at Patch 23 (was 62 B stub at Patch 21; unchanged through Patch 26) |
| `data.grf` | **v2** (`0x200`) | `4,095,619,254 B` | **222,554** *(223,073 records incl. folders)* | `0f ec` | **`0x25F7D264`** | **Table readable; content BLOCKED** (GRF Editor PRGA) |
| `ro-style.grf` | **v2** (`0x200`) | `260,183,795 B` | **426,571** | `0f 71` | **`0x25F7D264`** | **Table readable; content BLOCKED** (same PRGA key as `data.grf`) |
| `map_cache.grf` | **PE32 (`MZ`)** | `1,339,392 B` | — | `4d 5a` | — | **NOT a GRF!** Disguised PE32 DLL (`Maya-Sv-DLL Hwban-V3`, export `_DllMain@12`) |

> **Pitfall:** Always check the first 16 bytes before assuming a `.grf` is an archive — `map_cache.grf` is a disguised anti-cheat DLL (`MZ`) loaded by `Rag.exe`'s `.nemo` section.

---

## 2. GRF v2 Format & Table Verification (`PROVEN`)

All real GRFs use the standard 46-byte (`0x2E`) GRF 2.0 header (`"Master of Magic\0"`, key `01..0E`, `u32le table_ptr` at `0x1E` relative to `0x2E`, `version = 0x200` at `0x2A`).
- The file table at `table_ptr + 0x2E` is **plain zlib** (`78 9c`) on every archive — filenames, sizes, and offsets are readable with zero keys via [`../tools/python/grf_table.py`](../tools/python/grf_table.py).
- `data\clientinfo.xml` sits inside `data.grf` (`offset = 78,685,688`, `comp = 73`, `dec = 79`), encrypted — **not needed** for login because `ro-patch.grf` ships plaintext `data\bind_ip.xml` (`168.222.60.40:6900`).

---

## 3. Why `data.grf` & `ro-style.grf` Are Blocked Statically (Cross-Server Comparison)

Both `data.grf` and `ro-style.grf` carry `__encryption.info` (`zlib` → 4-byte `u32le` = **`0x25F7D264`**), which is GRF Editor's standard whole-file RC4-PRGA encryption (`CRC32` of the 256-byte permutation S-box — **not** a KDF).

| Server | Cipher | `__encryption.info` CRC32 | Where the 256-Byte S-Box Lives | Static Key Recovery |
|---|---|---|---|---|
| **RoRe** (`rore-rewrite`) | GRF Editor PRGA | `0xF9C38A6D` | Unpacked `cps.dll` @ `0x296A4` (`*47` obfuscated) | **SOLVED** (instant) |
| **Rune Classic** (`rune-classic`) | GRF Editor PRGA | `0x4C7EDA79` | Unpacked `cps.dll` @ `0x296A4` (`*47` obfuscated) | **SOLVED** (instant) |
| **Eternal-Origin** (`eternal-origin`) | GRF Editor PRGA | **`0x25F7D264`** | **No `cps.dll`**; `Rag.exe` (`0xA8AC80` → `0xDBDB80` → `.nemo` VM `0x241AF7C`, WinLicense/Themida) | **BLOCKED** |

### Negative Evidence Confirmed (Do Not Repeat These Dead Ends)
- `bind.dll` (`183,296 B`) is plain zlib (`compress`/`compress2`/`uncompress`) with no GRF key.
- `keyhunt` / `keyhunt2` (verbatim, `*17`, `*47`) across every shipped binary (`Rag.exe`, `PlayGuard.dll`, `map_cache.grf`, `patcher.dll`, `bind.dll`, SDK DLLs) found **0 matches** for CRC `0x25F7D264`.
- The public 4.1 GB RAR ships the exact same `Rag.exe` (`CRC32 = 0xE9A32C51`) and no `cps.dll` / `.grfkey`.
- The Thor Patcher (`http://file1.serveftp.net/eternal/`, 26 plaintext `.thor` patches as of 2026-12-01) never ships a GRF key.
- A CRC-only hit at `Rag.exe` offset `0x200930` (`seed = 0xA068006A`, `mul = 17`) has only 133 unique bytes (not a 0..255 permutation) — confirmed CRC32 collision, not the key.

---

## 3.1 Known-Plaintext Keystream Attack (`PROVEN` — Decrypt Without the S-Box)

Because GRF Editor PRGA initializes **`i0 = size_decompressed & 0xFF`**, **`j0 = 0`** and never mixes the filename or offset into the stream, **every file sharing the same `size_decompressed % 256` uses the exact same keystream**.

### Verified Proof (`alignment 79`: `bar_01.rsm` → `clientinfo.xml` + 17 files)
1. `data\model\prontera_re\bar_01.rsm` exists in both `ro-patch.grf` (plain zlib, `comp=334, dec=847`) and `data.grf` (encrypted, `comp=334, dec=847`). Note `847 % 256 == 79`.
2. Inflate `bar_01.rsm` from `ro-patch.grf`, then recompress with **`zlib.compressobj(level=6, method=DEFLATED, wbits=15, memLevel=2)`** → exact `334`-byte pre-encryption zlib stream.
3. XOR with `data.grf`'s 334-byte ciphertext → **334-byte keystream `ks79`** (`SHA-256 = 9c6b8149…2cfe2a`).
4. XOR `ks79[:73]` with `data\clientinfo.xml` (`dec=79`, `79 % 256 == 79`) and inflate →
   ```xml
   <?xml version="1.0" encoding="euc-kr" ?>

   <no_free_server></no_free_server>
   ```
   *(Confirms `clientinfo.xml` in `data.grf` is a dummy stub; real server list is `data\bind_ip.xml` in `ro-patch.grf`.)*
5. Cross-check: **18/18** entries in `data.grf` with `dec % 256 == 79` and `comp <= 334` decrypt and inflate cleanly (`bad = 0`).

### Where to Source Known Plaintext (For Other Alignments `0..255`)
1. **Unencrypted GRFs in the same client:** `ro-patch.grf` and `ro-main.grf` (any duplicate file also in `data.grf` or `ro-style.grf`).
2. **Decrypted standard kRO `data.grf` from other servers (e.g. RoRe or Rune Classic):** Most base RO assets (`.gat`, `.gnd`, `.rsw`, `.spr`, `.act`, `.rsm`, `.bmp`, `.wav`) are byte-for-byte identical across servers. Matching **one large known kRO file per alignment (`0..255`)** recovers keystreams for all 256 alignments without ever needing the S-box or unpacking WinLicense!
3. **Plaintext `.thor` patches / loose client files:** Files shipped in `System/` or `data/` that also appear inside an encrypted GRF.

*(Always match the exact zlib compression parameters — `level=6, memLevel=2` here — so the recompressed byte length equals `data.grf`'s `SizeCompressed` before XORing.)*

---

## 4. `rag.dat` Decoding (`PROVEN`)

`rag.dat` (`49 B`) uses the exact same quirky Thor Patcher layout as RoRe's `rore.dat`: a **10-byte gzip header followed by a standard zlib stream (`78 9c`)**:
```python
import zlib
from pathlib import Path
rd = Path(r"<CLIENT_DIR>\rag.dat").read_bytes()
print(zlib.decompress(rd[10:], 15))
# -> b'\n\x00\x03Sys\x03\x00\x08patch_id\x00\x00\x00\x19\x00\x00'  (patch_id = 0x19 = 25 local; remote head 0x1A = 26)
```
It is purely the Thor Patcher status file (matching the patch count in `plist.txt`), **not** a login token.

---

## 5. PlayGuard GRF Hash Challenge (`0x5564 → 0x5567`) — `SOLVED (5/5 Live)`

Even though `data.grf` is encrypted, **PlayGuard's in-band GRF integrity check (`0x5564`) hashes raw file bytes on disk** — so it is **100% solvable offline** without decrypting `data.grf`!

### Wire Protocol
- **Request (`S→C`, 16 bytes):** `64 55 10 00 | nonceA (u32le) | nonceB (u32le) | C (u32le, Unix server time)`
- **Response (`C→S`, 138 bytes / `0x8A`, buffer cap `0xA0`):**
  ```text
  67 55 8A 00 | A (64 ASCII hex) | 0x00 | B (64 ASCII hex) | 0x00 | C (u32le)
  ```

### Exact Formula (`PROVEN` byte-for-byte on 5/5 live exchanges)
1. Hash these **9 files** in exact order (table `PlayGuard!0x7074E620`):
   `data.grf`, `ro-costume.grf`, `ro-exclusive.grf`, `ro-main.grf`, `ro-map.grf`, `ro-patch.grf`, `ro-style.grf`, `System\itemInfo_true.lub`, `System\Monster_Size_Effect_new.lub`
2. For each file, compute **`v_i = int.from_bytes(xxh3_128(file).digest()[:8], "big")`** (`PlayGuard!0x705A9FD0`).
3. **`A = sha256("".join(str(v_i) for v_i in values)).hexdigest()`** (`3a3135c1d5989f10685357d7422f515e6fbeda33cdc7d84c01eafc58319b9548` on **Patch 26**; was `2df4e0d4…f703` on Patch 25, `5928eefa…d1b` on Patch 23, `dc3fc602…83af` on Patch 21).
4. **`B = sha256(hmac_sha256(identity, str(C) + A)).hexdigest()`** where `identity` is the 64-byte string decoded by `PlayGuard!0x70536F50` (`x85OQnUg…ZS5PDR6`, embedded in [`../tools/python/eo_grfhash.py`](../tools/python/eo_grfhash.py)).

### Reproduce Offline
```powershell
python servers\eternal-origin\tools\python\eo_grfhash.py --selftest
python servers\eternal-origin\tools\python\eo_grfhash.py --target "<CLIENT_DIR>" --request 6455100026040a33d1ff51f84112076b
```
