# Eternal-Origin (`eternal-origin`) — Case Study

> **Target:** Eternal-Origin (`Rag.exe` [Ragexe RE `2025-07-16` / `PACKETVER 20250716`] + `PlayGuard.dll` + disguised `map_cache.grf`)
> **Verified Against Live Folder & Patcher Feed:** `<CLIENT_DIR>` (`Eternal-Origin`, 2026-12-01, local `rag.dat = 25` / remote **Patch 26 `0x1A`** content-only — updates `System\itemInfo_true.lub` & GRF Hash `A`)
> **Scope:** `PlayGuard.dll` (`0x556x` side-channel protocol, `identity`, `HWID`, `0x5561` proof + 12-18 s re-send, `PGAS`, `PG-C=`, `moniter_ws`), `map_cache.grf` (`Hwban-V3`), `PACKETVER 20250716`, GRF v2 case study, and `rag.dat` decoding.

---

## 1. Quick Navigation

| Topic | Page |
|---|---|
| **PlayGuard (`0x556x` Protocol), HWID & `Hwban-V3`** (`PACKETVER 20250716`, full Login→Char→Map flow, `0x5560..0x5568`, `identity` derivation, `HWID`/`session_key`/`0x5561` formulas, `PGAS`, `PG-C=`, `moniter_ws`, `map_cache.grf`, and `0x6F3D` / `.31:25603` corrections) | [`playguard/01-playguard-and-hwban.md`](playguard/01-playguard-and-hwban.md) |
| **OpenKore Integration** (`eoPlayGuard`, `XKore 0`, live-tested) | [`playguard/02-openkore-integration.md`](playguard/02-openkore-integration.md) |
| **GRF Case Study & PlayGuard GRF Hash Challenge** (`ro-patch`/`ro-main` plain zlib, `data.grf`/`ro-style.grf` CRC `0x25F7D264` WinLicense boundary, known-plaintext keystream attack, `0x5564 → 0x5567`) | [`grf/grf-case-study.md`](grf/grf-case-study.md) |
| Curated Real Tools (`grf_table.py`, `eo_grfhash.py`, OpenKore package, `eo_hwid.py`, `make_spoof_hwid.py`, `make_block1.py`, `compare_packets.py`, `capture_oob.ps1`) | [`tools/README.md`](tools/README.md) |

---

## 2. Verified Target Identity & Endpoints (2026-12-01, Patch 25 Local / Patch 26 Remote)

| File | Size | SHA-256 (prefix) | Role / Observation |
|---|---:|---|---|
| `Rag.exe` | `29,730,816 B` | `324f43cf09b2f649…` | Packed with **WinLicense/Themida** (`.winlice`, `.boot`, `.nemo`, `TimeDateStamp = 0`); Debug Dir `1752109607` → **Ragexe RE `2025-07-16`** |
| `PlayGuard.dll` | `3,736,064 B` | `dfc32490261f2864…` | Unpacked PE32 (`0x70500000`), hooks `ws2_32`, `0x556x` side-channel frames, `PGAS`, monitor (`168.222.60.37:8080`) |
| `map_cache.grf` | `1,339,392 B` | `e31072f6a3af2d51…` | **NOT a GRF** — disguised PE32 DLL (`_DllMain@12`, PDB `Maya-Sv-DLL Hwban-V3`), 4×32 B HWID + TPM/VM + `screenshot.enc` (`168.222.20.58:8080`) |
| `bind.dll` | `183,296 B` | `73d5fc52ed3e956e…` | Plain zlib (`compress`, `compress2`, `uncompress`) — **no GRF key** |
| `DATA.INI` | `51 B` | `1aeb61755e20a450…` | `[Data] 1=ro-patch.grf, 2=ro-main.grf, 3=data.grf` |
| `rag.dat` | `49 B` | — | 10 B prefix + zlib (local `patch_id = 0x19` = **25**, remote head `0x1A` = **26**, Thor Patcher status file) |
| `ro-map.grf` | `853,403 B` | `308abb24c4d0afa6…` | Updated by Patch 23 (`62 B → 853,403 B`, 4 records; unchanged through Patch 26) |
| `System\itemInfo_true.lub` | `19,461,319 B` | `848d0877ed0ddee3…` | Updated by **Patch 26** (`99eternal291169.thor`) — moves GRF hash `A` to `3a3135c1…9548` |

| Role | Endpoint | Evidence |
|---|---|---|
| Login / Char / Map | `168.222.60.40:{6900, 6121, 5121}` | `PROVEN (Live)` — plaintext `data\bind_ip.xml` + live login/char/map captures |
| Assist HTTP | `168.222.60.40:3000` | `PROVEN (Live)` (`/userconfig/load`, `/charconfig/load`) |
| PlayGuard Monitor | `168.222.60.37:8080` | `PROVEN (Binary + Live)` (`GET /ws?user=<account>`, `POST /screenshot`; `moniter_shot` server-on-demand → `moniter.enc`) |
| Hwban V3 (`map_cache.grf`) | `168.222.20.58:8080` | `PROVEN (Binary)` (`ws://{}:{}/ws?user={}`, `POST /screenshot`; startup worker `0x10004F10` → 4×32 B HWID + `screenshot.enc`) |

---

## 3. Research Status Matrix

| Subsystem | Status | Notes |
|---|---|---|
| Client Build / `PACKETVER` | `PROVEN (Binary + Live)` | Debug `TimeDateStamp = 1752109607` + `Ragexe.pdb` → **Ragexe RE `2025-07-16`** (`PACKETVER 20250716`) |
| GRF v2 File Tables (All GRFs) | `PROVEN (Offline)` | Standard 46 B v2 header + plain zlib table (`grf_table.py`) |
| `ro-patch.grf` & `ro-main.grf` Content | `PROVEN (Offline)` | **Plain zlib** (`78 01` / `78 da`) — fully extractable (`data\bind_ip.xml` readable) |
| `data.grf` & `ro-style.grf` Content | `PARTIAL (Keystream)` | GRF Editor PRGA (`__encryption.info` CRC32 `0x25F7D264`); key sits inside WinLicense `.nemo` VM; `clientinfo.xml` + 18 entries decrypted via known-plaintext `ks79` |
| `rag.dat` (`49 B`) | `PROVEN (Offline)` | `zlib.decompress(raw[10:], 15)` → local `patch_id = 0x19` (25), remote head `0x1A` (26) |
| PlayGuard `identity` (`0x70536F50`) | `PROVEN (Binary)` | Closed-form expansion from `.rdata` `0x70738B60/70/78` → `x85OQnUg…ZS5PDR6` |
| PlayGuard `0x5564 → 0x5567` GRF Hash | `PROVEN (Binary + Live)` | 138 B (`0x8A`) reply; Patch 26 `A = 3a3135c1…9548` (was Patch 25 `2df4e0d4…1f703`, Patch 23 `5928eefa…d1b`, Patch 21 `dc3fc602…83af`) |
| PlayGuard `0x5560` Login Preauth (`209 B`) | `PROVEN (Binary + Live)` | Builder `0x70527700`: HWID + `R/A/B` + SHA-256(`PlayGuard.dll`) + `"P0T2"` SHA-256 + `report_only` flag (`+0xD0`) |
| PlayGuard `0x5562` / `0x5561` / `0x5568` | `PROVEN (Binary + Live)` | `0x5562` embedded at `0x0283+0x12`; `session_key` (`"PLAYSYNC"`), `0x5561` (`"SYNC"`), `0x5568` (`"SPEC"`) all solved; **confirmed NO RO game-packet encryption** |
| PlayGuard `HWID` (`0x705252D0`) | `PROVEN (Binary + Live)` | 5-field SHA-256 (`VOL8\|MACS\|MACHINE_GUID\|NOSMBIOS\|CPU`); single best-scored adapter (`0x70552320`); SMBIOS falls through to `NOSMBIOS` (`0x70526231`) |
| OpenKore Integration (`eoPlayGuard`) | `PROVEN (Live)` login->map; `PROVEN (Binary / Offline)` screencap responder | Full login -> char -> map with synthetic HWID + fake `profile_*`; `0x0BF6 -1`; OOB monitor/assist helper answers `screencap` with a black AES-256-GCM `moniter.enc` (mock-tested, live acceptance not yet observed) |
| `PGAS`, `PG-C=`, `moniter_ws`, `Assist`, `map_cache.grf` | `PROVEN (Binary)` | `playguard_assist.dat` (28 B `PGAS`), `PG-C=` (40×7 table, no HWID), `moniter.enc` / `screenshot.enc` (**AES-256-GCM** keys + `nonce‖tag‖ct` layout recovered), Assist = UI settings sync, `map_cache.grf` = startup worker |

---

## 4. Follow-Up Patcher Audit: Patches 24–26 (`0x18`–`0x1A`, 2026-11-29 / 2026-12-01) — Content-Only (GRF Hash `A` Updated)

> **Status:** `PROVEN (Offline / Thor Feed + xxh3_128)` — Verified read-only via [`guides/patcher/check_patcher.py`](../../guides/patcher/check_patcher.py) against `http://file1.serveftp.net/eternal/plist.txt` and `eo_grfhash.py` `xxh3_128` formula.
> **Shield / Binary Impact:** **NONE.** `PlayGuard.dll` (`dfc32490…`), `Rag.exe` (`324f43cf…`), `map_cache.grf` (`e31072f6…`), and all 7 GRFs are **100% unchanged**.
> **PlayGuard GRF Hash `A` Impact:** **CHANGED.** Patches 24–26 replace `System\itemInfo_true.lub` (entry #8 in the 9-file `0x5564 → 0x5567` hash list), so `grf_a` in [`eoPlayGuard/config.txt`](tools/openkore/eoPlayGuard/config.txt) must be updated to Patch 26's value.

| Patch ID | Archive (`.thor`) | `.thor` Size / SHA-256 | Payload | Payload Size / SHA-256 | Resulting PlayGuard `grf_a` (`0x5567`) |
|---|---|---:|---|---:|---|
| **23** (`0x17`) | `96eternal261169.thor` | — | `System\itemInfo_true.lub` | `19,461,242 B` `4692d7d295cfb3bb…` | `5928eefa0f7af4e29123882b0c29ebbff513b357a475bde06e7d6d259d06ed1b` |
| **24** (`0x18`) | `97eternal261169.thor` | `1,803,077 B` `78be1d278488acbb…` | `[root] System\itemInfo_true.lub` | `19,462,147 B` `19d6473fe37e6ce5…` | `a1f855642567dd941a53f96dec7e672b15649f6d66652ae159cb299b5fe441a0` |
| **25** (`0x19`, local) | `98eternal261169.thor` | `1,803,077 B` `27b322dc9c78c157…` | `[root] System\itemInfo_true.lub` | `19,462,147 B` `791796580a698da7…` | `2df4e0d4c8ef55d94ea5c9283785bb15b7436c09c83e6330903b0debead1f703` |
| **26** (`0x1A`, head) | `99eternal291169.thor` | `1,802,877 B` `b776cd6addd7078d…` | `[root] System\itemInfo_true.lub` | `19,461,319 B` `848d0877ed0ddee3…` | **`3a3135c1d5989f10685357d7422f515e6fbeda33cdc7d84c01eafc58319b9548`** |

### Discovery Trail (Patches 24–26)

| Subsystem | Search Anchor Used | Found At | Observed | Conclusion & Verification |
|---|---|---|---|---|
| Patcher Feed | `ELY\x00` overlay in `Eternal Patcher.exe` | `http://file1.serveftp.net/eternal/plist.txt` | Head moved `23 → 25 → 26` (`99eternal291169.thor`); local `rag.dat = 25` | 1 new patch above local `rag.dat = 25` (`PROVEN (Offline)`) |
| `.thor` Payloads | `check_patcher.py --inspect` (in-memory) | `http://file1.serveftp.net/eternal/data/99eternal291169.thor` | Single entry `[root] System\itemInfo_true.lub` (`19,461,319 B`, `848d0877…`) | Content-only; zero DLL/EXE/GRF changes (`PROVEN (Offline)`) |
| `0x5564 → 0x5567` `grf_a` | `xxh3_128` over 9-file list (`eo_grfhash.py`) | Local 8 files + extracted `itemInfo_true.lub` | Local baseline reproduced Patch 25 `2df4e0d4…1f703`; Patch 26 yields `3a3135c1…9548` | Updated [`eoPlayGuard/config.txt`](tools/openkore/eoPlayGuard/config.txt) (`PROVEN (Offline)`) |
