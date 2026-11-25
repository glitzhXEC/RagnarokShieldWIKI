# Eternal-Origin (`eternal-origin`) — Case Study

> **Target:** Eternal-Origin (`Rag.exe` + `PlayGuard.dll` + disguised `map_cache.grf`)
> **Verified Against Live Folder:** `C:\Users\glitz\OneDrive\Desktop\Eternal-Origin` (2026-11-26, `rag.dat` `patch_id = 0x15` = 21)
> **Scope:** GRF v2 case study (plain vs WinLicense-blocked GRF Editor PRGA), `map_cache.grf` disguised PE, `rag.dat` decoding, and `PlayGuard.dll` `0x5564 → 0x5567` GRF hash challenge.

---

## 1. Quick Navigation

| Topic | Page |
|---|---|
| **GRF Case Study & PlayGuard GRF Hash Challenge** (`ro-patch`/`ro-main` plain zlib, `data.grf`/`ro-style.grf` CRC `0x25F7D264` WinLicense boundary, `map_cache.grf` PE32, `0x5564 → 0x5567`) | [`grf/grf-case-study.md`](grf/grf-case-study.md) |
| Curated Real Tools (`grf_table.py`, `eo_grfhash.py`) | [`tools/README.md`](tools/README.md) |

---

## 2. Verified Target Identity & Endpoints (2026-11-26)

| File | Size | SHA-256 (prefix) | Role / Observation |
|---|---:|---|---|
| `Rag.exe` | `29,730,816 B` | `324f43cf09b2f649…` | Packed with **WinLicense/Themida** (`.winlice`, `.boot`, `.nemo`, `TimeDateStamp = 0`); `.nemo` loads `map_cache.grf` & `PlayGuard.dll` |
| `PlayGuard.dll` | `3,736,064 B` | `dfc32490261f2864…` | Unpacked PE32 (`0x70500000`), hooks `ws2_32`, runs `0x5564 → 0x5567` GRF hash challenge, monitor/screenshot (`168.222.60.37`) |
| `map_cache.grf` | `1,339,392 B` | `e31072f6a3af2d51…` | **NOT a GRF** — disguised PE32 DLL (`_DllMain@12`, PDB `Maya-Sv-DLL Hwban-V3`), TPM/VM detection & screenshot (`168.222.20.58`) |
| `bind.dll` | `183,296 B` | `73d5fc52ed3e956e…` | Plain zlib (`compress`, `compress2`, `uncompress`) — **no GRF key** |
| `DATA.INI` | `51 B` | `1aeb61755e20a450…` | `[Data] 1=ro-patch.grf, 2=ro-main.grf, 3=data.grf` |
| `rag.dat` | `49 B` | `af227bce6cb6ca45…` | 10 B gzip header + zlib (`patch_id = 0x15` = **21**, Thor Patcher status file) |

| Role | Endpoint | Evidence |
|---|---|---|
| Login | `168.222.60.40:6900` | `PROVEN` — plaintext `data\bind_ip.xml` in `ro-patch.grf` + live capture |
| Char / Map | `168.222.60.40:6121` / `:5121` | `DERIVED` — PlayGuard allowlist + map port pin `5121` |
| PlayGuard Monitor | `168.222.60.37` | `OBSERVED` (`moniter_ws` / `moniter.enc`) |
| Hwban V3 (`map_cache.grf`) | `168.222.20.58` | `OBSERVED` (`screenshot.enc`) |

---

## 3. Research Status Matrix

| Subsystem | Status | Notes |
|---|---|---|
| GRF v2 File Tables (All GRFs) | `PROVEN (Offline)` | Standard 46 B v2 header + plain zlib table (`grf_table.py`) |
| `ro-patch.grf` & `ro-main.grf` Content | `PROVEN (Offline)` | **Plain zlib** (`78 01` / `78 da`) — fully extractable (`data\bind_ip.xml` readable) |
| `data.grf` & `ro-style.grf` Content | `BLOCKED (Static)` | GRF Editor PRGA (`__encryption.info` CRC32 `0x25F7D264`); no `cps.dll`; key sits inside WinLicense/Themida `.nemo` VM in `Rag.exe` |
| `rag.dat` (`49 B`) | `PROVEN (Offline)` | `zlib.decompress(raw[10:], 15)` → `patch_id = 0x15` (21) |
| PlayGuard `0x5564 → 0x5567` GRF Hash Challenge | `PROVEN (Binary + Live)` | 138 B (`0x8A`) reply reproduced byte-for-byte on 5/5 live exchanges (`eo_grfhash.py`) |
| PlayGuard `session_key` / `login_preauth` | `OPEN` | Next static target on unpacked `PlayGuard.dll` (`0x70586F6D`, `0x237B55`) |
