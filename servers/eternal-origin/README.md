# Eternal-Origin (`eternal-origin`) — Case Study

> **Target:** Eternal-Origin (`Rag.exe` [Ragexe RE `2025-07-16` / `PACKETVER 20250716`] + `PlayGuard.dll` + disguised `map_cache.grf`)
> **Verified Against Live Folder:** `C:\Users\glitz\OneDrive\Desktop\Eternal-Origin` (2026-11-26, `rag.dat` `patch_id = 0x15` = 21)
> **Scope:** `PlayGuard.dll` (`0x556x` side-channel protocol, `PG-C=`, `moniter_ws`), `map_cache.grf` (`Hwban-V3`), `PACKETVER 20250716`, GRF v2 case study, and `rag.dat` decoding.

---

## 1. Quick Navigation

| Topic | Page |
|---|---|
| **PlayGuard (`0x556x` Protocol) & `Hwban-V3` (`map_cache.grf`)** (`PACKETVER 20250716`, `0x5560`/`0x5562`/`0x5564`/`0x5565`/`0x5567`/`0x5568`, no RO packet encryption, `PG-C=`, `moniter_ws`, `map_cache.grf` startup worker) | [`playguard/01-playguard-and-hwban.md`](playguard/01-playguard-and-hwban.md) |
| **GRF Case Study & PlayGuard GRF Hash Challenge** (`ro-patch`/`ro-main` plain zlib, `data.grf`/`ro-style.grf` CRC `0x25F7D264` WinLicense boundary, known-plaintext keystream attack, `0x5564 → 0x5567`) | [`grf/grf-case-study.md`](grf/grf-case-study.md) |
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
| PlayGuard Monitor | `168.222.60.37:8080` | `PROVEN (Binary)` (`moniter_ws` persistent WS; `moniter_shot` server-on-demand → `moniter.enc`) |
| Hwban V3 (`map_cache.grf`) | `168.222.20.58:8080` | `PROVEN (Binary)` (`_DllMain@12` → worker `0x10004F10` → 4×32 B HWID + `screenshot.enc`) |

---

## 3. Research Status Matrix

| Subsystem | Status | Notes |
|---|---|---|
| Client Build / `PACKETVER` | `PROVEN (Binary)` | Debug `TimeDateStamp = 1752109607` + `Ragexe.pdb` → **Ragexe RE `2025-07-16`** (`PACKETVER 20250716`) |
| GRF v2 File Tables (All GRFs) | `PROVEN (Offline)` | Standard 46 B v2 header + plain zlib table (`grf_table.py`) |
| `ro-patch.grf` & `ro-main.grf` Content | `PROVEN (Offline)` | **Plain zlib** (`78 01` / `78 da`) — fully extractable (`data\bind_ip.xml` readable) |
| `data.grf` & `ro-style.grf` Content | `PARTIAL (Keystream)` | GRF Editor PRGA (`__encryption.info` CRC32 `0x25F7D264`); key sits inside WinLicense `.nemo` VM; `clientinfo.xml` + 18 entries decrypted via known-plaintext `ks79` |
| `rag.dat` (`49 B`) | `PROVEN (Offline)` | `zlib.decompress(raw[10:], 15)` → `patch_id = 0x15` (21) |
| PlayGuard `0x5564 → 0x5567` GRF Hash Challenge | `PROVEN (Binary + Live)` | 138 B (`0x8A`) reply reproduced byte-for-byte on 5/5 live exchanges (`eo_grfhash.py`) |
| PlayGuard `0x5560` Preauth / HWID (`209 B`) | `PROVEN (Binary + Live)` | Builder `0x70527700`: HWID + `R/A/B` + SHA-256(`PlayGuard.dll`) + SHA-256 report + `action=report_only` flag (`+0xD0`) |
| PlayGuard `0x5562` / `pkt_session_key` | `PARTIAL (Binary)` | `0x5562` → `0x70572A20` (64 B key, XOR-masked at `0x706DBE80`); **confirmed NO RO game-packet encryption** (`BCryptEncrypt` only for `moniter.enc`) |
| `shield.log` `PG-C=` & `moniter_ws` / `map_cache.grf` | `PROVEN (Binary)` | `PG-C=` = 40×7 substitution table (`<process>\|<path>`, no HWID); `moniter_shot` = server-on-demand; `map_cache.grf` = startup worker |
