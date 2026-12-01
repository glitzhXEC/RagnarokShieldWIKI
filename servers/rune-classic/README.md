# Rune Classic (`rune-classic`)

> **Target:** Rune Classic (`Rune-Ro`, `rune-ro.exe` + `gepard.dll` + `cps.dll`)
> **Verified Against Live Folder & Patcher Feed:** `<CLIENT_DIR>` (`Rune-Ro`, 2026-11-28, re-verified 2026-12-01; local `Rune.dat = 32` / remote Patch **`33`** content-only)
> **Scope:** GRF v2 decryption (`PROVEN (Binary / Offline)`) and Gepard/RoPlay protocol bypass (`PROVEN (Binary + Live)`, web/viewer material excluded).

---

## 1. Quick Navigation

| Topic | Page |
|---|---|
| **Shared Gepard Methodology** (why `gepard.dll` isn't needed on RoPlay-enabled servers) | [`../../shields/gepard/01-gepard-roplay-bypass.md`](../../shields/gepard/01-gepard-roplay-bypass.md) |
| **Rune Classic Protocol & Gates** (`0x4753`, `0x0825`, PIN `0x08B9/0x08B8`, 23 B `0x0436`, 88 B `0x0B18`, `recvpackets`) | [`gepard/01-protocol-and-gates.md`](gepard/01-protocol-and-gates.md) |
| **OpenKore XKore 0 Integration & Troubleshooting** (`kRO_RuneRO`, 3 hooks, `servers.txt`, diagnostics) | [`gepard/02-openkore-integration.md`](gepard/02-openkore-integration.md) |
| GRF v2 Decryption, `cps.dll+0x296A4` Key Extraction, RC4-PRGA & `.craft` Format | [`grf/grf-decryption.md`](grf/grf-decryption.md) |
| Curated Real Tools (`grftool` + `rune_grf_sbox.bin` + `openkore/` modules) | [`tools/README.md`](tools/README.md) |

---

## 2. Live Client File Identity (Verified 2026-11-25)

| File | Size | Notes |
|---|---:|---|
| `data.grf` | `3,934,000,319 B` | GRF v2 (`207,446` files), **RC4-PRGA encrypted + zlib** |
| `patch.grf` | `15,677,810 B` | SHA-256 `91bee3b8c155e49a…`; GRF v2 (`463` files), **RC4-PRGA encrypted + zlib** |
| `gepard.grf` | `25,774,137 B` | SHA-256 `741f84fbd81a1050…`; GRF v2 (`594` files), **plain zlib (unencrypted)** |
| `cps.dll` | `176,128 B` | SHA-256 `2df4d0f804573f6d…`; holds the 260-byte obfuscated GRF S-box at **`0x296A4`** |
| `DATA.INI` | `8 B` | `[Data]` only (load order `patch.grf` → `gepard.grf` → `data.grf` is hardcoded in client) |
| `Rune.dat` | `4 B` | `u32le = 32` (`20 00 00 00`, current patch counter) |
| `rune-ro.exe` | `32,392,192 B` | SHA-256 `3c7bd4208732bccb…`; packed client (payload in `.rsrc`) |
| `gepard.dll` | `28,952,568 B` | SHA-256 `db4653ddf6aea88a…`; Gepard Shield (VMProtect `.vmp0`/`.vmp2`) |

---

## 3. Research Status Matrix

| Subsystem | Status | Notes |
|---|---|---|
| GRF v2 File Table & Raw CP949 Indexing | `PROVEN (Offline)` | All 3 GRFs parsed cleanly without `GRF.dll` UTF-8 collisions |
| GRF Key Recovery (`cps.dll+0x296A4`) | `PROVEN (Offline)` | Static extraction from `cps.dll` matches `rune_grf_sbox.bin` byte-for-byte (no memory dump needed) |
| GRF Entry Decryption (RC4-PRGA + zlib) | `PROVEN (Offline)` | 40/40 random + named spot-checks PASS on `data.grf`, `patch.grf`, `gepard.grf` |
| `.craft` Patch Container (`AES-256-CBC`) | `PROVEN (Offline)` | Decrypted via PBKDF2-HMAC-SHA1 (`Rune Patcher.exe`); carries loose Lua/UI files, not GRF keys |
| Gepard Bypass & Protocol (`0x0825` / `0x0AF5`) | `PROVEN (Live)` | Modern 8 B `0x0825` (`hash=0`) on Login/Map, never on Char; 23 B `0x0436`; 88 B `0x0B18` |

---

## 4. Follow-Up Patcher Audit: Patch 33 (`2026-11-28`) — Content-Only

> **Status:** `PROVEN (Offline / Decrypted .craft)` — Verified via [`guides/patcher/check_patcher.py`](../../guides/patcher/check_patcher.py) and [`guides/patcher/craft_extract.py`](../../guides/patcher/craft_extract.py) against `https://patch.rune-classic.com/patch_list.txt` and decrypted `https://patch.rune-classic.com/data/patch_25691127_174152.craft`.
> **Shield / Protocol / GRF Impact:** **NONE.** `gepard.dll`, `rune-ro.exe`, `cps.dll`, `patch.grf`, `data.grf`, and OpenKore (`kRO_RuneRO`) are **100% unchanged**.

| Field | Observed Value |
|---|---|
| Patcher Feed | `https://patch.rune-classic.com/patch_list.txt` (`33 patch_25691127_174152.craft`, requires standard `User-Agent`) |
| Archive URL & Hash | `https://patch.rune-classic.com/data/patch_25691127_174152.craft` (`734,292 B`, SHA-256 `9fb08230…7ecce1`) |
| `manifest.json` Timestamp | `2026-11-27T10:41:55.2551806Z` (`format: 1`, `targetGrf: ""`) |
| Payload (1 file) | `System/itemInfo_TH.lua` (`6,785,607 B`, SHA-256 `f60463fd5f68bd61…16a754`, `mode: replace`) |
