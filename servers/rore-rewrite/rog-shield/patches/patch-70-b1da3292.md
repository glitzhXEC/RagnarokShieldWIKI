# Patch 70 (`b1da3292`, `patch_id 0x46`, 2026-11-25)

> **Status:** `PROVEN (Binary + Live Login Path)` — **Superseded by [Patch 86 (`783a6b6f`)](patch-86-783a6b6f.md).** 96/96 offline binary checks (`verify_patch70.py`), 24/24 `|q=` vectors + 16/16 `B` vectors (`patch70_q.py`), 15/15 LiveProof VM checks (`liveproof_selftest.py`), and one-shot live Patch 70 login probe passed handshake + attestation + `|q=` (`0x083E code 0` invalid fake ID).
> **Headline Changes:** **48-byte `RSHS2` client hello**, **`|q=` (12 HMAC variants, 6 bound to `RoRe_Client.exe` file slices)**, **`|sv=1`**, **`|pramool=1`**, **`dev_token.bin` ECDSA log gate (`0x52311`)**, and **W15 / RDP / Screen-Viewer forensics**.

---

## 1. Build Identity & Changed Files

| Field | Patch 57 (`7e2c3890`) | Patch 70 (`b1da3292`) |
|---|---|---|
| `rore.dat` `patch_id` | `0x39` (57) | **`0x46` (70)** (`38e94e1f…d0f1`) |
| `rog_shield.dll` Size | `1,287,168 B` | **`1,774,080 B`** *(grew due to embedded Pramool Auction UI + forensics)* |
| `rog_shield.dll` SHA-256 | `7e2c3890…10262` | **`b1da3292b3702286682bae8495411bf2f7911940108f38c18b42a193e402ae83`** |
| PE Timestamp | `2026-11-18 12:18 UTC` | **`2026-11-23 10:58:08 UTC`** |
| `retro_patch.grf` | `6,153,064 B` | **`6,839,599 B`** (`7902fec1…7e1e`) |
| Sections | `.ggk 0x93000 (0x11096)` | `.text 0x1000 (0xE18CC)`, **`.ggk 0xE3000 (0x16BA6)`**, `.rdata 0xFA000 (0x5DB70)`, `.data 0x158000` |

Unchanged: `RoRe_Client.exe` (`c8678726…`), `rog_shield.grf` (`741f84fb…`), `cps.dll`, `data.grf`, `retro_data.grf`, `retro_costume.grf`.

---

## 2. Per-Build Crypto & Hashes

| Parameter | Value |
|---|---|
| `AttestKey` (Mode 2, `.ggk`) | **`1b0a15db9ff228912d4a8164b3f6eddcdcfe09adc8e142c860618eb10baef33e`** |
| `.ggk` Zeroed-Reloc SHA-256 | `ff924092e5b73ffdfc443c0062114ea95e82ad0c905fec0c29b810a9801a5e42` |
| `DllSelfHash` (`RSDHASH1` at `0x12E868`) | **`23cb125fa48f0c4fe176c1f9c03d79e4e60e629781fa0c10d35262cdb8a9fa0a`** |
| `RSHS2` Handshake Key `A` | `865830d1385d27e87d516492bca9dd9c` (16 B) |
| `client_key` / `exe_hash` / `grf_hash` | Unchanged (`8932edac…`, `c8678726…`, `741f84fb…`) |

Descriptors: `client_key 0x127668`, `exe_hash 0x12B730`, `grf_hash 0x12C850`.
AttestKey mode byte: **`0x12EAB0 = 2`** (`sbox` is `0x60` = 96 bytes, `0x12EA50..0x12EAAF`, verified directly from `0x100F7A6F` / `0x100F7B87`); tables `a/b/idx/sbox`: `0x12E9F0 / 0x12EA10 / 0x12EA30 / 0x12EA50`.

---

## 3. RVA Map (`b1da3292`, ImageBase `0x10000000`)

| Function / Global | RVA / VA | Notes |
|---|---:|---|
| Attestation builder | `0x00AFB0..0x00BBxx` | Proof HMAC at `0x00B561` (`0xAF` = 175 B); `q` call at `0x00B864` |
| `RSHB` builder / `RSLP` send | `0x00C02C` / `0x00BC90` | |
| 12 `\|q=` variant functions | `0x02D2B0..0x02FB10` | Jump table at `0x100E7298` |
| HWID builder / `dev_token.bin` reader | `0x03AC50` / `0x03B0D0` | Token getter `0x03B7A0`, `ECS1` pubkey `0x1012B1E0` |
| Global `WH_KEYBOARD_LL` / `WH_MOUSE_LL` | `0x04F240` / `0x04F880` | Installed at `0x0500B6` / `0x0502C8` |
| `rog_shield.log` open/rotate gate | `0x052311` | Requires `dev_token` bit 1 (`0x522D0`) |
| `AtCmdLog` JSON (`RSWEBHK2`) | `0x0637A0` | `WinHttpConnect` at `0x0638D8` |
| `RSUP` / `RSMC` / `EnumWindows` cb | `0x0E3A36` / `0x0E4180` (`0x0E434B`) / `0x0E40D0` | `RSMC kind=1` uses `0x100537D0` |
| `0x0C5B` LiveProof VM / worker | `0x0E4880` / `0x0E5940` | `RSLP` builder `0x0E5D00`, `0x0C5B` dispatch `0x0F429D` |
| `q` host-exe `B` helper / `q` dispatcher | `0x0E6D50` / `0x0E7080` | Reads `GetModuleFileNameW(NULL)` (`RoRe_Client.exe`) |
| `derive_keys` / `record_seal` / `key_mask` | `0x0F1830` / `0x0F1D10` / `0x0F26F0` | `.ggk` |
| HMAC wrapper / `setup` / `verify` | `0x0F2920` / `0x0F2B50` / `0x0F2E00` | `.ggk` |
| `seal` / `unseal` | `0x0F3560` / `0x0F3790` | `.ggk` |
| `0x0C5x` dispatch / `AttestKey` | `0x0F3943..0x0F44C9` / `0x0F7A50` | `0x0F7A50` also feeds `0x0C5B` seed & MAC |
| Frame counter VA | `0x1097B91C` | `lock inc` at `0xB98E4`, `0xB9974`, `0xBA439` |
| `slot_array` / `critical_section` | `0x10B569F0` / `0x10B569D8` | Stride `0x80F8`, end `0x10B971B0` |
| Hash globals (`exe` / `dll` / `grf`) | `0x10B977C8` / `0x10B977E8` / `0x10B97808` | Flags `0x10B9782C/30/34` |
| Read-only flags (`relic`/`lockdeal`/`pramool`) | `0x10131CCC` / `0x101295E4` / `0x101318C8` | All `= 1` in `.rdata` |

---

## 4. Breaking Protocol & Control-Plane Changes

1. **48-Byte Client Hello (`RSHS2`):**
   `client_pub(32) || HMAC-SHA256(A, "RSHS2" || client_pub || shared1)[:16]`. Sending 32 B times out silently.
2. **Attestation Frame (`|q=` + `|sv=1` + `|pramool=1`):**
   ```text
   <hwid>|1|<proof>|1|p=<7 fields>|s=<byte>|q=<32 hex>|sv=1|lp=1|id=1|up=1|conn=1|mc=1|relic=1|lockdeal=1|pramool=1
   ```
   - `|q=` selects 1 of 12 variants via `server_pub[0x17] % 12`; variants `0,1,5,7,8,10` hash a slice of `RoRe_Client.exe` (`offset = (T2[nibble] * size) >> 16`, `len = T1[nibble]`).
3. **`0x0C5A` RSMC Details Verified:**
   - `status [9]`: `0 = ok`, `1 = no module`, `2 = bad range/size`, `3 = read/hash fail`.
   - `kind = 1` resolves `rog_shield.dll` via `GetModuleHandleExA(FROM_ADDRESS=4, 0x100537D0)`.
4. **`0x0C5B` LiveProof Clarification:**
   - Confirmed `0x0F7A50` returns the build's `AttestKey`.
   - Confirmed `RS-LP-S` seed uses the server's `question_dword` (slot ID), **not** the frame counter.
5. **Forensics & Logging:**
   - Removed old plaintext log prefixes (`BotWatch`, `LiveProof`, `MemCheck`, etc.); `rog_shield.log` now requires `dev_token.bin` bit 1 (`0x52311`).
   - Added encrypted crash dumps (`rsdseal-v1` → `crashdump_sealed.bin`), W15/W15b window message forensics, RDP/AnyDesk/TeamViewer/Interception checks, `loopback-connect` / XKore port `6901` strings, and 6 XOR-encrypted Discord webhooks (`RSWEBHK1..6`).

---

## 5. Verification Commands (Offline)

```powershell
python tools\python\verify_patch70.py
python tools\python\patch70_q.py --selftest
python tools\python\liveproof_selftest.py --dll <path\to\patch70\rog_shield.dll> --fn-rva E4880
python tools\python\rslp_build.py --selftest --dll <path\to\patch70\rog_shield.dll>
python tools\python\loopback_patch70.py
```

---

## 6. Open Questions (Patch 70)

1. Live `0x0C5A` char/map digest policy and whether `0x0C5B` is ever sent live on Patch 70 (needs a permitted real account; do not retry fake probes).
2. Native C port (`tools/native/rore_proto.c`) still needs Patch 70 `RSHS2` 48 B hello + `|sv=1` + `|q=` ported before live use.

---

## 7. Follow-Up Patcher Audit: Patches 73–82 (`patch_id 0x52`, 2026-11-28) — Content-Only

> **Status:** `PROVEN (Offline / Thor Archives)` — Verified directly from `RoRe_Patcher.conf` (`ELY\x00` + zlib @ offset `0x12`) → `http://patcher.roretro.com/rore/main.ini` → `plist.txt` → `http://dl.ro-re.com/rore-patch/*.thor`.
> **Shield / Protocol Impact:** **NONE.** The last `rog_shield.dll` patch in `plist.txt` remains Patch 67 (`202611231801rogshield_dll.thor` = `b1da3292`). `rog_shield.dll`, `RoRe_Client.exe`, `rog_shield.grf`, `cps.dll`, `AttestKey`, `DllSelfHash`, `|q=`, and `rore_proxy3.py` are **100% unchanged**.

### Active Patches Above Patch 70 (`0x46`)

| Patch ID | Thor Archive | Size / SHA-256 | Target (`use_grf`) | Contents (Uncompressed Size / SHA-256[:16]) |
|---:|---|---|---|---|
| **73** (`0x49`) | `202611262251lua.thor` | `172,172 B` · `b2a6f095…70fbc0` | `retro_patch.grf` (`use_grf=1`) | 9 files: `stateiconimginfo.lub` (`22,174 B`, `26cb85765a91af19`), `num2cardillustnametable.txt` (`32,938 B`, `744c66307ec8b28d`), `cardprefixnametable.txt` (`26,357 B`, `0c58dfb7cff84ca3`), `resnametable.txt` (`80,710 B`, `ddc5f5ea33160597`), `efstids.lub` (`29,500 B`, `2841762debeff55c`), `stateiconinfo.lub` (`152,663 B`, `623c173e520b0a1a`), `jobidentity.lub` (`99,246 B`, `eca1e4e0086e7f32`), `jobname.lub` (`217,949 B`, `aeef67257ac56424`), `npcidentity.lub` (`131,408 B`, `55b2051c2bec7baf`) |
| *79 (disabled)* | `//79 202611271535iteminfo.thor` | — | Commented out in `plist.txt` | Superseded by Patch 82 |
| **81** (`0x51`) | `202611272332worldmap.thor` | `997,318 B` · `f68a072f…97f23a` | `retro_patch.grf` (`use_grf=1`) | 1 file: `data\texture\유저인터페이스\worldmap.jpg` (`1,002,009 B`, `0e6418d8103f2276`) |
| **82** (`0x52`) | `202611272354iteminfo.thor` | `1,195,618 B` · `30f8e292…0d96e3` | Client root (`use_grf=0`) | 2 files: `SystemEN\itemInfo.lua` (`18,213,478 B`, `2535774b4395e7af`), `System\monster_size_effect_new.lub` (`87,504 B`, `1147c5e8138602cb`) |

### Discovery Trail (Patcher Check)

| Subsystem | Search Anchor Used | Found At | Observed | Conclusion & Verification |
|---|---|---|---|---|
| Patcher Config | `RoRe_Patcher.conf` zlib stream | Offset `0x12` (`78 9C`) | `RootURL='http://patcher.roretro.com/rore/'`, `RemoteConfigFile='main.ini'`, `StatusFile='rore.dat'`, `DefaultGRF='retro_patch.grf'` | Exact Thor patcher config (`PROVEN (Offline)`) |
| Patch List | `main.ini` → `PatchList=plist.txt` | `http://patcher.roretro.com/rore/plist.txt` | Active entries > 70: `73`, `81`, `82` (`file_url=http://dl.ro-re.com/rore-patch/`); last DLL entry is `67 202611231801rogshield_dll.thor` | Latest `patch_id` is `82` (`0x52`), no new `rog_shield.dll` (`PROVEN (Live Patcher Feed)`) |
| Thor Payloads | `tools/python/thor_list.py` | Downloaded `.thor` headers (`mode=0x30`) | `use_grf=1` (`retro_patch.grf`) for 73/81; `use_grf=0` (`SystemEN\itemInfo.lua`, `System\monster_size_effect_new.lub`) for 82 | Content-only updates; zero executable/shield changes (`PROVEN (Offline)`) |
