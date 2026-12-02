# Patch 86 (`783a6b6f`, `patch_id 0x56`, 2026-12-01) — CURRENT

> **Status:** `PROVEN (Binary + Live)` — Binary/offline analysis against `202611301546rogshield_dll.thor` (`rog_shield.dll` SHA-256 `783a6b6f…0d2ca`) plus a **live Patch 86 session on 2026-12-01** (handshake → attestation → login → character creation → map entry → logout, synthetic HWID); see §9.
> **Headline Changes:** **Per-build rotation of `AttestKey`, `DllSelfHash`, `RSHS2` Key `A`, and `|q=`** (now **11 variants** via `server_pub[0x0D] % 11`, `B` nibble via `server_pub[0x16] & 0x0F`, 9/11 host-exe bound, new `T1`/`T2` tables); **anti-cheat & forensics upgrades** (`Process32First`/`Next` → `NtQuerySystemInformation`, SID/DACL handle audit, expanded remote-desktop list, SIGNO KB-721/724 + `HookDLL.dll` + `Petrus Eduard Verbeek` checks).

---

## 1. Build Identity & Changed Files

| Field | Patch 70 (`b1da3292`) | Patch 86 (`783a6b6f`) |
|---|---|---|
| `rore.dat` `patch_id` (remote feed) | `0x46` (70) *(local folder at `0x52` / 82)* | **`0x56` (86)** (`202611301546rogshield_dll.thor`, `1,113,236 B`, `sha256:b9e410d0…cfa5c5`) |
| `rog_shield.dll` Size | `1,774,080 B` | **`1,820,160 B`** *(+46,080 B)* |
| `rog_shield.dll` SHA-256 | `b1da3292b3702286…402ae83` | **`783a6b6f1eef05f4a134a1c5277bfa4574a4d98a59d10b9ac9877865a480d2ca`** |
| PE Timestamp | `2026-11-23 10:58:08 UTC` | **`2026-11-29 23:59:20 UTC`** (`0x6B0CBC58`) |
| PE Sections | `.text 0x1000 (0xE18CC)`, `.ggk 0xE3000 (0x16BA6)`, `.rdata 0xFA000 (0x5DB70)`, `.data 0x158000 (0x1A556C0)` | `.text 0x1000 (0xE9DBC)`, **`.ggk 0xEB000 (0x176B6)`**, `.rdata 0x103000 (0x5F4E6)`, `.data 0x163000 (0x1AFAFC0)` |
| Other Changed Files | — | None in Patch 86 (see §8 for Patch 89 `itemInfo.lua` content-only update) |

Unchanged: `RoRe_Client.exe` (`c8678726…`), `rog_shield.grf` (`741f84fb…`), `cps.dll` (`6736a262…`), `data.grf`, `retro_data.grf`, `retro_costume.grf`.

---

## 2. Per-Build Crypto & Hashes

| Parameter | Value | Changed? |
|---|---|---|
| `AttestKey` (Mode 2, `.ggk`) | **`2a41b6fea1c26435d7cc62b2b2c8921ff7690d91105348b992f3cbefa5ab4ad2`** | **Yes** |
| `AttestKey` Base (Mode 1, tables only) | `4676e20ce1f22728de6dc2167d6115734a82ce8e67c76ba62d4446db5aa204e7` | **Yes** |
| `.ggk` Zeroed-Reloc SHA-256 (`2,184` relocs) | `6c3754f24030431d09a1a0a4cfa9876cbdebc31f7794231fbfb78d34ff094e35` | **Yes** |
| `DllSelfHash` (`RSDHASH1` at `0x1389D8`) | **`9b63dd1b83afc3a7dfc0a997f1245f1d1e313b5e490345e9d7cfba4e4a448e98`** | **Yes** |
| `RSHS2` / `\|q=` Shared Key `A` | **`b22d47395bb0b857b7b7f8e58ed90e57`** (`[0x1631DC] ^ [0x133AC8]`, 16 B) | **Yes** |
| `client_key` (static X25519 pubkey) | `8932edac188375553146a10690b0f5f40151341efd62647cafad74f1035fb008` | No |
| `exe_hash` / `grf_hash` | `c8678726…` / `741f84fb…` | No |

- **Descriptors:** `client_key 0x1315D0` (and `0x13B494`), `exe_hash 0x1357D8`, `grf_hash 0x1368F8`, `dll_selfhash 0x138A70`.
- **`AttestKey` mode byte:** **`0x138C20 = 2`** (`sbox` is `0x60` = 96 bytes, `0x138BC0..0x138C1F`); tables `a / b / idx / sbox`: `0x138B60 / 0x138B80 / 0x138BA0 / 0x138BC0`.

---

## 3. RVA Map (`783a6b6f`, ImageBase `0x10000000`)

| Function / Global | RVA / VA | Section | Notes |
|---|---:|---|---|
| Attestation proof HMAC (`push 0xAF`) | `0x00BA75` | `.text` | 175 B HMAC (`call 0x100FB450` at `0x00BAE1`) |
| Attestation `\|q=` call / `\|sv=1` | `0x00BDE4` / `0x00BF42` | `.text` | `\|relic=1` `0xC033`, `\|lockdeal=1` `0xC066`, `\|pramool=1` `0xC099` |
| `RSHB` magic site | `0x00C5AC` | `.text` | 52 B heartbeat answer |
| 11 `\|q=` variant functions | `0x02FB80..0x032570` | `.text` | Jump table at `0x100EF288` |
| `ECS1` pubkey (`dev_token.bin`) | `0x135288` | `.rdata` | Xref at `.text:0x3DCA8`; `dev_token.bin` UTF-16LE at `0x14536E` |
| `RSUP` builder | `0x0EB890` | `.ggk` | `RSUP` magic at `0x0EBA36` |
| `RSMC` builder | `0x0EC180` | `.ggk` | `RSMC` magic at `0x0EC34B`; `kind=1` uses `0x10057210` (`0x0EC209`) |
| `0x0C5B` LiveProof VM / worker | `0x0EC880` / `0x0ED940` | `.ggk` | `cmp eax, 0x100` (`0xECD76`), `cmp ecx, 0x1c` (`0xECDA4`), timeout `0x3A98` (`0xED9A3`), `RSLP` (`0xEDDB6`) |
| `\|q=` host-exe `B` helper / dispatcher | `0x0EED50` / `0x0EF080` | `.ggk` | Reads `GetModuleFileNameW(NULL)` (`0x0EEDAE`) |
| `record_seal` / `record_unseal` | `0x0FA840` / `0x0FAA10` | `.ggk` | ChaCha20-Poly1305 AEAD encrypt / decrypt |
| `key_mask` / HMAC wrapper / `derive_keys` | `0x0FB220` / `0x0FB450` / `0x0FB5B0` | `.ggk` | `derive_keys` xrefs `rog_shield-noise-nk-v1` (`0x0FB5D7`) |
| `setup` (`RSHS2`) / `verify` | `0x0FB680` / `0x0FB930` | `.ggk` | `RSHS2` token built at `0x0FB820..0x0FB881` (`0x45` = 69 B HMAC); `verify` calls X25519 2× + `0x0FAA10` |
| `seal` / `unseal` (`0x0C5x` dispatch) | `0x0FC090` / `0x0FC2B0` | `.ggk` | `seal` calls `key_mask`+`record_seal`; `unseal` calls `key_mask`+`record_unseal` then dispatches `0x0C50..0x0C65` (`0xFC464..0xFCFEA`) |
| `AttestKey` | `0x100560` | `.ggk` | Mode 2 (`0x138C20 = 2`), XOR `.ggk` zeroed-reloc SHA-256 |
| Frame counter VA | `0x1098BE6C` | `.data` | `lock inc` at `0xC1964`, `0xC19F4`, `0xC24B9` |
| `slot_array` / `critical_section` | `0x10B692A8` / `0x10B6928C` | `.data` | Stride `0x80F8`, end `0x10BA9A68` |

---

## 4. Discovery Trail (Where We Looked -> What We Found)

| Subsystem | Search Anchor Used | Found At (RVA / File Offset) | Observed Bytes / Disassembly / String | Conclusion & Verification |
|---|---|---|---|---|
| Patcher Feed | `check_patcher.py --inspect` (`RoRe_Patcher.conf` → `plist.txt`) | `http://patcher.roretro.com/rore/plist.txt` | `//67` and `//82` commented out; active head entries `86 202611301546rogshield_dll.thor` and `89 202611301648iteminfo.thor` | New `rog_shield.dll` (`1,820,160 B`, `783a6b6f…`) + Patch 89 content-only (`PROVEN (Offline / Thor Feed)`) |
| `DllSelfHash` | `RSDHASH1` magic scan | File `0x1373D8` / RVA `0x1389D8` | `SHA256(file with 72 B zeroed) == slot[40:72] ^ slot[8:40]` = `9b63dd1b…448e98` (`MATCH=True`) | New `DllSelfHash` verified (`PROVEN (Binary / Offline)`) |
| `AttestKey` | `.ggk` xrefs to `0x138B60..0x138C20` | `0x100560` (`mov bl, byte ptr [0x10138c20]`) | Mode byte `= 2`; `base_key ^ sha256(.ggk zeroed 2,184 relocs)` = `2a41b6fe…ab4ad2` (matches `build_audit.py`) | Code-bound Mode 2 `AttestKey` rotated (`PROVEN (Binary / Offline)`) |
| Handshake (`RSHS2`) | `imm32 0x53485352` (`"RSHS"`) in `.ggk` | `0x0FB820..0x0FB881` (inside `setup` `0x0FB680`) | `cl = [edx+0x101631dc] ^ [edx+0x10133ac8]` (`16 B`), `push 0x45`, `mov byte [ebp-0x80], 0x32`, `call 0x100fb450` | 48 B `RSHS2` hello preserved, but **Key `A` rotated** to `b22d47395bb0b857b7b7f8e58ed90e57` (`PROVEN (Binary / Offline)`) |
| Attestation & Flags | `\|sv=1` (`0x13F470`) xref + `push 0xAF` | `0x00BA75`, `0x00BDE4`, `0x00BF42` | 175 B proof HMAC unchanged; same flags `\|sv=1\|lp=1\|id=1\|up=1\|mc=1\|relic=1\|lockdeal=1\|pramool=1` | No new attestation flags; `\|q=` rotated (`PROVEN (Binary / Offline)`) |
| `\|q=` Quote | Call at `0x00BDE4` → `0x0EF080` | `0x0EF09A..0x0EF288`, tables `0x133A7C..0x133AC7` | `mov ecx, 0xb; movzx eax, [esi+0xd]; div ecx`; `movzx ecx, [esi+0x16]; and ecx, 0xf`; `cmp byte [eax+0x10133abc], 0`; `jmp [eax*4+0x100ef288]` | **Breaking:** **11 variants** (`server_pub[0x0D] % 11`), `B` nibble `server_pub[0x16] & 0x0F`, 9/11 use `B`, new `T1`/`T2` (`PROVEN (Binary / Offline)`) |
| `0x0C5x` & LiveProof | `RSMC` (`0x0EC34B`), `GetModuleHandleExA`, `cmp *, 0x1c` | `0x0EC209`, `0x0ECD76`, `0x0ECDA4`, `0x0ED9A3`, `0x0FC2B0` | `RSMC kind=1` uses `0x10057210`; VM caps unchanged (`0x100` steps, `0x1c` = 29 opcodes, `0x3A98` = 15 s); no new `0x0C5x` opcodes | Control-plane wire layouts unchanged; RVAs shifted (`PROVEN (Binary / Offline)`) |
| Anti-Cheat / Forensics | `patch_compare.py` imports + `.rdata` string diff | `0x13F0C0..0x13F238`, `0x140380..0x1405D0`, `0x147800..0x148CA0` | `+ CopySid/EqualSid/GetLengthSid/IsValidSid/IsWellKnownSid/LoadLibraryExA`, `- Process32First/Next`; new remote-desktop, DACL/SID, SIGNO/HookDLL strings | Expanded forensics/handle auditing & remote-desktop detection (`PROVEN (Binary / Offline)`) |

---

## 5. Breaking Protocol, Control-Plane & Anti-Cheat Deltas

### Breaking Protocol Changes (Affecting Pure-Python Relays / `rore_proxy3.py`)

1. **`RSHS2` Handshake Key `A` Rotated:**
   - Old (Patch 70): `865830d1385d27e87d516492bca9dd9c`
   - New (Patch 86): **`b22d47395bb0b857b7b7f8e58ed90e57`** (`[0x101631DC] ^ [0x10133AC8]`)
   - The 48-byte `RSHS2` handshake format (`client_pub(32) || HMAC-SHA256(A, "RSHS2" || client_pub || shared1)[:16]`) is unchanged, but any client still using Patch 70's `A` will fail the handshake.
2. **`AttestKey` & `DllSelfHash` Rotated (Standard Per-Build):**
   - `AttestKey` (Mode 2) = `2a41b6fea1c26435d7cc62b2b2c8921ff7690d91105348b992f3cbefa5ab4ad2`
   - `DllSelfHash` = `9b63dd1b83afc3a7dfc0a997f1245f1d1e313b5e490345e9d7cfba4e4a448e98`
3. **`|q=` Quote Completely Rotated (Per-Build Generated):**
   - **Variant count & selector:** `server_pub[0x0D] % 11` (**11 variants `0..10`** at `0x02FB80..0x032570`, jump table `0x100EF288` — was `server_pub[0x17] % 12` in Patch 70).
   - **Host-exe `B` nibble:** `server_pub[0x16] & 0x0F` (was `server_pub[0x03] & 0x0F`).
   - **`uses_B` (`0x133ABC`):** `[1, 1, 1, 1, 1, 0, 1, 0, 1, 1, 1]` → **9 of 11 variants** (`0, 1, 2, 3, 4, 6, 8, 9, 10`) hash a `RoRe_Client.exe` slice (was 6 of 12).
   - **`T1` (`0x133A7C`, slice length):** `[0x01A3, 0x01EE, 0x01F1, 0x018F, 0x013E, 0x0117, 0x01BA, 0x0077, 0x016E, 0x01EF, 0x006C, 0x00AC, 0x0050, 0x00AF, 0x0139, 0x010D]`
   - **`T2` (`0x133A9C`, offset multiplier):** `[0xF647, 0xF829, 0x8FA1, 0x63E5, 0x926E, 0x0D1D, 0x02AA, 0x149C, 0xED64, 0x916E, 0xF392, 0xB971, 0x68EE, 0xCB99, 0x3BF8, 0xBC61]`
   - **Status:** **RESOLVED** — all 11 variant formulas were extracted from `0x02FB80..0x032570` and verified against the real DLL through `c-probes/q86_probe.c` (dispatcher `0x0EF080`): **352/352 oracle vectors** (11 variants × 16 nibbles × 2 public-key sets). Implementation: [`tools/python/patch86_q.py`](../../tools/python/patch86_q.py); selftest: `python python\patch86_q.py --selftest`. `rore_proto.py` selects this model automatically when `AttestKey == 2a41b6fe…`, and `rore_proxy3.py` uses the rotated `RSHS2` Key `A`.

### Anti-Cheat & Forensics Additions

1. **Process Enumeration Migrated to `NtQuerySystemInformation`:**
   - Removed `KERNEL32!Process32First` and `Process32Next` imports; added `KERNEL32!LoadLibraryExA`.
   - Added slow-enumeration watchdog diagnostics (`0x13F0E4..0x13F188`): `"Windows process list slow (inside NtQuerySystemInformation), report only, no close even past"`, `"(11-17alw: up to 1800 s while it keeps progressing)"`, `"closes if it does not finish within"`.
2. **Process-Handle / SID / DACL Auditing:**
   - Added `ADVAPI32` imports: `CopySid`, `EqualSid`, `GetLengthSid`, `IsValidSid`, `IsWellKnownSid`.
   - Added handle-holder classification strings (`0x140388..0x140454`): `"dacl-would-deny"`, `"WOULD STILL GET IN (SeDebugPrivilege on)"`, `"denied unless elevated with SeDebugPrivilege (token not readable)"`, `"SYSTEM (allowed)"`, `"keeps its handle (started the game) unless it opens again"`, `", our launcher"`, `", started the game"`, `"same user"`, `"other account"`, `"service account"`, `"account unknown"`, `"(server only: already sent from this PC within 24 h)"` (24-hour dedup).
3. **Expanded Remote-Desktop / Screen-Sharing Detection (`0x147810..0x1478EC`):**
   - Added `TeamViewer_Desktop.exe`, `UltraViewer.exe`, `UltraViewer_Desktop.exe`, `SRServer.exe`, `SRFeature.exe` (Splashtop), `ToDesk.exe`, `AweSun.exe`, `SunloginClient.exe`, `winvnc.exe`, `tvnserver.exe`, `vncserver.exe`, `winvnc4.exe`, `sunshine.exe`.
4. **Input / Macro / Signer / Driver Checks:**
   - Added click-distribution metric (`0x147A24`): `", clicks outside the first 16 spots x%ld"`.
   - Added UTF-16LE signer string (`0x147EEC`): `Petrus Eduard Verbeek` (alongside existing `Petrus Verbeek`).
   - Added UTF-16LE macro-keyboard / hook paths (`0x148BB0..0x148C20`): `\Program Files (x86)\SIGNO KB-721 Device\`, `\Program Files (x86)\SIGNO KB-724 Device\`, and `HookDLL.dll`.

### Unchanged

- KDF labels (`"rog_shield-noise-nk-v1"`, `"rog_shield c2s\x01"`, `"rog_shield s2c\x01"`), RFC 8439 ChaCha20-Poly1305 record layer (`be32(len+16) || ct || tag(16)`), `client_key`, `exe_hash`, `grf_hash`.
- Attestation proof HMAC (175 B, `"RS-ATTEST-1"`, `u32le(1)`) and all trailing feature flags (`|sv=1|lp=1|id=1|up=1|mc=1|relic=1|lockdeal=1|pramool=1`).
- `0x0C5x` control-plane opcodes (`0x0C50..0x0C65`), answer sizes (`RSHB` 52 B, `RSUP` 100 B, `RSMC` 116 B, `RSLP` 116 B), `RSMC` `status` codes (`0 = ok`), and `0x0C5B` LiveProof VM limits (29 opcodes, 256 steps, 15,000 ms timeout).

---

## 6. Verification Commands (Offline)

```powershell
# 2-stage patcher check against local RoRe_v6 folder + live feed
python guides/patcher/check_patcher.py "C:\path\to\RoRe_v6" --inspect

# Static PE / RSDHASH1 / AttestKey audit on Patch 86 rog_shield.dll
python servers/rore-rewrite/tools/python/build_audit.py --dll <path\to\patch86\rog_shield.dll>

# Imports & string diff against Patch 70
python servers/rore-rewrite/tools/python/patch_compare.py --old <path\to\patch70\rog_shield.dll> --new <path\to\patch86\rog_shield.dll>

# 11 |q= variants vs the real DLL (build c-probes/q86_probe.c first, x86)
python servers/rore-rewrite/tools/python/patch86_q.py --selftest --dll <path\to\patch86\rog_shield.dll>
# expected: 352/352 oracle vectors match

# Offline end-to-end Patch 86 client (fake server, no real login)
python servers/rore-rewrite/tools/python/test_build.py --game-dir <patch86\game\folder> --expect patch86
# expected: PASS=True

# Full loopback with fake HWID + fake user/pass (valid q + tampered-q negative)
python servers/rore-rewrite/tools/python/loopback_patch70.py --game-dir <patch86\game\folder>
# expected: PASS=True, q_uses_B=True
```

---

## 7. Open Questions (Patch 86)

1. **Live enforcement of new handle-audit / remote-desktop checks:** Confirm whether `dacl-would-deny` and the newly added remote-desktop process names remain `REPORT ONLY` or trigger kicks in live sessions.

### Resolved

- **11 `|q=` variant formulas (`0x02FB80..0x032570`):** extracted and implemented in [`tools/python/patch86_q.py`](../../tools/python/patch86_q.py); verified 352/352 against the real DLL via [`tools/c-probes/q86_probe.c`](../../tools/c-probes/q86_probe.c) (`PROVEN (Binary / Offline)`).
- **Live Patch 86 login (2026-12-01):** handshake + attestation + `|q=` accepted; a fresh account logged in, created a Novice in slot 0, entered `new_1-1`, and logged out. No `0x0C57` notices; `0x0C5B` observed but not answered. See §9.

---

## 8. Follow-Up Patcher Audit: Patch 89 (`patch_id 0x59`, 2026-12-01) — Content-Only

> **Status:** `PROVEN (Offline / Thor Archive)` — Verified directly from `http://patcher.roretro.com/rore/plist.txt` → `http://dl.ro-re.com/rore-patch/202611301648iteminfo.thor`.
> **Shield / Protocol Impact:** **NONE.** Supersedes `//82 202611272354iteminfo.thor`; `rog_shield.dll` remains Patch 86 (`783a6b6f`).

| Patch ID | Thor Archive | Size / SHA-256 | Target (`use_grf`) | Contents (Uncompressed Size / SHA-256[:16]) |
|---:|---|---|---|---|
| **86** (`0x56`) | `202611301546rogshield_dll.thor` | `1,113,236 B` · `b9e410d0…cfa5c5` | Client root (`use_grf=0`) | `rog_shield.dll` (`1,820,160 B`, `783a6b6f1eef05f4`) |
| **89** (`0x59`) | `202611301648iteminfo.thor` | `1,197,690 B` · `3dc7ae0a…3d4f089d` | Client root (`use_grf=0`) | `SystemEN\itemInfo.lua` (`18,236,353 B`, `e8e1d6a409943378`), `System\monster_size_effect_new.lub` (`87,504 B`, `1147c5e8138602cb` — unchanged from Patch 82) |

---

## 9. Live Patch 86 Session (2026-12-01)

> **Status:** `PROVEN (Binary + Live)` — the live login server accepted the Patch 86 handshake, attestation, and `|q=` model; a fresh account completed Login → Char → create → Map → logout. No credentials are recorded here.

| Item | Value |
|---|---|
| Endpoint | `35.186.213.204:22093` (login) → `:22592` (char) → `:23684` (map) |
| Build | `rog_shield.dll` `783a6b6f…0d2ca`, `AttestKey 2a41b6fe…ab4ad2` |
| Client | `rore_proxy3.py` (pure Python, no `rog_shield.dll` loaded) ↔ OpenKore `kRO_RagexeRE_2021_11_03` |
| Identity | freshly generated synthetic HWID `a65b77eb973360a7` (no machine identifiers) |
| Login | accepted; `0x0AC4` char list was empty |
| Character | created `A000A0DC4` (Novice, slot 0) via `0x0A39`; `0x0B6F` → `0x0066` |
| Map | `new_1-1.gat` at `(53,111)`; `in_game` confirmed |
| Notices | no `0x0C57` code 4/9/15/16/17 |
| LiveProof | `0x0C5B` 187 B observed on the map connection; captured, not answered |
| Exit | clean logout shortly after the LiveProof frame; no kick observed |

**What this proves:** Patch 86 `|q=` (11 variants) and the rotated `RSHS2` Key `A` are accepted by the live server; the pure-Python relay can complete the full login/char/map path without the DLL.

**What remains open:** server policy for a relay's `0x0C5B` `RSLP` (the body is now **15/15 offline** — [`03` §7.9](../03-control-plane-0c5x.md#79-offline-re-validation-after-the-alu-fix-2026-12-02)) and live enforcement of the new handle-audit / remote-desktop checks.

**Evidence:** `%TEMP%\rore-tools\live-handshake.txt`, the OpenKore console log, and `logs\rore-proxy.out.log` from the test stack (not committed).

---

## 10. 2026-12-02 — First Fully Decrypted Live Session

> **Status:** `PROVEN (Live / decrypted)` — a real, unmodified `RoRe_Client.exe` on this build; the map connection was decrypted end to end.

- Session keys were recovered from the client's own in-memory slot (not from the wire) and used to decrypt the whole connection — method in [`../08-runtime-memory-and-key-recovery.md`](../08-runtime-memory-and-key-recovery.md).
- Decrypted traffic confirms `01` §3 exactly: attestation frame 0 (`252 B`), `0x008E "RoRe Classic Rewrite"`, `0x0091 "prontera.gat"`, `0x0C59` character/map info, then ordinary RO gameplay packets.
- Live control-plane answers decrypted: **3 × `RSHB`, 3 × `RSUP`, 3 × `RSMC`, 2 × `RSLP`** — all `status = 0`. Field samples and HMAC verification: [`03` §7](../03-control-plane-0c5x.md#7-live-decrypted-samples-patch-86-2026-12-02).
- `RSMC kind=1` answered `module_base = 0x68B30000`: the DLL is **rebased** from the preferred `0x10000000`, so absolute VAs in this page are static-analysis values only.
- New discrepancies recorded in [`06`](../06-corrections-and-pitfalls.md): `+0x08`/`+0x28` are zeroed after the handshake, the mask is a rotating 64-byte per-slot block, `0x0C50` is a name broadcast, and `0x0C5C` is a renderer-flag setter.
- **Resolved later the same day:** the `RSLP` MAC is `K2 = HMAC(AttestKey,"RS-LP-K2"||c2s||s2c)` then `HMAC(K2,"RS-LP-2"||cpub||spub||ans[0:84])` ([`03` §5.4](../03-control-plane-0c5x.md#54-rslp-answer-116-b)), and the corrected VM ALU operand order (first = destination) reproduces **15/15** transcripts offline ([`03` §7.9](../03-control-plane-0c5x.md#79-offline-re-validation-after-the-alu-fix-2026-12-02)).
