# RoRe : Rewrite The Story (`rore-rewrite`)

> **Target:** RoRe : Rewrite The Story (`RoRe_v6` + `rog_shield.dll`)
> **Latest Documented Build:** Patch 82 (`rore.dat` `patch_id = 0x52`, 2026-11-28 — content-only; `rog_shield.dll` unchanged at Patch 70 / `b1da3292`)
> **Scope:** `rog_shield.dll` protocol/anti-cheat across patches, GRF v2/v3 decryption, and curated working tools (website/web-portal material excluded).

---

## 1. Quick Navigation

| Topic | Page |
|---|---|
| Protocol, Handshake (X25519 + RSHS2), KDF, ChaCha20-Poly1305 | [`rog-shield/01-architecture-and-protocol.md`](rog-shield/01-architecture-and-protocol.md) |
| Attestation, 175 B Proof, AttestKey, DllSelfHash, HWID, `\|q=`, `dev_token.bin` | [`rog-shield/02-attestation-and-hwid.md`](rog-shield/02-attestation-and-hwid.md) |
| `0x0C5x` Control Plane (`RSHB`, `RSUP`, `RSMC`, `0x0C5B` LiveProof VM & `RSLP`) | [`rog-shield/03-control-plane-0c5x.md`](rog-shield/03-control-plane-0c5x.md) |
| Anti-Cheat, BotWatch W1–W15, Input Hooks & Forensics | [`rog-shield/04-anti-cheat-and-forensics.md`](rog-shield/04-anti-cheat-and-forensics.md) |
| Static Inspection Playbook (for Future Patches) | [`rog-shield/05-static-inspection-playbook.md`](rog-shield/05-static-inspection-playbook.md) |
| Corrections & Known Pitfalls | [`rog-shield/06-corrections-and-pitfalls.md`](rog-shield/06-corrections-and-pitfalls.md) |
| **OpenKore Integration & Troubleshooting** (Pure-Python Relay ↔ OpenKore, No Viewer) | [`rog-shield/07-openkore-integration.md`](rog-shield/07-openkore-integration.md) |
| GRF v2/v3 Decryption (`data.grf` + `retro_*.grf` + `grftool`) | [`grf/grf-decryption.md`](grf/grf-decryption.md) |
| Curated Real Tools Catalog | [`tools/README.md`](tools/README.md) |

---

## 2. Game TCP Endpoints (Measured)

| Role | Endpoint | Notes |
|---|---|---|
| Login | `35.186.213.204:22093` | Receives handshake → attestation → `0x0064` / `0x0ACF` |
| Char | `35.186.213.204:22592` / `:28313` | Returned in `0x0AC4` |
| Map | `35.186.213.204:23684` | Returned in `0x0AC5`; also `134.209.99.220:23684` (alt backend) |

> **Pitfall:** `:23684` answers the X25519 handshake and attestation, but it is a **map** server, not login. Sending login packets to `:23684` results in silent drop.

---

## 3. Patch Evolution Timeline (`rog_shield.dll`)

| Patch | `rore.dat` `patch_id` | `rog_shield.dll` Size / SHA-256 | `AttestKey` (Mode) | `DllSelfHash` | Key Protocol / Anti-Cheat Changes | Detailed Page |
|---|---|---|---|---|---|---|
| **Baseline (Manual)** | `0x29` (41) | `1,169,408 B` `9e480bbd…65bf6` | `c9778dfc…7317` (**Mode 1**) | `498387f5…435c` | 32 B X25519 hello, ChaCha20-Poly1305 record layer, 175 B HMAC proof, `.text` crypto | [`patch-baseline-9e480bbd.md`](rog-shield/patches/patch-baseline-9e480bbd.md) |
| **Patch 42** (2026-11-16) | `0x2A` (42) | `1,246,208 B` `f492a0d4…5df31` | `4577944a…209a` (**Mode 2**, `.ggk`) | `3e97db89…7de4` | Added executable `.ggk` section, code-bound AttestKey mode 2, BotWatch W1–W10, `0x0C5A` MemCheck (initially log-only) | [`patch-42-f492a0d4.md`](rog-shield/patches/patch-42-f492a0d4.md) |
| **Patch 57** (2026-11-19) | `0x39` (57) | `1,287,168 B` `7e2c3890…10262` | `37b05db2…e9f0` (**Mode 2**, `.ggk`) | `23f812e2…2c6d9` | Added `0x0C5B` LiveProof VM (29 opcodes, `RSLP` 116 B), enforcing `RSMC` `status=0` + `code 15`, posted-key blocking, W11–W14 | [`patch-57-7e2c3890.md`](rog-shield/patches/patch-57-7e2c3890.md) |
| **Patch 70** (2026-11-25) | `0x46` (70) | `1,774,080 B` `b1da3292…ae83` | `1b0a15db…ef33e` (**Mode 2**, `.ggk`) | `23cb125f…9fa0a` | **48 B client hello** (`RSHS2`), `\|sv=1` + `\|q=` (12 HMAC variants, 6 bound to `RoRe_Client.exe` slices), `\|pramool=1`, `dev_token.bin` log gate (`0x52311`), W15/RDP forensics | [`patch-70-b1da3292.md`](rog-shield/patches/patch-70-b1da3292.md) |
| **Patches 73–82** (2026-11-28) | `0x49..0x52` (73, 81, 82) | *Unchanged* (`b1da3292…ae83`) | *Unchanged* | *Unchanged* | **Content-only** (`retro_patch.grf` Lua/tables/worldmap + `SystemEN\itemInfo.lua` + `System\monster_size_effect_new.lub`); zero shield/protocol changes | [`patch-70-b1da3292.md#7-follow-up-patcher-audit-patches-7382-patch_id-0x52-2026-11-28--content-only`](rog-shield/patches/patch-70-b1da3292.md#7-follow-up-patcher-audit-patches-7382-patch_id-0x52-2026-11-28--content-only) |

### Invariant Values Across All Documented Patches (Baseline → Patch 70)

| Item | Value | Status |
|---|---|---|
| `client_key` (static X25519 public point) | `8932edac188375553146a10690b0f5f40151341efd62647cafad74f1035fb008` | Unchanged (still re-extract per build) |
| `RoRe_Client.exe` SHA-256 (`15,077,376 B`) | `c867872634ca3401cefed53531d515d264b8df166e1d6d594e527c62d913d730` | Unchanged |
| `rog_shield.grf` SHA-256 (`25,774,137 B`) | `741f84fbd81a10508cf862afd2ead7aef593e8518d0264f29d7c0134531608a2` | Unchanged |
| KDF labels | `"rog_shield-noise-nk-v1"`, `"rog_shield c2s\x01"`, `"rog_shield s2c\x01"` | Unchanged |
| Record layer | RFC 8439 ChaCha20-Poly1305, `be32(len+16) \|\| ct \|\| tag(16)` | Unchanged |
| Proof salt & size | `"RS-ATTEST-1"`, 175 bytes, `u32le(1)` | Unchanged |
| `0x0C5x` answer sizes & HMAC labels | `RSHB` 52 B (`RS-HB-1`), `RSUP` 100 B (`RS-UP-1`), `RSMC` 116 B (`RS-MC-1`), `RSLP` 116 B (`RS-LP-1`, seed `RS-LP-S`) | Unchanged |

---

## 4. Overall Research Status Matrix (Patch 70)

| Subsystem | Status | Notes |
|---|---|---|
| X25519 + RSHS2 48 B Handshake | `PROVEN (Binary + Live)` | Verified offline and via one-shot live Patch 70 login probe |
| HKDF-Expand + ChaCha20-Poly1305 | `PROVEN (Binary + Live)` | 100% standard RFC 8439 + RFC 5869 block 1 (`0x01`) |
| 175 B Attestation Proof & HWID | `PROVEN (Binary + Live)` | Server recomputes HWID from `p=` (`code 16` on mismatch) |
| Patch 70 `\|q=` (12 variants + `B`) | `PROVEN (Binary + Live)` | 24/24 q vectors + 16/16 B vectors; accepted live on login path |
| `0x0C54` RSHB & `0x0C58` RSUP | `PROVEN (Binary + Live)` | Pure-Python answers accepted across full sessions |
| `0x0C5A` RSMC (MemCheck) | `PROVEN (Binary)` / `PARTIAL (Live)` | Patch 70 `status` (`0=ok`) and `kind=1` (`0x100537D0`) mapped; live char/map digest policy on Patch 70 needs a permitted real account |
| `0x0C5B` LiveProof VM & `RSLP` | `PROVEN (Binary / Offline)` | 15/15 selftest vs Patch 70 DLL (`0xE4880`); never observed live yet; requires live game memory + frame counter (`0x1097B91C`) |
| GRF v2/v3 Extraction & Decryption | `PROVEN (Offline)` | `data.grf` (Gravity DES, 223,035 entries) and `retro_*.grf` (GRF Editor PRGA via `cps.dll+0x296A4`) fully solved |
| Native C Port (`tools/native/`) | `PROVEN (Patch 57 only)` | Needs Patch 70 `RSHS2` 48 B hello + `\|sv=1` + `\|q=` ported before live use |

---

## 5. Safety & Operational Rules

- **Never run `RoRe_Client.exe` under a debugger or elevated parent shell** (`ParentKill`/`HolderWatch`).
- **Never copy test DLLs into the real game directory** (`rog_shield\blacklist_dlls\` will quarantine them).
- **Never reuse the same HWID while the real client is online** (kicks the live session).
- **Offline probes** (`seal_vector.c`, `verify_vector.c`, `liveproof_probe.c`, `patch70_q_probe.c`) load a copy of `rog_shield.dll` in an isolated process and never touch the network.
