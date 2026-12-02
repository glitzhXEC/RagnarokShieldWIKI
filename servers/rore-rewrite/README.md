# RoRe : Rewrite The Story (`rore-rewrite`)

> **Target:** RoRe : Rewrite The Story (`RoRe_v6` + `rog_shield.dll`)
> **Latest Documented Build:** Patch 89 (`patch_id = 0x59`, 2026-12-01 — content-only `itemInfo.lua`; **`rog_shield.dll` updated at Patch 86 / `0x56` `783a6b6f`**; unpatched local reference folder `RoRe_v6` remains at Patch 82 / `b1da3292`, live login verified with an updated Patch 89 / Patch 86 copy)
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
| **Runtime Memory & Session-Key Recovery** (live slot, rotating mask, decrypt a real session) | [`rog-shield/08-runtime-memory-and-key-recovery.md`](rog-shield/08-runtime-memory-and-key-recovery.md) |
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
| **Patch 86** (2026-12-01) | `0x56` (86) | `1,820,160 B` `783a6b6f…0d2ca` | `2a41b6fe…ab4ad2` (**Mode 2**, `.ggk`) | `9b63dd1b…448e98` | **Rotated `RSHS2` Key `A`** (`b22d4739…`), **rotated `\|q=`** (11 variants via `server_pub[0x0D] % 11`, `B` nibble `server_pub[0x16] & 0x0F`, 9/11 host-exe bound, new `T1`/`T2`), `NtQuerySystemInformation` migration, SID/DACL handle audit, expanded remote-desktop list, SIGNO/HookDLL checks | [`patch-86-783a6b6f.md`](rog-shield/patches/patch-86-783a6b6f.md) |
| **Patch 89** (2026-12-01) | `0x59` (89) | *Unchanged* (`783a6b6f…0d2ca`) | *Unchanged* | *Unchanged* | **Content-only** (`SystemEN\itemInfo.lua` + `System\monster_size_effect_new.lub`); supersedes Patch 82 | [`patch-86-783a6b6f.md#8-follow-up-patcher-audit-patch-89-patch_id-0x59-2026-12-01--content-only`](rog-shield/patches/patch-86-783a6b6f.md#8-follow-up-patcher-audit-patch-89-patch_id-0x59-2026-12-01--content-only) |

### Invariant Values Across All Documented Patches (Baseline → Patch 86)

| Item | Value | Status |
|---|---|---|
| `client_key` (static X25519 public point) | `8932edac188375553146a10690b0f5f40151341efd62647cafad74f1035fb008` | Unchanged (still re-extract per build) |
| `RoRe_Client.exe` SHA-256 (`15,077,376 B`) | `c867872634ca3401cefed53531d515d264b8df166e1d6d594e527c62d913d730` | Unchanged |
| `rog_shield.grf` SHA-256 (`25,774,137 B`) | `741f84fbd81a10508cf862afd2ead7aef593e8518d0264f29d7c0134531608a2` | Unchanged |
| KDF labels | `"rog_shield-noise-nk-v1"`, `"rog_shield c2s\x01"`, `"rog_shield s2c\x01"` | Unchanged |
| Record layer | RFC 8439 ChaCha20-Poly1305, `be32(len+16) \|\| ct \|\| tag(16)` | Unchanged |
| Proof salt & size | `"RS-ATTEST-1"`, 175 bytes, `u32le(1)` | Unchanged |
| `0x0C5x` answer sizes & HMAC labels | `RSHB` 52 B (`RS-HB-1`), `RSUP` 100 B (`RS-UP-1`), `RSMC` 116 B (`RS-MC-1`), `RSLP` 116 B (live `K2`/`RS-LP-2`; sync `RS-LP-1`), seed `RS-LP-S` | Unchanged |

---

## 4. Overall Research Status Matrix (Patch 70 → Patch 86)

| Subsystem | Status | Notes |
|---|---|---|
| X25519 + RSHS2 48 B Handshake | `PROVEN (Binary + Live P70/P86)` | Format unchanged; Patch 86 rotated `RSHS2` Key `A` to `b22d47395bb0b857b7b7f8e58ed90e57` — accepted by the live login server on 2026-12-01 |
| HKDF-Expand + ChaCha20-Poly1305 | `PROVEN (Binary + Live)` | 100% standard RFC 8439 + RFC 5869 block 1 (`0x01`) — unchanged in Patch 86 |
| 175 B Attestation Proof & HWID | `PROVEN (Binary + Live P70/P86)` | Server recomputes HWID from `p=` (`code 16` on mismatch); Patch 86 rotated `AttestKey` & `DllSelfHash`; live login accepted a synthetic HWID on 2026-12-01 |
| `\|q=` Quote (Host-Exe `B` + Variants) | `PROVEN (Live P70/P86)` | Patch 70 (12 variants) solved 24/24 live; **Patch 86 (11 variants)** extracted and verified **352/352** offline against `783a6b6f`, then accepted live on 2026-12-01 (`patch86_q.py` + `q86_probe.c`) |
| `0x0C54` RSHB & `0x0C58` RSUP | `PROVEN (Binary + Live)` | Pure-Python answers accepted across full sessions; answering `0x0C58` with `status=2` prevents `0x0C57 code 17` |
| `0x0C5A` RSMC (MemCheck) | `PROVEN (Binary + Live)` | `status` (`0=ok`) unchanged; live questions use **both** `kind=1` (dll) and `kind=0` (`RoRe_Client.exe`); **22/22** fields/digest/MAC offline (2026-12-02), `flags=0x07`, EXE base `0x400000`, DLL base `0x68B30000`; `0x0C5C` overrides the flags |
| `0x0C5B` LiveProof VM & `RSLP` | `PROVEN (Binary / Offline)` / **live answering unproven** | Patch 86 VM at `0xEC880` (29 opcodes / 256 steps / 15 s). Live questions/answers decrypted; MAC solved: `K2 = HMAC(AttestKey,"RS-LP-K2"\|\|c2s\|\|s2c)`, then `HMAC(K2,"RS-LP-2"\|\|cpub\|\|spub\|\|ans[0:84])`. After fixing the ALU operand order (first = destination), the relay reproduces the real client's **transcript 15/15** and **steps 15/15** offline — `03` §7.9. **⚠ Three relay runs that answered every `0x0C5B` were disconnected with `0x0C57 code 20` after 4 m 22 s – 4 m 42 s; cause open — `03` §7.8** |
| `CZ_PING` / `ZC_PING` keepalive | `PROVEN (Binary + Live)` | `0x0B1D` is the server's 30 s write-idle keepalive (`clif_ping`); rAthena defines `0x0B1C` but never answers it. The relay's 0 pongs is expected, not a fault |
| Runtime memory / key recovery | `PROVEN (Live)` | Slot confirmed at `+0x48/+0x68/+0x88/+0xA8`; `+0x08`/`+0x28` are zeroed; keys masked by a rotating 64 B per-slot block. Full procedure: `08` |
| GRF v2/v3 Extraction & Decryption | `PROVEN (Offline)` | `data.grf` (Gravity DES, 223,035 entries) and `retro_*.grf` (GRF Editor PRGA via `cps.dll+0x296A4`) fully solved |
| Native C Port (`tools/native/`) | `PROVEN (Patch 57 only)` | Needs `RSHS2` 48 B hello + `\|sv=1` + Patch 86 `\|q=` ported before live use |

> **Live Patch 86 (2026-12-01):** Login → Char (empty list) → create `A000A0DC4` (Novice, slot 0) → Map `new_1-1` → logout, using a synthetic HWID and the pure-Python relay. No `0x0C57` notices; `0x0C5B` was observed (187 B) but not answered. Details: [`patch-86-783a6b6f.md` §9](rog-shield/patches/patch-86-783a6b6f.md#9-live-patch-86-session-2026-12-01) and [`07-openkore-integration.md`](rog-shield/07-openkore-integration.md).
>
> **Offline re-validation (2026-12-02, no server contact):** after correcting the LiveProof VM's ALU
> operand order (first = destination), the relay reproduces the real client's **transcript 15/15** and
> **MemCheck 22/22** (fields, digest, MAC) from the 31.5 min capture; `flags=0x07`, `elapsed=0`. `0x0C5C`
> is parsed and applied, not answered. [`03` §7.9](rog-shield/03-control-plane-0c5x.md#79-offline-re-validation-after-the-alu-fix-2026-12-02).
>
> **Live Patch 86 (2026-12-02, decrypted real client):** the map connection of the unmodified `RoRe_Client.exe` was decrypted end to end after recovering the session keys from its own slot — attestation frame, `0x008E`/`0x0091`/`0x0C59`, and 11 live `0x0C5x` questions with their answers (`RSHB`/`RSUP`/`RSMC`/`RSLP`, all `status=0`). Method: [`08`](rog-shield/08-runtime-memory-and-key-recovery.md); samples: [`03` §7](rog-shield/03-control-plane-0c5x.md#7-live-decrypted-samples-patch-86-2026-12-02).

---

## 5. Safety & Operational Rules

- **Never run `RoRe_Client.exe` under a debugger or elevated parent shell** (`ParentKill`/`HolderWatch`).
- **Never copy test DLLs into the real game directory** (`rog_shield\blacklist_dlls\` will quarantine them).
- **Never reuse the same HWID while the real client is online** (kicks the live session).
- **Relay runtime is 10 files** (see [`07` §2.1](rog-shield/07-openkore-integration.md#21-relay-runtime-subset-copy-these-10-files-not-the-whole-folder)). Do not vendor the whole `tools/python/` catalog (audit/RE/probe scripts) or `c-probes`/`native`/`grftool` into a runtime folder.
- **Live relay tests** use a freshly generated synthetic HWID (`gen_synthetic_hwid.py`) and keep credentials out of the wiki; the account's first login binds the identity.
- **`0x0C5B` LiveProof** is answered by the relay by default (`--no-liveproof` disables it) — **live safety is unproven**: three runs were kicked with `0x0C57 code 20` after ~4 m 40 s (`03` §7.8). The **body** is now correct offline (15/15 transcript), so the remaining unknown is server policy, not the packet. The **real client** answers it normally (`03` §7.2).
- **`0x0C5C`** is a renderer-flag setter, not a challenge. Parse `dword[+4] & 7`, apply it to the next `RSMC`/`RSLP`, and send **no reply**.
- **Do not wait for a `0x0B1D` pong** after sending `0x0B1C`; no such reply exists (`03` §7.8).
- **Offline probes** (`seal_vector.c`, `verify_vector.c`, `liveproof_probe.c`, `patch70_q_probe.c`) load a copy of `rog_shield.dll` in an isolated process and never touch the network.
