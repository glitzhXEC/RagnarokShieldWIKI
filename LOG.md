# Wiki Change Log

## 2026-11-30 — Reorganized Shared Methodologies Under `guides/` & Added Packet-Capture Playbook

- Separated non-shield operational methodologies out of `shields/` into a dedicated top-level **`guides/`** directory so the wiki follows a clean 3-bucket taxonomy: `shields/` (cross-server anti-cheat architectures), `guides/` (reusable methodologies & tooling), and `servers/` (per-server research):
  - Moved `shields/patcher/` → **`guides/patcher/`** ([`01-standard-patch-check.md`](guides/patcher/01-standard-patch-check.md), [`02-craftmaker-craft-format.md`](guides/patcher/02-craftmaker-craft-format.md), [`check_patcher.py`](guides/patcher/check_patcher.py), [`craft_extract.py`](guides/patcher/craft_extract.py)).
  - Placed the new generic packet-capture suite under **`guides/capture/`**: [`01-packet-capture-playbook.md`](guides/capture/01-packet-capture-playbook.md) (cross-linked to Gepard, PlayGuard, `rog_shield`, ThorPatcher, and CraftMaker docs; pattern-first gate matrix), [`capture.ps1`](guides/capture/capture.ps1), and [`pcap_tools.py`](guides/capture/pcap_tools.py) (validated on a 33,218-packet live Gepard capture: `0x0064 → 0x4753 → 0xC392 → 0x0064 → 0x0AC4`).
  - Updated all references across [`README.md`](README.md), [`INDEX.md`](INDEX.md), [`SCHEMA.md`](SCHEMA.md), `.agents/skills/wiki-curator/SKILL.md`, and server pages.

## 2026-11-30 — Audited & Cleaned Shared Patcher Guides (`ThorPatcher` + `CraftMaker`) & Root Layout

- Audited [`guides/patcher/02-craftmaker-craft-format.md`](guides/patcher/02-craftmaker-craft-format.md) directly against live `.craft` archives and Sitecraft Studio `.NET` patchers:
  - Confirmed `CRAF` container (`"CRAF" | salt[16] | iv[16] | AES-256-CBC/PKCS7(ZIP)`), `PBKDF2-HMAC-SHA1` (`10000` iter, `32 B`), `CraftCrypto.MASTER_PASSWORD` (`"-KCk(IL.HzJ^)%[6U9xvHti$5G9:C#dX"` — identical across Rune Classic and a second Sitecraft build), and `manifest.json` (`format: 1`, `targetGrf`, `mode: replace`).
  - Corrected 5 factual/CLI inaccuracies: removed erroneous RoRe reference (RoRe uses ThorPatcher, not CraftMaker), fixed the 10-file `.craft` audit count (6 loose `System/itemInfo.lub` + 4 GRF-targeted asset patches of 8/23/333/336 payload files, 0 binaries), added required `--dir` flag to `craft_extract.py` examples, fixed `[Paths] AutoUpload=1` section placement, and replaced the server-specific appendix with a standard Discovery Trail table (no separate server folder added).
- Expanded [`guides/patcher/01-standard-patch-check.md`](guides/patcher/01-standard-patch-check.md) with a binary-verified **ThorPatcher Format Reference** (`*.dat` `zlib[10:]` → `u32be`, `ELY\x00` + `zlib @ +0x12` in `.conf`/`.exe`, `.thor` `ASSF` mode `0x30` layout) and cross-linked to [`02-craftmaker-craft-format.md`](guides/patcher/02-craftmaker-craft-format.md).
- Hardened [`guides/patcher/check_patcher.py`](guides/patcher/check_patcher.py) (ignore `unins000.dat`; report `Remote list : EMPTY` for empty custom feeds), deduplicated [`servers/rune-classic/grf/grf-decryption.md`](servers/rune-classic/grf/grf-decryption.md) §6 to link to the shared CraftMaker guide, and synced [`README.md`](README.md) Directory Layout and [`INDEX.md`](INDEX.md).

## 2026-11-29 — Audited Eternal-Origin Patches 24–25 (`0x18`–`0x19`), Updated PlayGuard `grf_a`, & Completed Rune Classic SHA-256 Table

- Ran 2-stage read-only patch check across all 3 live client folders (`RoRe_v6`, `Rune-Ro`, `Eternal-Origin`):
  - **Eternal-Origin**: Detected 2 new patches on `http://file1.serveftp.net/eternal/plist.txt` above local `rag.dat = 23`:
    - Patch 24 (`0x18`, `97eternal261169.thor`, `1,803,077 B`, `sha256:78be1d278488acbb`) → `System\itemInfo_true.lub` (`19,462,147 B`, `sha256:19d6473fe37e6ce5`) → PlayGuard `grf_a = a1f855642567dd941a53f96dec7e672b15649f6d66652ae159cb299b5fe441a0`.
    - Patch 25 (`0x19`, `98eternal261169.thor`, `1,803,077 B`, `sha256:27b322dc9c78c157`) → `System\itemInfo_true.lub` (`19,462,147 B`, `sha256:791796580a698da7`) → PlayGuard `grf_a = 2df4e0d4c8ef55d94ea5c9283785bb15b7436c09c83e6330903b0debead1f703`.
    - Confirmed **content-only** (`PlayGuard.dll`, `Rag.exe`, `map_cache.grf`, and all 7 GRFs unchanged), updated `grf_a` in [`servers/eternal-origin/tools/openkore/eoPlayGuard/config.txt`](servers/eternal-origin/tools/openkore/eoPlayGuard/config.txt), and sanitized the hardcoded default `--target` path in [`servers/eternal-origin/tools/python/eo_grfhash.py`](servers/eternal-origin/tools/python/eo_grfhash.py).
  - **Rune Classic**: Confirmed local (`Rune.dat = 32`) and remote (`Patch 33`) match wiki; added verified SHA-256 prefixes for `gepard.dll`, `rune-ro.exe`, `patch.grf`, and `gepard.grf` to [`servers/rune-classic/README.md`](servers/rune-classic/README.md).
  - **RoRe (`RoRe_v6`)**: Confirmed local folder matches Patch 82 (`0x52`, `b1da3292`); remote feed returned `HTTP 521` at audit time.
- Updated [`servers/eternal-origin/README.md`](servers/eternal-origin/README.md), [`servers/eternal-origin/playguard/01-playguard-and-hwban.md`](servers/eternal-origin/playguard/01-playguard-and-hwban.md), [`servers/rune-classic/README.md`](servers/rune-classic/README.md), [`README.md`](README.md), and [`INDEX.md`](INDEX.md).

## 2026-11-28 — Verified Rune Classic Patch 33 (`.craft`, Content-Only) & Confirmed Eternal-Origin Up to Date (Patch 23)

- Downloaded and decrypted Rune Classic Patch 33 (`https://patch.rune-classic.com/data/patch_25691127_174152.craft`, `734,292 B`, SHA-256 `9fb08230…7ecce1`):
  - Contains 1 file: `System/itemInfo_TH.lua` (`6,785,607 B`, SHA-256 `f60463fd5f68bd61…16a754`, `createdUtc: 2026-11-27T10:41:55Z`, `targetGrf: ""`).
  - Confirmed **content-only** (`gepard.dll`, `rune-ro.exe`, `cps.dll`, `patch.grf`, `data.grf`, and OpenKore `kRO_RuneRO` unchanged).
- Re-verified Eternal-Origin via `check_patcher.py --inspect`: local `rag.dat = 23` (`0x17`) matches remote head `23` (`96eternal261169.thor`); all core binaries and `ro-map.grf` unchanged.
- Updated [`servers/rune-classic/README.md`](servers/rune-classic/README.md), [`README.md`](README.md), and [`INDEX.md`](INDEX.md).

## 2026-11-28 — Added Cross-Server 2-Stage Patch-Check Standard (`guides/patcher/`, originally `shields/patcher/`)

- Added [`guides/patcher/01-standard-patch-check.md`](guides/patcher/01-standard-patch-check.md) and reusable CLI tool [`guides/patcher/check_patcher.py`](guides/patcher/check_patcher.py) establishing a uniform 2-stage read-only patch-check workflow (Stage 1: local `*.dat` + file hashes → Stage 2: read-only patcher feed check without executing patcher `.exe`).
- Verified live across all 3 servers:
  - **RoRe (`RoRe_v6`)**: Thor external `.conf` (`ELY\x00` + zlib @ `0x12`) → local `70`, remote `82` (`73, 81, 82` content-only).
  - **Eternal-Origin (`Eternal-Origin`)**: Thor embedded `.exe` overlay (`ELY\x00` @ `0x310BBC`, zlib @ `0x310BCE`) → local `23`, remote `23` (`96eternal261169.thor`, up to date).
  - **Rune Classic (`Rune-Ro`)**: Custom `.NET` Craft patcher (UTF-16LE URL `https://patch.rune-classic.com/patch_list.txt` with standard `User-Agent`) → local `32`, remote `33` (`patch_25691127_174152.craft`).
- Updated [`SCHEMA.md`](SCHEMA.md) (§3.0), `.agents/skills/wiki-curator/SKILL.md`, and [`INDEX.md`](INDEX.md).

## 2026-11-28 — Checked RoRe Patcher Feed: Documented Patches 73–82 (`0x52`, Content-Only) & Fixed `thor_list.py`

- Audited `C:\Users\glitz\OneDrive\Desktop\RoRe_v6` (local folder still at Patch 70 / `0x46`, `b1da3292`) and queried the `RoRe_Patcher.conf` live patcher feed (`http://patcher.roretro.com/rore/main.ini` → `plist.txt` → `http://dl.ro-re.com/rore-patch/`):
  - Found 3 active patches above Patch 70: **Patch 73** (`202611262251lua.thor`, 9 Lua/table files → `retro_patch.grf`), **Patch 81** (`202611272332worldmap.thor`, `worldmap.jpg` → `retro_patch.grf`), and **Patch 82** (`202611272354iteminfo.thor`, `SystemEN\itemInfo.lua` + `System\monster_size_effect_new.lub` → root).
  - Confirmed all 3 are **content-only**; the latest `rog_shield.dll` patch in `plist.txt` remains Patch 67 (`202611231801rogshield_dll.thor` = `b1da3292`), so `rog_shield.dll`, `RoRe_Client.exe`, `rog_shield.grf`, and all protocol/attestation parameters are unchanged.
- Fixed `use_grf=1` target-GRF header offset parsing in [`servers/rore-rewrite/tools/python/thor_list.py`](servers/rore-rewrite/tools/python/thor_list.py) and verified it against all 3 downloaded `.thor` archives.
- Updated [`servers/rore-rewrite/rog-shield/patches/patch-70-b1da3292.md`](servers/rore-rewrite/rog-shield/patches/patch-70-b1da3292.md), [`servers/rore-rewrite/README.md`](servers/rore-rewrite/README.md), [`README.md`](README.md), and [`INDEX.md`](INDEX.md).

## 2026-11-27 - Added Eternal-Origin OpenKore Integration & Curated Tools

- Added [`servers/eternal-origin/playguard/02-openkore-integration.md`](servers/eternal-origin/playguard/02-openkore-integration.md): direct OpenKore (`XKore 0`) + `eoPlayGuard` plugin, full login/char/map sequence, `0x5560`/`0x5561`/`0x5568`, fake `profile_*`, `0x0BF6 -1`, `recvpackets_eo.txt`, OOB monitor/assist helper, and symptom-first troubleshooting.
- Live-tested on 2026-11-27: login -> char -> map to `new_1-1.gat` with a synthetic HWID and fake CPU/RAM/disk; the server accepted the session.
- Copied the live-tested plugin + table into [`servers/eternal-origin/tools/openkore/`](servers/eternal-origin/tools/openkore/): `eoPlayGuard/` (including pure-Perl `lib/Digest/SHA.pm` and precomputed `block1.txt`), `recvpackets_eo.txt`, `install.ps1`, and `README.md`.
- Added `tools/python/`: `eo_hwid.py`, `make_spoof_hwid.py`, `make_block1.py`, `compare_packets.py`; added `tools/powershell/capture_oob.ps1`.
- Documented the `0x0BF6` missing-length fix (kRO emote pack list, OpenKore #3915), the `Utils::launchApp` OOB launch fix, and the remaining AES-256-GCM `moniter.enc` key/nonce gap.
- Updated [`servers/eternal-origin/README.md`](servers/eternal-origin/README.md), [`servers/eternal-origin/tools/README.md`](servers/eternal-origin/tools/README.md), and [`INDEX.md`](INDEX.md).

## 2026-11-27 — Completed Eternal-Origin `HWID`, `0x5568` (`SPEC`), AES-256-GCM Monitor & Assist Verification

- Direct independent binary verification against live `C:\Users\glitz\OneDrive\Desktop\Eternal-Origin` (`PlayGuard.dll` & `Rag.exe`):
  - Confirmed `0x70526231` SMBIOS parser defect (`cmp al, 1; jne 0x70526240` → `"NOSMBIOS"`) and `0x70552320` single-winner adapter scoring (`MACS`), closing the 5-field `HWID` (`0x705252D0`) specification.
  - Confirmed `0x5568` (`196 B`, `0x7058106F`) `"SPEC"` tag assembly (`0x70581300..0x705813D4`) and `SHA256(session_key + "%08X"(X) + "SPEC").upper()` block-2 formula.
  - Confirmed `moniter.enc` uses **AES-256-GCM** (`L"AES"` @ `0x2465B8`, `L"ChainingModeGCM"` @ `0x2465C0`), Assist HTTP (`168.222.60.40:3000`) is Gravity UI settings sync (`CAccountLinkedUserDataLoadAsyncWork.cpp` @ `0xBD7B95`), and `0x0BF6` (`-1`) is the modern kRO emote pack list packet.
- Updated [`servers/eternal-origin/playguard/01-playguard-and-hwban.md`](servers/eternal-origin/playguard/01-playguard-and-hwban.md) and [`servers/eternal-origin/README.md`](servers/eternal-origin/README.md).

## 2026-11-26 — Updated Eternal-Origin to Patch 23 (`0x17`) + Verified `identity`, `HWID`, `0x5561`, `PGAS` & Corrections

- Direct independent verification against live `C:\Users\glitz\OneDrive\Desktop\Eternal-Origin` (no research scripts executed):
  - Confirmed Patch 23 (`rag.dat` `patch_id = 0x17` = 23): `ro-map.grf` (`853,403 B`, `308abb24...`) and `System\itemInfo_true.lub` (`19,461,242 B`, `4692d7d2...`) changed live GRF Hash `A` to `5928eefa0f7af4e29123882b0c29ebbff513b357a475bde06e7d6d259d06ed1b` (`PlayGuard.dll` & `Rag.exe` unchanged).
  - Independently derived `identity` (`x85OQnUg…ZS5PDR6`) from live `PlayGuard.dll` `.rdata` tables `0x70738B60/70/78`.
  - Confirmed `playguard_assist.dat` (`PGAS` 28 B writer @ `0x70530223`), `mode=assist(no_kick)`, `scanner_report.log`, `donate_rates.json`, `NOMAC`, and `map_cache.grf` `ws://{}:{}/ws?user={}` (`168.222.20.58:8080`).
  - Documented full Login→Char→Map flow (`0x0436` = **23 B**, `0x5561` 144 B proof, `0x5568` 196 B, `0x0283` carrying embedded `0x5562`) and **caught cross-server capture cross-talk**: `168.222.20.31:25603` (`0x0438`) is Rune Classic's map server running concurrently during capture, not Eternal-Origin's Hwban server.
- Updated [`servers/eternal-origin/playguard/01-playguard-and-hwban.md`](servers/eternal-origin/playguard/01-playguard-and-hwban.md), [`servers/eternal-origin/README.md`](servers/eternal-origin/README.md), [`README.md`](README.md), and [`INDEX.md`](INDEX.md).

## 2026-11-26 — Added Eternal-Origin `PlayGuard.dll` (`0x556x`) & `Hwban-V3` Static Architecture Page

- Independently verified all new `Eternal-Origin` claims directly against live `C:\Users\glitz\OneDrive\Desktop\Eternal-Origin` (`Rag.exe`, `PlayGuard.dll`, `map_cache.grf`) without running research scripts:
  - Confirmed `Rag.exe` Debug Directory `TimeDateStamp = 1752109607` (`2025-07-10 01:06:47 UTC`) + `Release V142 C++20\Ragexe.pdb` → **Ragexe RE `2025-07-16` (`PACKETVER 20250716`)**.
  - Confirmed all 8 `0x556x` opcode getters (`0x70594D20..0x70594FC0`), `0x5560` 209 B (`0xD1`) preauth/HWID builder (`0x70527700`, `action=report_only` flag at `+0xD0`, `PlayGuard.dll` SHA-256 at `0x7052908F`), `0x5565` 8 B (`0x705666F4`), `0x5568` 196 B (`0x7058106F`), and confirmed **no RO game-packet encryption** (`pkt_session_key` at `0x706DBE80` has only 10 xrefs; `BCryptEncrypt` is only called at `0x705B3193` for `moniter.enc`).
  - Confirmed `PG-C=` 40×7 substitution table (`0x7074EF80..0x7074F0C0`, no HWID), `moniter_ws`/`moniter_shot` (`168.222.60.37:8080`, server-on-demand), and `map_cache.grf` `_DllMain@12` (`0x10005520` → startup worker `0x10004F10` → 4×32 B HWID → `168.222.20.58:8080`).
- Created [`servers/eternal-origin/playguard/01-playguard-and-hwban.md`](servers/eternal-origin/playguard/01-playguard-and-hwban.md) and updated [`servers/eternal-origin/README.md`](servers/eternal-origin/README.md) and [`INDEX.md`](INDEX.md).

## 2026-11-26 — Added Known-Plaintext GRF Keystream Attack to Eternal-Origin Case Study

- Independently verified the GRF Editor PRGA keystream-reuse attack (`i0 = size_decompressed & 0xFF`) directly on live `ro-patch.grf` + `data.grf` (`bar_01.rsm` recompressed with `zlib level=6, memLevel=2` → `ks79` SHA-256 `9c6b8149..2cfe2a` → `data\clientinfo.xml` decrypted to `<no_free_server></no_free_server>` stub, 18/18 aligned entries PASS).
- Documented known-plaintext sourcing strategy (same-client plain GRFs, cross-server decrypted kRO `data.grf` from RoRe/Rune, and loose/patch files) in [`servers/eternal-origin/grf/grf-case-study.md`](servers/eternal-origin/grf/grf-case-study.md).

## 2026-11-26 — Added Eternal-Origin GRF Case Study & PlayGuard GRF Hash Challenge

- Audited live `C:\Users\glitz\OneDrive\Desktop\Eternal-Origin` directly (PE/GRF/hash/zlib checks):
  - Solved `rag.dat` (`zlib.decompress(raw[10:], 15)` → `patch_id = 0x15` = 21).
  - Confirmed `ro-patch.grf` (1,452 files, plaintext `data\bind_ip.xml` → `168.222.60.40:6900`) and `ro-main.grf` (28,294 files) are plain zlib, while both `data.grf` (222,554 files) and `ro-style.grf` (426,571 files) share GRF Editor PRGA `__encryption.info` CRC `0x25F7D264` (key inside WinLicense/Themida `.nemo` VM in `Rag.exe`, no `cps.dll`).
  - Verified `eo_grfhash.py` (`0x5564 → 0x5567` 138 B reply) byte-for-byte against live files (5/5 PASS).
- Created `servers/eternal-origin/` (`README.md`, `grf/grf-case-study.md`, `tools/README.md`, `tools/python/grf_table.py`, `tools/python/eo_grfhash.py`) and updated root `README.md` and `INDEX.md`.

## 2026-11-25 — Added RoRe OpenKore Integration & Updated Patch-70 Relay Tools

- Wrote [`servers/rore-rewrite/rog-shield/07-openkore-integration.md`](servers/rore-rewrite/rog-shield/07-openkore-integration.md) from `CleanFile` (pure-Python relay ↔ OpenKore, `RagexeRE_2021_11_03.pm`, `charfix.pl`, 16 `recvpackets_rore.txt` overrides, offline test commands, and troubleshooting — viewer excluded).
- Synced Patch-70 `rore_build.py`, `rore_proto.py`, `rore_proxy3.py`, `test_build.py`, `test_default_build.py` into `servers/rore-rewrite/tools/python/` and copied OpenKore modules (`Send/Receive RagexeRE_2021_11_03.pm`, `recvpackets_rore.txt`, `charfix.pl`) into `servers/rore-rewrite/tools/openkore/`.
- Updated `INDEX.md`, `servers/rore-rewrite/README.md`, and `servers/rore-rewrite/tools/README.md`.

## 2026-11-25 — Added Rune Classic OpenKore XKore 0 Integration & Modules

- Consolidated `OPENKORE-INTEGRATION.md`, `REPRODUCE.md` (table generator + soak criteria), and `TROUBLESHOOTING.md` (Login/Char/Map/Diagnostic flow, excluding viewer/roBrowser) into [`servers/rune-classic/gepard/02-openkore-integration.md`](servers/rune-classic/gepard/02-openkore-integration.md).
- Copied clean Rune Classic OpenKore modules (`Send/kRO/RuneRO.pm`, `Receive/kRO/RuneRO.pm`, `recvpackets_rune.txt`) into `servers/rune-classic/tools/openkore/`.
- Updated `INDEX.md`, `servers/rune-classic/README.md`, and `servers/rune-classic/tools/README.md`.

## 2026-11-25 — Archived Full `RoPlay.js` Reference Snapshot

- Added full original `RoPlay.js` snapshot to [`shields/gepard/ref/RoPlay.js`](shields/gepard/ref/RoPlay.js) alongside the clean extract for future patch diffing.

## 2026-11-25 — Added Clean Gepard Bypass JS Extract & Decoded `0x4753`

- Extracted ~120-line verbatim reference [`shields/gepard/ref/roplay-gepard-bypass-extract.js`](shields/gepard/ref/roplay-gepard-bypass-extract.js) from `testbypass.js` (confirmed identical code to minified `RoPlay.js`, excluding 16+ MB of unrelated roBrowser code).
- Decoded full 36-byte `0x4753` (`SC_GEPARD_INIT`) field layout in [`shields/gepard/01-gepard-roplay-bypass.md`](shields/gepard/01-gepard-roplay-bypass.md) and updated `INDEX.md` and `servers/rune-classic/gepard/01-protocol-and-gates.md`.

## 2026-11-25 — Added Shared Gepard Bypass Guide & Rune Classic Protocol

- Created shared cross-server layer [`shields/gepard/01-gepard-roplay-bypass.md`](shields/gepard/01-gepard-roplay-bypass.md) explaining why `gepard.dll` is not needed on RoPlay-enabled Gepard servers, documenting both Classic 66 B and Modern 8 B `0x0825` variants + `gepardRoplayHashChallenge` from `Core/roplay_server` (`Leak/testbypass.js`), and a 6-step probe checklist for future Gepard servers.
- Created server-specific [`servers/rune-classic/gepard/01-protocol-and-gates.md`](servers/rune-classic/gepard/01-protocol-and-gates.md) covering Rune Classic's endpoints, Login/Char/Map gates, PIN scramble, 23 B `0x0436`, 88 B `0x0B18`, `recvpackets` overrides, and pitfalls (excluding roBrowser/viewer content).
- Updated `README.md`, `INDEX.md`, and `servers/rune-classic/README.md`.

## 2026-11-25 — Added Server `rune-classic` (GRF Decryption — Verified Live)

- Verified live `C:\Users\glitz\OneDrive\Desktop\Rune-Ro` (`data.grf`, `patch.grf`, `gepard.grf`, `cps.dll`, `DATA.INI`, `Rune.dat = 32`) directly in Python without trusting old notes:
  - **New static key finding:** `Rune-Ro\cps.dll` at offset `0x296A4` (260 bytes, `*47` obfuscation) yields the exact 256-byte `rune_grf_sbox.bin` (`SHA-256 = 5ADE9471..0077BB`), eliminating the old 802 MB memory-dump requirement.
  - Confirmed RC4-PRGA (`i0 = size_decompressed & 0xFF, j0 = 0`) + zlib passes 40/40 random entries + named spot checks on `data.grf` (`207,446` files) and `patch.grf` (`463` files), and `gepard.grf` (`594` files) is plain zlib.
- Created `servers/rune-classic/` (`README.md`, `grf/grf-decryption.md`, `tools/README.md`, `tools/grftool/`).
- Updated root `README.md` and `INDEX.md`.

## 2026-11-25 — Direct Binary Audit of Live `C:\Users\glitz\OneDrive\Desktop\RoRe_v6`

- Inspected live `RoRe_v6` directly (raw PE/Capstone/header/key checks, no helper scripts):
  - Confirmed `rog_shield.dll` (`1,774,080 B`, `b1da3292..`), `RoRe_Client.exe` (`c8678726..`), `rog_shield.grf` (`741f84fb..`), `retro_patch.grf` (`7902fec1..`), `rore.dat` (`patch_id = 0x46`), `DATA.ini`, `cps.dll` key @ `0x296A4` (`CRC32 = 0xF9C38A6D`), `RSDHASH1` (`23cb125f..`), 48 B handshake (`0x1000B0B2`), `RSMC` status (`0x100E4270..0x100E4284`), and `RSMC kind=1` (`0x100537D0`).
  - **Caught & fixed typo inherited from old doc `docs/23`:** Patch 70 `AttestKey` mode byte RVA is **`0x12EAB0`** (`0x100F7A6F: mov bl, byte ptr [0x1012eab0]`, because `sbox` is `0x60` bytes), **not** `0x12EB70` — fixed in [`patch-70-b1da3292.md`](servers/rore-rewrite/rog-shield/patches/patch-70-b1da3292.md).
  - Removed stale `RoRe_v6\enc.info` mention from [`grf-decryption.md`](servers/rore-rewrite/grf/grf-decryption.md) (file does not exist in live `RoRe_v6`; CRC32 lives in `__encryption.info` inside each `retro_*.grf`).

## 2026-11-25 — Empirical Verification Against Live Disk Files (`rog_shield` & GRF)

- Verified `rog_shield` Patch 70 against real files on disk: `protocol_ref.py` PASS, `verify_patch70.py` **96/96 PASS**, `patch70_q.py --selftest` **16/16 B + 24/24 q PASS**, `rslp_build.py --selftest` **PASS** (Python MAC + DLL seed + DLL MAC), `decode_rore_dat.py` (`patch_id = 0x46`).
- Verified GRF & `cps.dll` against real files on disk: `cps.dll[0x296A4:+260] == rore_grf_key.bin`, derived S-box valid 0..255 permutation with `CRC32 = 0xF9C38A6D`, and `grftool.exe` passed (`bad=0`) across all 7 GRFs including `data.grf` Gravity DES (`verifycrypt` 100/100) and `retro_route`/`retro_data`/`retro_costume` GRF Editor PRGA.
- Fixed two minor GRF metadata details in [`servers/rore-rewrite/grf/grf-decryption.md`](servers/rore-rewrite/grf/grf-decryption.md): `rog_shield.grf` table ptr (`0x1892750`), Patch 70 `retro_patch.grf` ptr (`0x6856DE`), and v3 magic trailing 2 bytes (`c\x00` on `data.grf`, `RL` on `retro_data`/`retro_costume`).

## 2026-11-25 — Completeness Audit & AI Patch-Discovery Template Upgrade

- Expanded [`servers/rore-rewrite/rog-shield/02-attestation-and-hwid.md`](servers/rore-rewrite/rog-shield/02-attestation-and-hwid.md) §4 into a full byte-level HWID conversion & synthetic generation cookbook (`sha10`, `LE32(vol)`, `UUID.bytes_le`, `CPUID` leaf 1 EBX bit 29 mask, `RSID2|<p_smbios>|<p_disk>` hashing 10-char hex outputs, real vs synthetic workflows, and why DLL-proxy spoofing is blocked).
- Added Patch 70 live-dependency details and `RSMC[9]` status assembly proof to [`servers/rore-rewrite/rog-shield/03-control-plane-0c5x.md`](servers/rore-rewrite/rog-shield/03-control-plane-0c5x.md).
- Upgraded [`SCHEMA.md`](SCHEMA.md) §3 and [`servers/rore-rewrite/rog-shield/05-static-inspection-playbook.md`](servers/rore-rewrite/rog-shield/05-static-inspection-playbook.md) with a copy-pasteable **New Patch Report + Discovery Trail Template** (`Search Anchor -> Found At RVA/Offset -> Observed ASM/Bytes -> Conclusion`) and multi-file update checklist for future AI agents.

## 2026-11-25 — Initial LLM Wiki Creation (`rore-rewrite`)

- Created LLM Wiki root structure (`README.md`, `SCHEMA.md`, `INDEX.md`, `LOG.md`).
- Ingested research from `RoReClassic Rewrite` into `servers/rore-rewrite/`:
  - Core `rog_shield` architecture, X25519/RSHS2/ChaCha20-Poly1305 protocol, attestation, HWID, `|q=` quote, `dev_token.bin`, `0x0C5x` control plane, `0x0C5B` LiveProof VM, anti-cheat/forensics, static inspection playbook, and corrections.
  - Per-patch delta pages for Baseline (`9e480bbd`), Patch 42 (`f492a0d4`), Patch 57 (`7e2c3890`), and Patch 70 (`b1da3292`).
  - GRF v2/v3 decryption guide (`data.grf` Gravity DES + `retro_*.grf` GRF Editor PRGA key from `cps.dll+0x296A4`).
  - Curated real working tools copied into `servers/rore-rewrite/tools/` (`python/`, `c-probes/`, `native/`, `grftool/`).
- Excluded all website/web-portal/OTP/registration/service-fingerprinting content per scope rules.
- Sanitized all credentials and Discord webhook tokens.
