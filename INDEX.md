# Master Index — RagnarokShieldWIKI

Use this index to jump directly to any topic without scanning the whole directory tree.

---

## Root Documents

| Page | Purpose |
|---|---|
| [`README.md`](README.md) | Wiki entry point, layout, and active servers table |
| [`SCHEMA.md`](SCHEMA.md) | Rules for AI agents: evidence tags, scope boundaries, sanitization, and templates |
| [`LOG.md`](LOG.md) | Chronological record of wiki creation and updates |

---

## Shared Shield Architectures (`shields/`)

Cross-server anti-cheat and shield architectures that apply to multiple private servers.

| Shield | Page | Summary |
|---|---|---|
| **Gepard Shield** | [`shields/gepard/01-gepard-roplay-bypass.md`](shields/gepard/01-gepard-roplay-bypass.md) | Why `gepard.dll` isn't needed on RoPlay-enabled servers, decoded `0x4753` (`SC_GEPARD_INIT`), Classic 66 B vs Modern 8 B `0x0825` + `gepardRoplayHashChallenge`, `0x0AF5`, and 6-step probe checklist |
| **Gepard Ref** | [`shields/gepard/ref/roplay-gepard-bypass-extract.js`](shields/gepard/ref/roplay-gepard-bypass-extract.js) | Clean ~120-line verbatim JS extract of `Core/roplay_server` & packet builders |
| **Gepard Raw Snapshot** | [`shields/gepard/ref/RoPlay.js`](shields/gepard/ref/RoPlay.js) | Full original minified `RoPlay.js` snapshot (~11.7 MB) archived for future patch diffing |

---

## Shared Guides & Tooling (`guides/`)

Cross-server operational playbooks and read-only tooling (patch inspection, passive packet capture).

| Category | Page | Summary |
|---|---|---|
| **Patch-Check & ThorPatcher** | [`guides/patcher/01-standard-patch-check.md`](guides/patcher/01-standard-patch-check.md) | Standard 2-stage read-only patch-check protocol (Local Folder → Patcher Feed) plus ThorPatcher binary format reference (`*.dat`, `ELY\x00` config, `.thor` `ASSF` mode `0x30`) |
| **Patch-Check Tool** | [`guides/patcher/check_patcher.py`](guides/patcher/check_patcher.py) | Cross-server CLI script: decodes `*.dat`, hashes core binaries, extracts Thor/custom patcher URLs, queries live feeds, and optionally lists new `.thor` payloads |
| **CraftMaker / `.craft` Format** | [`guides/patcher/02-craftmaker-craft-format.md`](guides/patcher/02-craftmaker-craft-format.md) | `.craft` container (`CRAF` + salt + iv + AES-256-CBC ZIP), PBKDF2-SHA1 key recovery from `.NET` patchers, `manifest.json` semantics (`targetGrf` / loose), shield-change triage, and Discovery Trail |
| **CraftMaker Tool** | [`guides/patcher/craft_extract.py`](guides/patcher/craft_extract.py) | Decrypts and lists/extracts every `*.craft` in a target folder (`--dir`), flagging binaries, shield files, and GRFs |
| **Packet Capture Playbook** | [`guides/capture/01-packet-capture-playbook.md`](guides/capture/01-packet-capture-playbook.md) | Generic cross-server passive capture methodology: `pktmon` filters, dedupe + SYN-direction reassembly, RO frame-splitting table, gate/opcode identification, OpenKore deltas, pitfalls, and checklists |
| **Capture Script** | [`guides/capture/capture.ps1`](guides/capture/capture.ps1) | Elevated `pktmon` wrapper: `start/stop/convert/status`, IP/CIDR or port filters, optional DNS, configurable pkt-size and multi-file size |
| **Capture Analysis Tool** | [`guides/capture/pcap_tools.py`](guides/capture/pcap_tools.py) | Stdlib `pcapng` reader: `flows` (SYN-normalised, payload-sorted), `frames` (RO frame split with fixed-length table), `hex` (raw dumps) |
| **OpenKore Multi-Server Profiles** | [`guides/openkore/01-multi-server-profiles.md`](guides/openkore/01-multi-server-profiles.md) | Standard `profiles/<server-slug>/` folder layout, source-verified `--control="profiles\<slug>;control" --sys=... --logs=...` launcher (`Settings.pm`/`profiles.pl`), plugin/inheritance isolation, safe placeholder rules, and `pinCode 0` vs `1` character-select hold recipes |

---

## Server: RoRe : Rewrite The Story (`servers/rore-rewrite/`)

Source research: `RoReClassic Rewrite` (status as of 2026-12-01, **Patch 86 `0x56` `rog_shield.dll` `783a6b6f`** + Patch 89 `0x59` content-only `itemInfo.lua`).

| Category | Page | Summary |
|---|---|---|
| **Overview** | [`servers/rore-rewrite/README.md`](servers/rore-rewrite/README.md) | Server identity, game TCP endpoints, full patch timeline (Baseline → Patch 42 → 57 → 70 → 86 → 89), status matrix, and the 2026-12-01 live Patch 86 session |
| **Rog Shield Core** | [`01-architecture-and-protocol.md`](servers/rore-rewrite/rog-shield/01-architecture-and-protocol.md) | 3-layer stack, X25519 + RSHS2 (48 B hello), HKDF-Expand (`0x01`), RFC 8439 ChaCha20-Poly1305, state machine, test vectors |
| **Rog Shield Core** | [`02-attestation-and-hwid.md`](servers/rore-rewrite/rog-shield/02-attestation-and-hwid.md) | Attestation frame, 175 B HMAC proof, AttestKey mode 1/2, `RSDHASH1` DllSelfHash, HWID/id8 formulas, Patch 70 `\|q=` (12 variants) + **Patch 86 `\|q=` (11 variants, parameter table; live-accepted 2026-12-01)**, host-exe `B`, `dev_token.bin`, flags |
| **Rog Shield Core** | [`03-control-plane-0c5x.md`](servers/rore-rewrite/rog-shield/03-control-plane-0c5x.md) | `0x0C50`..`0x0C65`, `RSHB` (52 B), `RSUP` (100 B, `status=2` prevents code 17), `RSMC` (116 B, live `kind=0/1`, **22/22** offline), `0x0C5B` LiveProof VM + `RSLP` (116 B, **transcript 15/15** offline after the ALU-order fix; **⚠ relay answering unproven — kicked at ~4m40s**), `0x0C5C` renderer-flag setter, `0x0B1C`/`0x0B1D` keepalive, and `0x0C57` notice codes |
| **Rog Shield Core** | [`04-anti-cheat-and-forensics.md`](servers/rore-rewrite/rog-shield/04-anti-cheat-and-forensics.md) | BotWatch W1–W15, loopback/XKore detection, input hooks (`WH_KEYBOARD_LL`/`WH_MOUSE_LL`), RDP/screen-viewer forensics, Discord webhooks (redacted), negative findings |
| **Playbook** | [`05-static-inspection-playbook.md`](servers/rore-rewrite/rog-shield/05-static-inspection-playbook.md) | 8-step offline static inspection workflow, anchor table, and quick Python scanner template for new patches |
| **Pitfalls** | [`06-corrections-and-pitfalls.md`](servers/rore-rewrite/rog-shield/06-corrections-and-pitfalls.md) | Consolidated list of myths/bugs that broke earlier analysis (frame tag order, HKDF `0x01`, recv ctr=1, RSMC status, 0x0C5B seed dword, **ALU operand order, zeroed `+0x08`/`+0x28`, rotating key mask, rebased DLL, `0x0C50`/`0x0C5C`, `RSLP` MAC, and the `0x0B1C` pong myth**) |
| **OpenKore** | [`07-openkore-integration.md`](servers/rore-rewrite/rog-shield/07-openkore-integration.md) | No-client `XKore 0` relay (`rore_proxy3.py` + `rore_client_side.py`): what is achievable without `RoRe_Client.exe`, **10-file runtime subset (do not vendor the tools catalog)**, `RagexeRE_2021_11_03.pm`, `charfix.pl`, `recvpackets_rore.txt`, **live Patch 86 login → create → map → logout (2026-12-01)**, 15/15 / 22/22 offline regression, and troubleshooting |
| **Runtime Keys** | [`08-runtime-memory-and-key-recovery.md`](servers/rore-rewrite/rog-shield/08-runtime-memory-and-key-recovery.md) | Live slot layout (measured), why `+0x08`/`+0x28` are zeroed, the rotating 64 B per-slot `BCryptGenRandom` key mask, a cryptographically verified mask/`server_tag` recovery procedure, and a fully decrypted real-client session (2026-12-02) |
| **Patch Delta** | [`patches/patch-baseline-9e480bbd.md`](servers/rore-rewrite/rog-shield/patches/patch-baseline-9e480bbd.md) | Baseline / Manual patch (`9e480bbd`): mode 1 AttestKey, 32 B hello, original `.text` RVAs, live DllSelfHash |
| **Patch Delta** | [`patches/patch-42-f492a0d4.md`](servers/rore-rewrite/rog-shield/patches/patch-42-f492a0d4.md) | Patch 42 (`0x2A`, `f492a0d4`): `.ggk` section, code-bound AttestKey mode 2, BotWatch W1–W10, MemCheck `0x0C5A` |
| **Patch Delta** | [`patches/patch-57-7e2c3890.md`](servers/rore-rewrite/rog-shield/patches/patch-57-7e2c3890.md) | Patch 57 (`0x39`, `7e2c3890`): `0x0C5B` LiveProof VM, enforcing RSMC `status=0` + code 15, posted-key blocking, W11–W14 |
| **Patch Delta** | [`patches/patch-70-b1da3292.md`](servers/rore-rewrite/rog-shield/patches/patch-70-b1da3292.md) | Patch 70 (`0x46`, `b1da3292`): 48 B RSHS2 hello, `\|q=` 12 variants + `RoRe_Client.exe` slice `B`, `\|sv=1`, `dev_token.bin`, `0x52311` log gate, W15/RDP forensics + 2026-11-28 Patches 73–82 (`0x52`, content-only) |
| **Patch Delta** | [`patches/patch-86-783a6b6f.md`](servers/rore-rewrite/rog-shield/patches/patch-86-783a6b6f.md) | Patch 86 (`0x56`, `783a6b6f`, **CURRENT**): rotated `AttestKey`/`DllSelfHash`/`RSHS2` Key `A` (`b22d4739…`) & `\|q=` (11 variants, **352/352** oracle-verified + **live login 2026-12-01**), `NtQuerySystemInformation` + SID/DACL handle audit, expanded remote-desktop list, SIGNO/HookDLL checks + Patch 89 (`0x59`, content-only) |
| **GRF** | [`servers/rore-rewrite/grf/grf-decryption.md`](servers/rore-rewrite/grf/grf-decryption.md) | RoRe `DATA.ini` load order, GRF v2/v3 headers & tables, Gravity keyless DES (`data.grf`), GRF Editor PRGA + `cps.dll+0x296A4` key (`retro_*.grf`), `grftool` usage |
| **Tools** | [`servers/rore-rewrite/tools/README.md`](servers/rore-rewrite/tools/README.md) | Full catalog and run-from-wiki commands for curated real tools (`python/`, `c-probes/`, `native/`, `grftool/`); `python/_paths.py` auto-detects the client folder / DLL / probes |

---

## Server: Rune Classic (`servers/rune-classic/`)

Verified directly against live `Rune-Ro` & patcher feed (2026-11-28, re-verified 2026-12-01; local `Rune.dat = 32` / remote Patch 33 content-only; `gepard.dll` & GRFs unchanged).

| Category | Page | Summary |
|---|---|---|
| **Overview** | [`servers/rune-classic/README.md`](servers/rune-classic/README.md) | Server file inventory, GRF + Gepard bypass status |
| **Protocol / Gepard** | [`servers/rune-classic/gepard/01-protocol-and-gates.md`](servers/rune-classic/gepard/01-protocol-and-gates.md) | Live endpoints (`168.222.20.31:25601..25603`), `0x4753 -> 8 B 0x0825 -> 0x0064`, Char PIN `0x08B9/0x08B8` (10 B), Map `0x0AF5` + 23 B `0x0436` + 88 B `0x0B18`, `recvpackets` overrides |
| **OpenKore XKore 0** | [`servers/rune-classic/gepard/02-openkore-integration.md`](servers/rune-classic/gepard/02-openkore-integration.md) | `kRO_RuneRO` modules, 3 core hooks, `recvpackets_rune.txt` generator, `servers.txt`/`config.txt`, soak criteria, and symptom-first troubleshooting |
| **GRF** | [`servers/rune-classic/grf/grf-decryption.md`](servers/rune-classic/grf/grf-decryption.md) | GRF v2 raw table parsing, static S-box recovery from `cps.dll+0x296A4` (no memory dump needed), RC4-PRGA (`i0 = size_decompressed & 0xFF`), CP949/CP874 rules, `.craft` format, `grftool` usage |
| **Tools** | [`servers/rune-classic/tools/README.md`](servers/rune-classic/tools/README.md) | Curated Rune Classic `grftool/` (`.NET 10` source + `rune_grf_sbox.bin`) and `openkore/` (`RuneRO.pm` modules + `recvpackets_rune.txt`) |

---

## Server: Eternal-Origin (`servers/eternal-origin/`)

Verified directly against live `Eternal-Origin` & patcher feed (2026-12-01, local `rag.dat = 25` / remote **Patch 26 `0x1A`** content-only, `PACKETVER 20250716`).

| Category | Page | Summary |
|---|---|---|
| **Overview** | [`servers/eternal-origin/README.md`](servers/eternal-origin/README.md) | Verified target file inventory (Patch 25 local / Patch 26 remote, `PACKETVER 20250716`), endpoints (`168.222.60.40:{6900,6121,5121}`), protection stack (`PlayGuard.dll` + `map_cache.grf` + WinLicense `Rag.exe`), and Patches 24–26 `grf_a` audit |
| **PlayGuard & Hwban** | [`servers/eternal-origin/playguard/01-playguard-and-hwban.md`](servers/eternal-origin/playguard/01-playguard-and-hwban.md) | Full Login→Char→Map flow, `0x5560..0x5568` layouts, `identity` closed-form derivation, `HWID`/`session_key`/`0x5561` proof formulas, no RO packet encryption, `PGAS`/`PG-C=`, `moniter_ws` + `moniter.enc` key/layout, `map_cache.grf`/`screenshot.enc` key, and `0x6F3D`/`.31:25603` corrections |
| **OpenKore** | [`servers/eternal-origin/playguard/02-openkore-integration.md`](servers/eternal-origin/playguard/02-openkore-integration.md) | Direct OpenKore (`XKore 0`) + `eoPlayGuard` plugin: login/char/map sequence, `0x5560`/`0x5561`/`0x5568`, fake `profile_*`, `0x0BF6 -1`, `recvpackets_eo.txt`, OOB helper, and troubleshooting |
| **GRF Case Study** | [`servers/eternal-origin/grf/grf-case-study.md`](servers/eternal-origin/grf/grf-case-study.md) | Plain zlib (`ro-patch`/`ro-main`) vs WinLicense-blocked GRF Editor PRGA (`data.grf`/`ro-style.grf`, CRC `0x25F7D264`), known-plaintext keystream attack, disguised `map_cache.grf`, `rag.dat` decode, and solved `0x5564 → 0x5567` GRF hash challenge |
| **Tools** | [`servers/eternal-origin/tools/README.md`](servers/eternal-origin/tools/README.md) | Curated tools: `grf_table.py`, `eo_grfhash.py`, `eo_hwid.py`, `make_spoof_hwid.py`, `make_block1.py`, `compare_packets.py`, `openkore/` plugin + `recvpackets_eo.txt` + `install.ps1`, `powershell/capture_oob.ps1` |
| **OpenKore Package** | [`servers/eternal-origin/tools/openkore/README.md`](servers/eternal-origin/tools/openkore/README.md) · [`eoPlayGuard/README.md`](servers/eternal-origin/tools/openkore/eoPlayGuard/README.md) | OpenKore install workflow (`install.ps1`) and `eoPlayGuard` plugin setup/config reference |
