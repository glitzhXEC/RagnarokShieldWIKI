# Curated Real Tools — RoRe / Rog Shield & GRF

> Every tool in this directory is a **real, working source file** curated and maintained for RoRe (compiled `.exe`/`.obj`/`.pyc` artifacts are excluded; build commands are provided below).
> Website/web-audit scripts are intentionally excluded.

---

## 0. Running these tools from the wiki

The wiki ships **sources only**: the live client folder (`RoRe_v6`) and the compiled probes (`*.exe`) are not committed. Every tool resolves its inputs in this order (see [`python/_paths.py`](python/_paths.py)):

1. an explicit CLI argument (`--dll`, `--game-dir`, `--probe`, ...)
2. an environment variable
3. the original source-repo layout (`<root>/RoRe_v6`)
4. common local installs (`Desktop/RoRe_v6`, `Desktop/*/RoRe_v6`, ...)

| Variable | Meaning |
|---|---|
| `RORE_GAME_DIR` | client folder with `rog_shield.dll` + `RoRe_Client.exe` + `rog_shield.grf` |
| `RORE_DLL` | explicit `rog_shield.dll` |
| `RORE_PROBE_DIR` | folder holding compiled probe executables |
| `RORE_EVIDENCE_DIR` | where generated evidence is written (default `%TEMP%\rore-tools`) |

Python dependencies: `cryptography`, `pefile`, `capstone`.

### 0.1 Runtime subset (copy only these)

The relay runtime is **10 files**, listed in [`python/RUNTIME-MANIFEST.txt`](python/RUNTIME-MANIFEST.txt) and described in [`../rog-shield/07-openkore-integration.md`](../rog-shield/07-openkore-integration.md) §2.1:

```text
_paths.py  rore_build.py  rore_proto.py  patch70_q.py  patch86_q.py
liveproof_vm.py  rslp_build.py  rore_client_side.py  rore_proxy3.py
gen_synthetic_hwid.py
```

Optional: `test_client_side.py` (offline smoke test) and `start-rore.ps1` (launcher). Copy these next to `rore_proxy3.py`; do **not** copy the whole `python/` folder.

### 0.2 Do not vendor

`python/` also contains offline verifiers, RE/audit scripts and a fake server; `c-probes/`, `native/` and `grftool/` are separate toolsets. A runtime folder with ~36 `.py` files (or an `openkore-reference/` copy) is a red flag that the catalog was vendored wholesale.

Do **not** ship: `c-probes/**`, `native/**`, `grftool/**`; the audit/RE scripts (`anti_cheat_map.py`, `build_audit.py`, `compare_game_folders.py`, `decode_rore_dat.py`, `disasm.py`, `dll_selfhash_verify.py`, `dump_slice.py`, `hash_manifest.py`, `patch_compare.py`, `rog_runtime_keys.py`, `sigscan.py`, `thor_list.py`, `xref.py`); the verification/probe scripts (`fake_server.py`, `liveproof_selftest.py`, `loopback_patch70.py`, `patch70_attest.py`, `protocol_ref.py`, `test_build.py`, `test_default_build.py`, `verify_patch43.py`, `verify_patch70.py`). `attest_proof.py` and `hwid_from_machine.py` are optional offline helpers, not relay runtime.

Build the probes once from an **x86 Developer Prompt** (never commit the `.exe`):

```powershell
cd servers\rore-rewrite\tools
cmd /c '"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars32.bat" >nul && cl /nologo /O2 /Fe:c-probes\patch70_q_probe.exe c-probes\patch70_q_probe.c /link /SUBSYSTEM:CONSOLE /DYNAMICBASE:NO'
$env:RORE_PROBE_DIR = "$PWD\c-probes"
```

Build `q86_probe.exe` the same way from `c-probes\q86_probe.c` for the Patch-86 `|q=` selftest.

All commands below are run from `servers\rore-rewrite\tools`.

---

## 1. Python Tools (`python/`)

### A. Core Protocol, Attestation & Patch 70 / 86 `|q=`

> **Patch 86 (`783a6b6f`) Support:** `rore_proto.py` / `rore_proxy3.py` now handle **both Patch 70 (`b1da3292`, 12 variants) and Patch 86 (`783a6b6f`, 11 variants)**. `rore_build.py` re-derives `AttestKey`/hashes from the installed DLL; the build family is selected from `AttestKey` (`2a41b6fe…` = Patch 86), which switches the `RSHS2` Key `A` (`b22d4739…`) and the `|q=` model to [`python/patch86_q.py`](python/patch86_q.py) (verified **352/352** against the real DLL via [`c-probes/q86_probe.c`](c-probes/q86_probe.c), then **accepted by the live login server on 2026-12-01**). See [`../rog-shield/patches/patch-86-783a6b6f.md`](../rog-shield/patches/patch-86-783a6b6f.md) §9.

| Script | Purpose | Example Command |
|---|---|---|
| `protocol_ref.py` | Authoritative pure-Python reference: X25519, HKDF-Expand (`0x01`), ChaCha20-Poly1305, AttestKey mode 1/2, 175 B proof, KAT self-test | `python python\protocol_ref.py` |
| `rore_build.py` | **Patch 70 / Patch 86 auto-derivation loader** (`AttestKey` mode 1/2, `RSDHASH1`, `exe`/`grf` hashes from `RoRe_v6/`) | `python python\rore_build.py <RoRe_v6>` |
| `rore_proto.py` | Production pure-Python client protocol (no DLL, **Patch 70 / Patch 86**): 48 B `RSHS2`, record layer, attestation + `\|q=`, `RSHB`/`RSUP`/`RSMC` | `python python\rore_proto.py --selftest` |
| `rore_proxy3.py` | 3-listener no-DLL TCP proxy (6910/6911/6912 IP rewrite + `0x0C54`/`0x0C58`/`0x0C5A`/`0x0C5B` answers + `0x0C5C` renderer-flag apply + `0x0091`/`0x0B18` handling); **redacts `0x0064`/`0x0065`/`0x0ACF`/`0x0436` and `0x0AC4`/`0x0AC5`/`0x006B` in `frames*.log`**; live-verified on Patch 86 (2026-12-01) | Used with OpenKore ([`07-openkore-integration.md`](../rog-shield/07-openkore-integration.md)) |
| `rore_client_side.py` | Real-client-style responder shared by the proxy: LiveProof decode/execute/build (`K2` MAC), PE-memory overlay for identity (`0x15D4700`), emulated frame clock, and the `/userconfig/load` + `/charconfig/load` multipart posts | Imported by `rore_proxy3.py`; smoke-tested by `test_client_side.py` |
| `test_client_side.py` | Offline smoke test: LiveProof VM/RSLP, HTTP multipart body, AID/GID/token parsing, PE module loading (no network, no client) | `python python\test_client_side.py` → `ALL OFFLINE CHECKS PASS` |
| `test_build.py` / `test_default_build.py` | Offline local fake-server test suite verifying Patch 70 / Patch 86 (`RSHS2` + `\|q=` + proof) & legacy Patch 57 | `python python\test_build.py --expect patch86` |
| `patch70_q.py` | **Patch 70 `\|q=` implementation** — all 12 HMAC variants + `RoRe_Client.exe` slice `B` (16/16 B + 24/24 q selftest) | `python python\patch70_q.py --selftest` |
| `patch86_q.py` | **Patch 86 `\|q=` implementation** — all 11 variants, rotated `A`/`T1`/`T2`, `uses_B`, selector `server_pub[0x0D] % 11` (352/352 oracle vectors; live-accepted 2026-12-01) | `python python\patch86_q.py --selftest` |
| `patch70_attest.py` | Patch 70 attestation frame builder (`\|q=`, `\|sv=1`, `\|pramool=1`) + `RSHS2` 48 B hello | `python python\patch70_attest.py` |
| `loopback_patch70.py` | Full offline **Patch 70 / Patch 86** loopback test (48 B hello + attestation + `\|q=` + fake `0x0064`/`0x083E`, fake HWID + fake user, localhost only, tampered-q negative case) | `python python\loopback_patch70.py --game-dir <RoRe_v6>` |
| `attest_proof.py` | Standalone AttestKey + 175 B proof calculator | `python python\attest_proof.py` |
| `gen_synthetic_hwid.py` | Generates a self-consistent synthetic HWID + `p=` fields (passes server `code 16` recompute check); used for the 2026-12-01 live login | `python python\gen_synthetic_hwid.py` |
| `hwid_from_machine.py` | Computes `guid`/`vol`/`smbios`/`disk`/`mac`/`hwid` from the local Windows machine | `python python\hwid_from_machine.py` |
| `fake_server.py` | Local fake Rog Shield server for offline end-to-end validation | Used by `loopback_patch70.py` / `handshake_fake.c` |

### B. LiveProof VM (`0x0C5B`) & `RSLP`
| Script | Purpose | Example Command |
|---|---|---|
| `liveproof_vm.py` | Full `0x0C5B` decoder (seed, Fisher-Yates opcode table, keystream) + 29-opcode VM + `assemble()`; **correct ALU operand order** (first = destination), which takes the live transcript match from 3/15 to **15/15** | Imported by `liveproof_selftest.py` / `rore_client_side.py` |
| `liveproof_selftest.py` | Assembles/encrypts test programs, executes them in real `rog_shield.dll` via `liveproof_probe.exe`, compares 15/15 vs Python model | `python python\liveproof_selftest.py --dll <patch70.dll> --fn-rva E4880` |
| `rslp_build.py` | Builds a 116-byte `RSLP` answer; `RS-LP-S` seed; **both MAC forms** — sync `RS-LP-1` (selftest) and live `K2 = HMAC(AttestKey,"RS-LP-K2"\|\|c2s\|\|s2c)` → `RS-LP-2` (verified 2/2 live) | `python python\rslp_build.py --selftest --dll <dll> --c2s <hex> --s2c <hex>` |

### C. Patch Auditing, Binary Diffing & Reverse Engineering
| Script | Purpose | Example Command |
|---|---|---|
| `verify_patch70.py` | Comprehensive **96-check offline verifier** for Patch 70 (`b1da3292`); `--allow-content-drift` accepts a newer `rore.dat`/`retro_patch.grf` | `python python\verify_patch70.py --allow-content-drift` |
| `verify_patch43.py` | Offline verifier for Patch 57 (`7e2c3890`) | `python python\verify_patch43.py` |
| `build_audit.py` | Re-derives per-build `AttestKey`, `client_key`, `RSDHASH1` slot, descriptors & diffs against baseline | `python python\build_audit.py --dll <rog_shield.dll>` |
| `patch_compare.py` | PE-level diff between two `rog_shield.dll` builds (sections, imports, ASCII/UTF-16 strings) | `python python\patch_compare.py --old <old.dll> --new <new.dll>` |
| `dll_selfhash_verify.py` | Verifies `RSDHASH1` 72-byte zeroed-slot SHA-256 formula | `python python\dll_selfhash_verify.py <rog_shield.dll>` |
| `anti_cheat_map.py` | Extracts anti-cheat strings, xrefs, imports, and guard anchors | `python python\anti_cheat_map.py` |
| `decode_rore_dat.py` | Decodes 49-byte gzip `rore.dat` (`patch_id`) | `python python\decode_rore_dat.py <rore.dat>` |
| `compare_game_folders.py` | Hash/size diff between two `RoRe_v6` folders | `python python\compare_game_folders.py --old <dirA> --new <dirB>` |
| `disasm.py` / `dump_slice.py` | Capstone x86-32 disassemblers with string & IAT annotations | `python python\disasm.py ...` |
| `sigscan.py` / `xref.py` | Wildcard signature scanner and string/RVA xref finder across patches | `python python\xref.py ...` |
| `thor_list.py` | Lists files inside `.thor` patch packages | `python python\thor_list.py <file.thor>` |
| `hash_manifest.py` | Generates SHA-256/size manifest of game binaries | `python python\hash_manifest.py` |

### D. Live Runtime Memory & Session Keys

| Script | Purpose | Example Command |
|---|---|---|
| `rog_runtime_keys.py` | Recovers a live `c2s`/`s2c` pair from a **frozen** guest RAM image by finding the established slot (`client_pub` at `+0x48`, `state=2`) and locating the rotating 64-byte per-slot key mask with the server-hello `Poly1305` tag oracle. No VA→PA translation and no process access. Procedure and limits: [`../rog-shield/08-runtime-memory-and-key-recovery.md`](../rog-shield/08-runtime-memory-and-key-recovery.md) | `python python\rog_runtime_keys.py --vmem <guest.vmem> --pub <client_pub_hex> --tag <server_tag_hex>` |

---

## 2. Offline 32-bit C Probes (`c-probes/`)

These probes load an **isolated copy** of `rog_shield.dll` (never from the live game folder, never over the network) to extract ground-truth oracle vectors directly from the DLL.

**Build command (MSVC x86 Developer Prompt):**
```powershell
cmd /c '"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars32.bat" >nul && cl /nologo /O2 /Fe:probe.exe c-probes\<file>.c /link /SUBSYSTEM:CONSOLE /DYNAMICBASE:NO'
```

| Source File | Purpose |
|---|---|
| `patch70_q_probe.c` | Calls Patch 70 `0xE7080` & `0xE6D50` directly to produce ground-truth `B` (16 vectors) and `\|q=` (12 variants) |
| `q86_probe.c` | Calls the Patch 86 dispatcher (`0x0EF080`) to produce ground-truth `\|q=` for all 11 variants × 16 nibbles (352 vectors); used by `patch86_q.py --selftest` |
| `handshake_fake.c` | Baseline (`9e480bbd`) handshake harness driven by `python/fake_server.py` (baseline DLL only; use `loopback_patch70.py` for Patch 57/70/86) |
| `liveproof_probe.c` | Calls LiveProof VM (`0x944C0` Patch 57 / `0xE4880` Patch 70 / `0x0EC880` Patch 86) with custom seed/header/blob |
| `liveproof_trace.c` | Like `liveproof_probe.c` + hooks `BCryptHashData`/`BCryptFinishHash` and dumps opcode table |
| `key_probe.c` | Calls `AttestKey` (`0xF7A50` P70 / `0x100560` P86) and the HMAC wrapper (`0xF2920` P70 / `0x0FB450` P86). This is the oracle used by `rslp_build.py --selftest --dll <dll> --hmac-rva FB450 --c2s <hex> --s2c <hex>` to cross-check the **live `RSLP` MAC** (`K2 = HMAC(AttestKey,"RS-LP-K2"\|\|c2s\|\|s2c)` → `"RS-LP-2"`) |
| `attest_key_probe2.c` | Calls `AttestKey` at any specified RVA |
| `rsmc_probe.c` | Probes the `0x0C5A` MemCheck (`RSMC`) builder directly. RVAs are now arguments (Patch 86 defaults: builder `EC180`, hmac `FB450`, cs `10B6928C`, slot `10B692A8`, send off); pass `[builder] [hmac] [cs] [slot] [send]` to override. Note: the builder hashes its own loaded image, so it reports the base `LoadLibrary` picked — the live client rebases the DLL to `0x68B30000` (34,182 relocs), which the Python relay reproduces with `rore_build.ClientImage.image_at()` |
| `seal_vector.c` / `verify_vector.c` | Tests `seal()`, `verify()`, and `unseal()` on synthetic session slots |
| `aead_trace.c` | Inline hook dumping AEAD key/nonce/AAD/ct/tag arguments |
| `hwid_probe.c` / `hwid_trace.c` / `cpuid_probe.c` | Read-only local HWID / CPUID probes |

---

## 3. Native C Protocol Port (`native/`)

Self-contained zero-dependency C implementation (`rore_proto.c`, `rore_proto.h`, `rore_proto_cli.c`, `build.bat`, [`native/README.md`](native/README.md)):
- Implements X25519, SHA-256, HMAC-SHA256, RFC 8439 ChaCha20-Poly1305, HKDF-Expand, AttestKey mode 1/2, `RSDHASH1` self-hash, and `RSHB`/`RSUP`/`RSMC` builders.
- **Note:** Currently at **Patch 57** parity (needs Patch 70/86 48 B `RSHS2` hello + `|sv=1` + `|q=` ported before live use).

---

## 4. GRF Tool (`grftool/`)

Self-contained .NET C# tool (`Program.cs`, `grftool.csproj`, `rore_grf_key.bin`, [`grftool/GRF-V3-NOTES.md`](grftool/GRF-V3-NOTES.md)):
- Supports GRF v2 (`Master of Magic`) and GRF v3 (`Event Horizon`, 64-bit offsets).
- Implements Gravity keyless DES (`data.grf`) and GRF Editor keyed PRGA (`retro_*.grf` using `rore_grf_key.bin` from `cps.dll+0x296A4`).
- Full command reference: [`../grf/grf-decryption.md`](../grf/grf-decryption.md).

---

## 5. OpenKore Modules (`openkore/`)

Ready-to-copy RoRe OpenKore files (no viewer/roBrowser dependencies):

| File | Target Path in OpenKore | Purpose |
|---|---|---|
| [`openkore/Receive/kRO/RagexeRE_2021_11_03.pm`](openkore/Receive/kRO/RagexeRE_2021_11_03.pm) | `src/Network/Receive/kRO/RagexeRE_2021_11_03.pm` | `0C5x`/`0C57`/`0B04` handlers (relay consumes `0C5B`/`0C5C`, so they are not registered), `09FF`/`09FD` entry-11 actor layouts, 300 s `0x083E` retry |
| [`openkore/Send/kRO/RagexeRE_2021_11_03.pm`](openkore/Send/kRO/RagexeRE_2021_11_03.pm) | `src/Network/Send/kRO/RagexeRE_2021_11_03.pm` | 23 B `0x0436`, 8 B `0x0AF5`/`0x0825`, `0x0B6D`, `0x0118` |
| [`openkore/recvpackets_rore.txt`](openkore/recvpackets_rore.txt) | `tables/kRO/recvpackets_rore.txt` | kRO `2021-11-03` base + 14 added + 3 replaced = **1,598 entries**; `0C5B`/`0C5C` deliberately absent |
| [`openkore/charfix.pl`](openkore/charfix.pl) | `plugins/charfix/charfix.pl` | Pre-creates `$char`, re-sends `0x007D`, relaxes watchdogs (`86400`), sends 10 s `0x0360` tick and 25 s `0x0B1C` ping |
| [`python/start-rore.ps1`](python/start-rore.ps1) | run from `tools/python/` | Launcher: starts `rore_proxy3.py`, waits for `:6910`, then starts OpenKore with the `rore-rewrite` profile (Mode A/B comes from its `config.txt`). Takes `-GameDir`/`-Hwid`/`-Parts`/`-KoreRoot`; logs go to `%TEMP%\rore-smoke\relay-logs`; stores no credentials |

Full integration guide: [`../rog-shield/07-openkore-integration.md`](../rog-shield/07-openkore-integration.md).
