# Curated Real Tools — RoRe / Rog Shield & GRF

> Every tool in this directory is a **real, working source file** copied from `RoReClassic Rewrite` (compiled `.exe`/`.obj`/`.pyc` artifacts are excluded; build commands are provided below).
> Website/web-audit scripts are intentionally excluded.

---

## 1. Python Tools (`python/`)

### A. Core Protocol, Attestation & Patch 70 `|q=`
| Script | Purpose | Example Command |
|---|---|---|
| `protocol_ref.py` | Authoritative pure-Python reference: X25519, HKDF-Expand (`0x01`), ChaCha20-Poly1305, AttestKey mode 1/2, 175 B proof, KAT self-test | `python python\protocol_ref.py` |
| `rore_build.py` | **Patch 70 auto-derivation loader** (`AttestKey` mode 1/2, `RSDHASH1`, `exe`/`grf` hashes from `RoRe_v6/`) | `python python\rore_build.py --game-dir <RoRe_v6>` |
| `rore_proto.py` | Production pure-Python client protocol (no DLL, **Patch 70**): 48 B `RSHS2`, record layer, attestation + `\|q=`, `RSHB`/`RSUP`/`RSMC` | `python python\rore_proto.py --selftest` |
| `rore_proxy3.py` | 3-listener no-DLL TCP proxy (6910/6911/6912 IP rewrite + `0x0C5x` answers + `0x0091`/`0x0B18` handling) | Used with OpenKore (`07-openkore-integration.md`) |
| `test_build.py` / `test_default_build.py` | Offline local fake-server test suite verifying Patch 70 (`RSHS2` + `\|q=` + proof) & legacy Patch 57 | `python python\test_build.py --game-dir <RoRe_v6> --expect patch70` |
| `patch70_q.py` | **Patch 70 `\|q=` implementation** — all 12 HMAC variants + `RoRe_Client.exe` slice `B` (16/16 B + 24/24 q selftest) | `python python\patch70_q.py --selftest` |
| `patch70_attest.py` | Patch 70 attestation frame builder (`\|q=`, `\|sv=1`, `\|pramool=1`) + `RSHS2` 48 B hello | `python python\patch70_attest.py` |
| `loopback_patch70.py` | Full offline Patch 70 loopback test (48 B hello + attestation + `\|q=` + fake `0x0064`/`0x083E`, localhost only) | `python python\loopback_patch70.py` |
| `attest_proof.py` | Standalone AttestKey + 175 B proof calculator | `python python\attest_proof.py` |
| `gen_synthetic_hwid.py` | Generates a self-consistent synthetic HWID + `p=` fields (passes server `code 16` recompute check) | `python python\gen_synthetic_hwid.py` |
| `hwid_from_machine.py` | Computes `guid`/`vol`/`smbios`/`disk`/`mac`/`hwid` from the local Windows machine | `python python\hwid_from_machine.py` |
| `fake_server.py` | Local fake Rog Shield server for offline end-to-end validation | Used by `loopback_patch70.py` / `handshake_fake.c` |

### B. LiveProof VM (`0x0C5B`) & `RSLP`
| Script | Purpose | Example Command |
|---|---|---|
| `liveproof_vm.py` | Full `0x0C5B` decoder (seed, Fisher-Yates opcode table, keystream) + 29-opcode VM + `assemble()` | Imported by `liveproof_selftest.py` |
| `liveproof_selftest.py` | Assembles/encrypts test programs, executes them in real `rog_shield.dll` via `liveproof_probe.exe`, compares 15/15 vs Python model | `python python\liveproof_selftest.py --dll <patch70.dll> --fn-rva E4880` |
| `rslp_build.py` | Builds 116-byte `RSLP` answer + cross-checks `RS-LP-S` seed & `RS-LP-1` MAC against DLL HMAC wrapper | `python python\rslp_build.py --selftest --dll <patch70.dll>` |

### C. Patch Auditing, Binary Diffing & Reverse Engineering
| Script | Purpose | Example Command |
|---|---|---|
| `verify_patch70.py` | Comprehensive **96-check offline verifier** for Patch 70 (`b1da3292`) | `python python\verify_patch70.py` |
| `verify_patch43.py` | Offline verifier for Patch 57 (`7e2c3890`) | `python python\verify_patch43.py` |
| `build_audit.py` | Re-derives per-build `AttestKey`, `client_key`, `RSDHASH1` slot, descriptors & diffs against baseline | `python python\build_audit.py --dll <rog_shield.dll>` |
| `patch_compare.py` | PE-level diff between two `rog_shield.dll` builds (sections, imports, ASCII/UTF-16 strings) | `python python\patch_compare.py --old <old.dll> --new <new.dll>` |
| `dll_selfhash_verify.py` | Verifies `RSDHASH1` 72-byte zeroed-slot SHA-256 formula | `python python\dll_selfhash_verify.py <rog_shield.dll>` |
| `anti_cheat_map.py` | Extracts anti-cheat strings, xrefs, imports, and guard anchors | `python python\anti_cheat_map.py` |
| `decode_rore_dat.py` | Decodes 49-byte gzip `rore.dat` (`patch_id`) | `python python\decode_rore_dat.py <rore.dat>` |
| `compare_game_folders.py` | Hash/size diff between two `RoRe_v6` folders | `python python\compare_game_folders.py <dirA> <dirB>` |
| `disasm.py` / `dump_slice.py` | Capstone x86-32 disassemblers with string & IAT annotations | `python python\disasm.py ...` |
| `sigscan.py` / `xref.py` | Wildcard signature scanner and string/RVA xref finder across patches | `python python\xref.py ...` |
| `thor_list.py` | Lists files inside `.thor` patch packages | `python python\thor_list.py <file.thor>` |
| `hash_manifest.py` | Generates SHA-256/size manifest of game binaries | `python python\hash_manifest.py` |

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
| `liveproof_probe.c` | Calls LiveProof VM (`0x944C0` Patch 57 / `0xE4880` Patch 70) with custom seed/header/blob |
| `liveproof_trace.c` | Like `liveproof_probe.c` + hooks `BCryptHashData`/`BCryptFinishHash` and dumps opcode table |
| `key_probe.c` | Calls `AttestKey` (`0xF7A50`) and HMAC wrapper (`0xF2920`) on Patch 70 DLL |
| `attest_key_probe2.c` | Calls `AttestKey` at any specified RVA |
| `rsmc_probe.c` | Probes `0x0C5A` MemCheck (`RSMC`) builder directly |
| `seal_vector.c` / `verify_vector.c` | Tests `seal()`, `verify()`, and `unseal()` on synthetic session slots |
| `aead_trace.c` | Inline hook dumping AEAD key/nonce/AAD/ct/tag arguments |
| `hwid_probe.c` / `hwid_trace.c` / `cpuid_probe.c` | Read-only local HWID / CPUID probes |

---

## 3. Native C Protocol Port (`native/`)

Self-contained zero-dependency C implementation (`rore_proto.c`, `rore_proto.h`, `rore_proto_cli.c`, `build.bat`, [`native/README.md`](native/README.md)):
- Implements X25519, SHA-256, HMAC-SHA256, RFC 8439 ChaCha20-Poly1305, HKDF-Expand, AttestKey mode 1/2, `RSDHASH1` self-hash, and `RSHB`/`RSUP`/`RSMC` builders.
- **Note:** Currently at **Patch 57** parity (needs Patch 70 48 B `RSHS2` hello + `|sv=1` + `|q=` ported before live use).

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
| [`openkore/Receive/kRO/RagexeRE_2021_11_03.pm`](openkore/Receive/kRO/RagexeRE_2021_11_03.pm) | `src/Network/Receive/kRO/RagexeRE_2021_11_03.pm` | `0C5x`/`0C57`/`0B04` handlers, `09FF`/`09FD` entry-11 actor layouts, 300 s `0x083E` retry |
| [`openkore/Send/kRO/RagexeRE_2021_11_03.pm`](openkore/Send/kRO/RagexeRE_2021_11_03.pm) | `src/Network/Send/kRO/RagexeRE_2021_11_03.pm` | 23 B `0x0436`, 8 B `0x0AF5`/`0x0825`, `0x0B6D`, `0x0118` |
| [`openkore/recvpackets_rore.txt`](openkore/recvpackets_rore.txt) | `tables/kRO/recvpackets_rore.txt` | kRO `2021-11-03` base + 16 RoRe overrides |
| [`openkore/charfix.pl`](openkore/charfix.pl) | `plugins/charfix/charfix.pl` | Pre-creates `$char`, re-sends `0x007D`, relaxes watchdogs (`86400`), sends 10 s `0x0360` tick |

Full integration guide: [`../rog-shield/07-openkore-integration.md`](../rog-shield/07-openkore-integration.md).
