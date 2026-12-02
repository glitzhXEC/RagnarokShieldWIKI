# Wiki Change Log

## 2026-12-03 - Eternal-Origin: `moniter.enc` Solved; `oob.py` Answers `screencap`

- **`moniter.enc` solved:** AES-256-GCM with a static 32-byte key, 12-byte random nonce, 16-byte tag, no AAD; blob is `nonce[12] || tag[16] || ciphertext`. Upload is `POST /screenshot` with `username`, `flag`, and `image`/`moniter.enc`. Documented in [`01` §4.5](servers/eternal-origin/playguard/01-playguard-and-hwban.md).
- **Python helper updated:** `tools/openkore/eoPlayGuard/oob.py` now builds an all-black 1280×720 PNG, encrypts it with a pure-Python AES-256-GCM (stdlib only, no `cryptography`/`pycryptodome`), and uploads it when the monitor WS sends `screencap`. `PROVEN (Binary / Offline)`: checked against the FIPS AES-256 block vector + random GCM vectors, and a mock WS/HTTP server decrypts the upload to a valid PNG; live server acceptance is not yet observed.
- **Reference plugin synced with the core:** `eoPlayGuard.pl` now defers `0x5561` + `0x5568` if `0x0283` (or a standalone 12 B `0x5562`) arrives before `0x0436`, accepts both key-frame orders, randomizes the periodic `0x5561` at 12-18 s like the watchdog, and clears the timer/key state on `serverDisconnect/success|fail`.
- **Hwban key recovered:** `map_cache.grf` uses the same GCM shape with a different static key (32 bytes at `0x10125B98` XOR `A5×16`), `POST /screenshot`, boundary `----SkynetBoundary7MA4YWxkTrZu0gW`, `screenshot.enc`. Endpoint `168.222.20.58:8080`; the initial WS/auth frame is still unknown, so `--hwban` remains handshake-only. See [`01` §5.1](servers/eternal-origin/playguard/01-playguard-and-hwban.md).
- Updated [`02`](servers/eternal-origin/playguard/02-openkore-integration.md) §1/§4.5/§5/§6/§7, the server status matrix, `INDEX.md`, and the tool READMEs.

## 2026-12-02 - Runtime Manifest: Stop Whole-Folder Tool Copies

- **Root cause:** `07` advertised `../tools/python/` as "Ready-to-Copy Files", so an agent copied the entire catalog (~36 `.py` files) plus audit/probe tools into the runtime folder. `07` now links the **10-file runtime subset** instead.
- Added `07` **§2.1 Relay runtime subset** (10 required + 2 optional files, with roles), a **do-not-vendor** list (`c-probes`, `native`, `grftool`, audit/RE/verification scripts), and a machine-readable [`tools/python/RUNTIME-MANIFEST.txt`](servers/rore-rewrite/tools/python/RUNTIME-MANIFEST.txt).
- Added `tools/README.md` **§0.1 Runtime subset** and **§0.2 Do not vendor**; a runtime folder with ~36 `.py` files (or an `openkore-reference/` copy) is now documented as a red flag.
- Added the same rule to `servers/rore-rewrite/README.md` §5 and noted the runtime subset in `INDEX.md`.
- The "spec-first" option is recorded in `07` §2.1: the role table plus `01`/`02`/`03` are the contract; equivalence is checked by §6.1 and the 15/15 / 22/22 regression.

## 2026-12-02 - Security: Redact Login/Account Frames; Sanitize Test Identities

- **`rore_proxy3.py` wrote the full C2S frame hex to `frames_c2s.log`.** A `0x0064` login frame therefore stored the username and password in plaintext (hex), and `0x0436` stored AID/GID. The proxy now writes only the 2-byte opcode for `0x0064`/`0x0065`/`0x0ACF`/`0x0436` (C2S) and `0x0AC4`/`0x0AC5`/`0x006B` (S2C); the `map identity` line no longer prints AID/GID.
- **`test_client_side.py` hardcoded the live session's AID/GID and an 8-byte AuthToken.** Replaced with synthetic `TEST_AID=0x11223344`, `TEST_GID=0x55667788`, `TEST_AUTH=0011223344556677`; the test still passes.
- **Local smoke files (`%TEMP%\rore-smoke`) contained real credentials** in `config.txt` and the login frames in `frames_c2s.log`. Both were scrubbed (values replaced with `<redacted>`; login lines reduced to `6400`), and a re-scan found no remaining copy. The smoke account password should still be rotated because it was displayed during the audit.
- **Wiki tree / git history:** the account username/password were **not** in the wiki tree or history; only the local temp files. The pre-squash local history contained the old AID/GID/token in `test_client_side.py`; that history was squashed into a clean commit before pushing, so the pushed branch does not contain them. The current tree is clean.
- `07` §8.3 and `tools/README.md` now document the redaction and the "no credentials in evidence logs / delete `%TEMP%\rore-smoke`" rule.

## 2026-12-02 - Tool Sync: OpenKore Files Matched to the Live-Tested Set

- **`tools/openkore/Receive/kRO/RagexeRE_2021_11_03.pm`** now matches the file used in the 2026-12-01 live run: it no longer registers `0C5B`/`0C5C`, because `rore_proxy3.py` answers/applies and drops both before OpenKore. Registering them is only needed if the relay is changed to forward (documented in `07` §3.1).
- **`tools/openkore/recvpackets_rore.txt`** now matches the live table: **1,598 entries** (1,584 base + 14 added + 3 replaced), not 1,597. Header lists all 14 additions and records that `0C5B`/`0C5C` are intentionally absent. `0C67 105` is included.
- **`tools/openkore/charfix.pl`**: corrected the `CZ_PING` comment. It previously claimed `0x0B1D` is the pong and that a missing ping causes `0x0C57 code 20`; rAthena has no handler for `0x0B1C`, `0x0B1D` is the server's own keepalive, and the relay/charfix ping did **not** prevent the 4.5 min kick.
- **`tools/python/start-rore.ps1`**: added the current launcher (it already passes both `--dll` and `--game-dir`). Adjusted for the wiki: logs default to `%TEMP%\rore-smoke\relay-logs` instead of the checkout, and the profile mode is described as coming from `config.txt` (A enters map, B holds at char select).
- **Hash check:** `liveproof_vm.py`, `rore_proxy3.py`, `rore_client_side.py`, `rore_proto.py`, `rore_build.py`, `rslp_build.py`, `patch70_q.py`, `patch86_q.py`, `_paths.py`, `gen_synthetic_hwid.py` are byte-identical to the working relay set. `test_client_side.py` is the sanitized copy (no machine path).
- Updated [`07`](servers/rore-rewrite/rog-shield/07-openkore-integration.md) §3.1/§3.3/§4/§6.2 and [`tools/README.md`](servers/rore-rewrite/tools/README.md). Removed generated `__pycache__` from the working tree.

## 2026-12-02 - LiveProof 15/15 + MemCheck 22/22: ALU Order Fixed, `0x0C5C` Applied

- **LiveProof transcript solved offline: 15/15.** The VM model had the two-register ALU operand order reversed. The real DLL treats the **first** operand as the destination and the second as the source; `ADD/XOR/AND/OR/MUL` are commutative, which is why 12/15 programs still matched while `SUB` (`qd = 3/7/11`) did not. Fixing the order in `liveproof_vm.py` plus the per-question identity overlay (`AID/GID/map`, `0x15D4750 = 1`) reproduces all 15 `transcript_sha256` values. The earlier "only 3/15" conclusion was the model bug, not missing memory. Commands: `validate_fixed.py` -> `transcript match: 15/15`; `test_client_side.py` -> `ALL OFFLINE CHECKS PASS`.
- **MemCheck verified 22/22** on the same 31.5 min capture: every `kind/rva/size/nonce` matches, every digest equals `SHA-256(loaded image[rva:rva+size])` at the reported base (EXE `0x400000`, DLL `0x68B30000`), and every MAC is `HMAC(AttestKey,"RS-MC-1"||cpub||spub||ans[0:84])`. `flags = 0x07`, `elapsed = 0`; the relay now emits `0` for byte-exact parity.
- **`0x0C5C` is a setter, not a challenge.** Patch 86 `0xFCAE0`: `len == 8` -> `dword_10E55B60 = dword[+4] & 7`; bit `0x10000` -> `dword_10E55B64 = 1`; **no reply**. The relay now parses it, calls `set_render_flags()`, and drops it. Dropping without applying left the relay on `0x0E` although the server sent `0x07`.
- **`0x0B1C` never had a pong.** rAthena declares `PACKET_CZ_PING_LIVE` but has no parse handler; `ZC_PING_LIVE` (`0x0B1D`) is the server's 30 s write-idle keepalive (`clif_ping_timer` -> `clif_ping`). The capture has 58 C2S pings and 63 S2C keepalives, **not paired**. The relay's 0 pongs is expected and is not the ~4 m 40 s kick cause.
- **OpenKore page reframed for the no-client target:** [`07`](servers/rore-rewrite/rog-shield/07-openkore-integration.md) now has a "what is achievable without a game client" section, states plainly that handshake/HWID/RSHB/RSUP/RSMC are proven and `RSLP` is offline-correct, and separates the remaining **server-policy** risk from missing protocol. Added `rore_client_side.py` and `test_client_side.py` to the curated tools.
- Updated [`03`](servers/rore-rewrite/rog-shield/03-control-plane-0c5x.md) (status, `0x0C5C` row, ALU semantics, §7.6/§7.8/§7.9), [`06`](servers/rore-rewrite/rog-shield/06-corrections-and-pitfalls.md) (rows 34–43), [`README`](servers/rore-rewrite/README.md), [`INDEX`](INDEX.md), and [`tools/README`](servers/rore-rewrite/tools/README.md). No credentials, HWIDs, keys or captures were added (SCHEMA §1).

## 2026-12-02 - LiveProof Relay Test: Answering `0x0C5B` Kicked at ~4m40s (Live Warning)

- Three relay runs that answered **every** `0x0C5B` were disconnected with `0x0C57 code 20` + `0x0C53` after **4 m 22 s – 4 m 42 s** (3rd answer each). The real client never received code 20 in a 31.5 min capture. Cause remains **open** (time-based vs. transcript).
- `RSLP` MAC/steps are correct; the transcript depends on session identity (`0x15D4704` AID, `0x15D4708` charID, `0x15D470C` map name, flags) **and runtime pointers** (`0x15D4728`). Overlaying AID/GID/map/flags alone raised the offline match to 3/15. **(Superseded 2026-12-02: the remaining gap was the reversed ALU operand order, not missing memory; corrected model = 15/15 — see the entry above.)**
- `CZ_PING` / `ZC_PING`: the earlier reading ("client pings ~35 s and is ponged") was **wrong**. **Superseded:** rAthena has no handler for C2S `0x0B1C`; S2C `0x0B1D` is the server's own 30 s write-idle keepalive and is not a reply. The relay's 0 pongs is expected. `0x035F` (position) and `0x0368` (actor info) are other client-only periodic packets.
- Live DLL base is **ASLR per launch** (`0x6D7A0000` in the 03:33 memory dump) — only RVAs are stable.
- Added a **live warning** at the top of [`03`](servers/rore-rewrite/rog-shield/03-control-plane-0c5x.md) and [`07`](servers/rore-rewrite/rog-shield/07-openkore-integration.md), the [`README`](servers/rore-rewrite/README.md) status matrix, new §7.8, and rows 34–39 in [`06`](servers/rore-rewrite/rog-shield/06-corrections-and-pitfalls.md).

## 2026-12-02 - Live Patch 86 Session Fully Decrypted: Runtime Key Mask, Corrected `0x0C5x`

- Recovered the live record-layer keys from the running client's own memory slot and decrypted a real map connection end to end: attestation frame (252 B), `0x008E "RoRe Classic Rewrite"`, `0x0091 "prontera.gat"`, `0x0C59`, and 11 live `0x0C5x` questions with their answers (3 × `RSHB`, 3 × `RSUP`, 3 × `RSMC`, 2 × `RSLP`, all `status=0`).
- Added [`08-runtime-memory-and-key-recovery.md`](servers/rore-rewrite/rog-shield/08-runtime-memory-and-key-recovery.md): measured live slot layout, proof that `+0x08`/`+0x28` are **zeroed** after the handshake, the exact per-slot 64-byte `BCryptGenRandom` mask (`stored = true ^ mask64`, delta-flipped on every call, rotates ~1/s), the `server_tag` oracle used to find the mask without any VA→PA translation, and the limits (per-connection; consistent suspend snapshot required).
- Corrected [`01`](servers/rore-rewrite/rog-shield/01-architecture-and-protocol.md) §2.5 (exact mask algorithm) and §4 (rebasing + zeroed-field caveats); [`03`](servers/rore-rewrite/rog-shield/03-control-plane-0c5x.md) (status, `0x0C50` is a 42 B unit-name broadcast not a "tick", added `0x0C5C`, **correct `RSLP` MAC = `K2`/`RS-LP-2`**, new §7 with decrypted samples, HMAC verification and §7.6 VM memory reads); [`06`](servers/rore-rewrite/rog-shield/06-corrections-and-pitfalls.md) (rows 24–33); [`patch-86`](servers/rore-rewrite/rog-shield/patches/patch-86-783a6b6f.md) §10.
- Verified independently that `AttestKey = 2a41b6fe…`, `exe_hash`, `grf_hash`, `DllSelfHash` and the `RSHB`/`RSMC`/`RSUP` HMAC layouts are correct for Patch 86. **`RSLP` MAC solved** from the Patch 86 binary (`0x0FBE80`): `K2 = HMAC(AttestKey,"RS-LP-K2"||c2s||s2c)`, tag = `HMAC(K2,"RS-LP-2"||cpub||spub||ans[0:84])` — verified 2/2 on the decrypted live answers; the documented `"RS-LP-1"`/`AttestKey` form is the binary's unused sync branch.
- Cross-linked from [`README.md`](servers/rore-rewrite/README.md) and [`INDEX.md`](INDEX.md). No credentials, real HWIDs, `p=` values, keys or raw captures were added (SCHEMA §1, Sanitization).
- Follow-up (same day, local `RoRe_v6` re-patched to `patch_id 92`, `rog_shield.dll` still `783a6b6f`): decoded both live `0x0C5B` programs — they read fixed `RoRe_Client.exe` `.data`/`.text` addresses; an offline re-run with the file image reproduces `status=0` and the exact step counts (49/42) but the transcript depends on runtime `.data` globals, so it is not reproducible from the build alone (`03` §7.6).
- **Second full capture (31.5 min, login → map)** decrypted end to end: 319 C2S / 2,067 S2C frames, **63/63 answer MACs valid** (including 15 `RSLP` with the `K2` formula), VM steps reproduced 15/15, plus new opcodes `0x0C52` (42 B unit name) and `0x0C5C` (8 B) documented in `03` §1 / §7.7.

## 2026-12-01 - OpenKore Profile Docs: Full Stock Utility Lists, Mode B Caveats, & Installer Notes

- Aligned the Eternal-Origin integration step 4 and package READMEs with the full stock-utility `loadPlugins_list` (adds `OTP`, `LatamChecksum`, `AdventureAgency`, `LATAMTranslate` alongside `reconnect`) instead of a minimal `eoPlayGuard`-only list.
- Added the same full stock list to the shared OpenKore guide, the Rune/EO/RoRe profile templates, and `install.ps1 -Profile`; removed the duplicate `charlogin` sentence in the Rune page.
- Added 24-hour `pauseCharLogin` caveats and a Mode B expected-console block to the EO page, plus the RoRe hold caveat.
- Made hold-at-character-selection explicitly **opt-in** across the guide and the Rune/EO/RoRe pages: Mode A is the default and proceeds to the map; Mode B is used only when the operator explicitly requests a hold. The installer's config comments and Next-steps note say the same.
- Added `portalCompile 1` to the Rune/EO/RoRe Mode A/B config examples and the EO installer's generated config, plus a guide note: stock OpenKore's first-run `Compile portals?` prompt otherwise blocks headless `--control` launches with no log.
- `install.ps1` now writes Mode A/B comments into a freshly created profile config and prints a hold note in its Next steps.

## 2026-12-01 - Multi-Server Profile Hardening: Ready-to-Copy `sys.txt` Templates, Mode A/B Configs, & `install.ps1 -Profile`

- Hardened [`guides/openkore/01-multi-server-profiles.md`](guides/openkore/01-multi-server-profiles.md): replaced placeholder `sys.txt` with 3 ready-to-copy per-server `profiles/<slug>/sys.txt` blocks (keeping stock utilities including `reconnect`, excluding `profiles` so `--control` never hangs silently), aligned global `control/sys.txt` guidance, added 24-hour `pauseCharLogin` caveat for `pinCode 0` servers, and corrected `Settings.pm:212` line reference.
- **Rune Classic:** aligned [`01-protocol-and-gates.md`](servers/rune-classic/gepard/01-protocol-and-gates.md) §5 (13 overrides incl. `0825`/`0AF5`); split [`02-openkore-integration.md`](servers/rune-classic/gepard/02-openkore-integration.md) into explicit Mode A (Full Login) vs Mode B (Hold at Character Selection) config blocks, `profiles/rune-classic/sys.txt` + `timeouts.txt` copy blocks, and separate Mode A/B pass criteria.
- **Eternal-Origin:** updated [`install.ps1`](servers/eternal-origin/tools/openkore/install.ps1) with `-Profile <slug>` (creates/merges `profiles\<slug>\sys.txt` with stock utilities + `eoPlayGuard`, merges `debugPacket_exclude 0BF6` into existing files, warns if `profiles` plugin is present, and prints the exact `--control`/`--sys`/`--logs` launch command); updated [`02-openkore-integration.md`](servers/eternal-origin/playguard/02-openkore-integration.md) (Mode A/B blocks, `profiles/` paths) and [`01-playguard-and-hwban.md`](servers/eternal-origin/playguard/01-playguard-and-hwban.md) (clarified `95eternal...`/`96eternal261169.thor` archive names vs Patch 22/23).
- **RoRe & Schema:** unified [`07-openkore-integration.md`](servers/rore-rewrite/rog-shield/07-openkore-integration.md) on `profiles/rore-rewrite/` (`sys.txt` with stock utilities + `charfix`, `config.txt`), and added `> **Status:**` headers to `05-static-inspection-playbook.md`, `06-corrections-and-pitfalls.md`, `GRF-V3-NOTES.md`, and `shields/gepard/01-gepard-roplay-bypass.md`.

## 2026-12-01 - Added Multi-Server OpenKore Profile Standard, `eoPlayGuard.pl` HWID Normalization, & Rune `0x4753` Registration

- Added shared cross-server guide [`guides/openkore/01-multi-server-profiles.md`](guides/openkore/01-multi-server-profiles.md) verified directly against OpenKore `Settings.pm`, `profiles.pl`, and `Receive.pm`: standard `profiles/<server-slug>/` layout, `--control="profiles\<slug>;control" --sys=... --logs=...` launcher (no non-existent `--timeouts`, avoids `profiles.pl` menu stall and `--config`-only plugin bleed), `RagexeRE_2021_11_03.pm` inheritance isolation, safe placeholder rules (no `loginPinCode 0000`, no lowercase HWID placeholders), and separate `pinCode 0` vs `pinCode 1` character-select hold recipes.
- **Eternal-Origin:** normalized `uc($eo{hwid})`/`uc($eo{block1})`/`lc($eo{grf_a})` with regex validation in [`eoPlayGuard.pl`](servers/eternal-origin/tools/openkore/eoPlayGuard/eoPlayGuard.pl); updated [`02-openkore-integration.md`](servers/eternal-origin/playguard/02-openkore-integration.md) with uppercase HWID preflight check, accurate `Unknown switch: 5564` troubleshooting, and profile launcher.
- **Rune Classic:** added missing `$self->{packet_list}{'4753'} = ['gepard_request', 'a*', [qw(data)]]` to [`Receive/kRO/RuneRO.pm`](servers/rune-classic/tools/openkore/Receive/kRO/RuneRO.pm); added `0x0825: 8` & `0x0AF5: 8` to the §4 `recvpackets_rune.txt` generator (matching canonical `tools/openkore/recvpackets_rune.txt`); updated [`02-openkore-integration.md`](servers/rune-classic/gepard/02-openkore-integration.md) with `0x4753` registration requirement, `pinCode 1` hold behavior (`pauseCharLogin` bypassed), guarded `sendCharLogin`, and `loginPinCode` placeholder warning.
- Cross-linked from [`README.md`](README.md), [`INDEX.md`](INDEX.md), and all 3 server OpenKore integration guides.

## 2026-12-01 - Full Wiki Audit, Code-Review Bugfixes, Patch-Doc Sync, & Verifier Upgrade

- **Code fixes (P0/P1/P2):**
  - RoRe tools: fixed `rore_proto.py --selftest` (`argv` forwarding to `loopback_patch70.main()`), added frame-length guard and `|q=` error logging; fixed `test_default_build.py` (default `--expect patch86` + accurate `SKIP`/`PASS`/`FAIL` legacy summary); fixed `fake_server.py` CLI parsing & import-time crash; fixed `verify_patch70.py` 32-bit `patch_id` decode; fixed `thor_list.py` path-traversal check; improved `rore_proxy3.py` (`_learn()` updates + closing session in `_c2s`) and `rore_build.py` (zero-pad virtual tail + reloc bounds); fixed `charfix.pl` hook leaks on unload and unified `_roam_enabled()`; fixed `native/rore_proto.c` compile error (`pe.len`) and `rore_hkdf_expand` bounds check + `rore_proto.h` `RSMC` status comment; updated `patch70_q.py` docstring and `q_quote()` validation.
  - Eternal-Origin tools: fixed `eoPlayGuard.pl` binary `$accountID`/`$charID` `unpack('V', ...)` and reconnect/unload cleanup; fixed `oob.py` non-blocking `sendall()` via `select()` + frame size cap; fixed `eo_hwid.py` 64-bit check & SMBIOS `slen >= len(d)`; fixed `grf_table.py` offset check (`HEADER_LEN + r[0]`) and removed hardcoded paths in `grf_table.py`/`grf_ks_extract.py`; cleaned `make_block1.py`.
  - Rune Classic & Shared tools: fixed `Send/kRO/RuneRO.pm` `'0AF5'`/`'0825'` templates (`'v V'`); fixed `grftool/Program.cs` path traversal, `nul + 18` bounds check, `keys`/`rle`/`offinfo` arg bugs, and Regex timeout; hardened `guides/patcher/craft_extract.py` (Zip Slip check + `with open`) and `check_patcher.py` (network error handling); fixed `guides/capture/pcap_tools.py` 64-bit EPB timestamp and SYN-only direction mask; fixed `capture.ps1` `pktmon` cleanup error handling.
- **Patch-doc sync & sanitization:**
  - Synced Eternal-Origin `README.md` §2, `grf/grf-case-study.md` (Patch 21 → 26), `01-playguard-and-hwban.md`, `tools/README.md`, and rewrote `eoPlayGuard/README.md` + `config.txt`.
  - Synced RoRe `01`/`02`/`03`/`06` with Patch 86 RVAs/variants, marked `patch-70` superseded, fixed `patch-57` `RSMC` status, fixed `GRF-V3-NOTES.md` (`new_1-1` live spawn + links), and cleaned `tools/README.md`, `tools/native/README.md`, `patch-baseline-9e480bbd.md`.
  - Synced Rune Classic `README.md`, `grf/grf-decryption.md` (removed `roBrowser` reference), and `tools/README.md`; updated root `README.md` and `INDEX.md`.
  - Removed all hardcoded personal paths (`C:\Users\<user>\...`) across docs, Python, C#, and `.csproj` (`$(PatcherLibsDir)`), and deleted stale `__pycache__/*.pyc`.
- **Verifier upgrade:** upgraded `.agents/skills/wiki-curator/scripts/verify_wiki.py` to validate `#anchor` targets, BFS reachability from root entry points, and hardcoded personal paths / webhook tokens across both `.md` and code files (`TOTAL_MD=37 BROKEN_LINKS=0 ORPHANS=0 SANITIZATION_WARNINGS=0`).

## 2026-12-01 - Live Patch 86 Verification: Full Login → Create → Map → Logout

- Ran a **live Patch 86 session** against `35.186.213.204:22093` using the pure-Python relay (`rore_proxy3.py`) and a client updated to Patch 89 content / Patch 86 DLL (`783a6b6f`):
  - Login accepted with a freshly generated **synthetic HWID** (no real machine identifiers); no `0x0C57` code 4/9/15/16/17.
  - Empty account → `autocreate` created `A000A0DC4` (Novice, slot 0) → entered `new_1-1` at `(53,111)` → clean logout.
  - `0x0C5B` LiveProof was **observed live for the first time**: 187 B on the map connection immediately after `in_game`, captured to `liveproof.log`, not answered (session closed before the 15 s VM timeout).
- Updated [`servers/rore-rewrite/rog-shield/patches/patch-86-783a6b6f.md`](servers/rore-rewrite/rog-shield/patches/patch-86-783a6b6f.md) (§7 resolved + new §9 live session), [`README.md`](servers/rore-rewrite/README.md) (status matrix), [`01`](servers/rore-rewrite/rog-shield/01-architecture-and-protocol.md), [`02`](servers/rore-rewrite/rog-shield/02-attestation-and-hwid.md), [`03`](servers/rore-rewrite/rog-shield/03-control-plane-0c5x.md), [`06`](servers/rore-rewrite/rog-shield/06-corrections-and-pitfalls.md), [`07`](servers/rore-rewrite/rog-shield/07-openkore-integration.md) (`autocreate`, live sequence, code 17 fix, `0x0C5B` observation), [`tools/README.md`](servers/rore-rewrite/tools/README.md), and [`INDEX.md`](INDEX.md).
- No credentials or raw captures were added; only the synthetic test HWID and in-game character name are recorded.

## 2026-12-01 - Tooling Fix: Curated RoRe Tools Now Run From the Wiki, Patch-Feed Re-Check, & Patch 86 `|q=` Ported

- Re-ran the 2-stage read-only check on all 3 client folders; feeds unchanged from the audit below: **RoRe** local `rore.dat = 82` → remote `89` (`86 rog_shield.dll` + `89 iteminfo`), **Rune Classic** `32` → `33` (`patch_25691127_174152.craft`), **Eternal-Origin** `25` → `26` (`99eternal291169.thor`).
- Made `servers/rore-rewrite/tools/` usable from the wiki checkout (they previously assumed the original research tree `RoReClassic Rewrite/tools/`):
  - Added [`tools/python/_paths.py`](servers/rore-rewrite/tools/python/_paths.py): resolves game folder / DLL / probes / evidence via CLI arg → `RORE_GAME_DIR` / `RORE_DLL` / `RORE_PROBE_DIR` / `RORE_EVIDENCE_DIR` → source layout → common `Desktop/*` installs; generated output goes to `%TEMP%\rore-tools` so the checkout stays clean.
  - Fixed startup crashes in `attest_proof.py`, `dll_selfhash_verify.py`, `fake_server.py`, `loopback_patch70.py`, `rore_build.py`, `rore_proto.py --selftest`, `verify_patch43.py`, `verify_patch70.py`, `liveproof_selftest.py`, `rslp_build.py`, `anti_cheat_map.py`, `hash_manifest.py`, `rore_proxy3.py`, `test_default_build.py`, `hwid_from_machine.py`, `patch70_q.py`.
  - **Functional bug:** `rore_proto.py` called `patch70_q.q_quote()`, which did not exist, so every Patch-70 attestation silently sent `|q=-` (server would answer `0x0C57`). Added `q_quote()` to `patch70_q.py`; `test_build.py`, `rore_proto.py --selftest`, and `loopback_patch70.py` now pass (`PASS=True`, `q_sent == q_expected`).
  - Added the missing baseline harness source [`tools/c-probes/handshake_fake.c`](servers/rore-rewrite/tools/c-probes/handshake_fake.c) (copied clean from the research tree; baseline `9e480bbd` only — `fake_server.py` now refuses other builds with a pointer to `loopback_patch70.py`).
  - `verify_patch70.py` gained `--allow-content-drift` (accepts a newer `rore.dat` and a content-patched `retro_patch.grf`); the local Patch-70 folder now verifies `94/94` instead of `93/96`.
  - `rore_proxy3.py` now warns only for unknown builds and logs the detected family (`Patch 70` / `Patch 86`).
  - **Patch 86 `|q=` ported:** extracted the 11 variant functions (`0x02FB80..0x032570`) and added [`tools/python/patch86_q.py`](servers/rore-rewrite/tools/python/patch86_q.py) + [`tools/c-probes/q86_probe.c`](servers/rore-rewrite/tools/c-probes/q86_probe.c). Verified **352/352** oracle vectors (11 variants × 16 nibbles × 2 key sets) against `rog_shield.dll 783a6b6f`. `rore_proto.py` now selects Patch 86 automatically from `AttestKey = 2a41b6fe…`, uses the rotated `RSHS2` Key `A` (`b22d4739…`), and `test_build.py --expect patch86` passes the full offline handshake + attestation + fake login. Parameters documented in [`02-attestation-and-hwid.md`](servers/rore-rewrite/rog-shield/02-attestation-and-hwid.md) §5.3.
  - **Fake-HWID loopback on Patch 86:** `loopback_patch70.py` is now build-aware (`--game-dir` / `--dll` / `--host-exe`; picks a `B`-dependent variant). `--game-dir <patch86>` → `PASS=True` with fake HWID `deadbeefcafebabe`, random fake user/pass, `q_uses_B=True`, `q_sent == q_expected`, `0x0064` login sealed/opened, and tampered `q` rejected; Patch 70 still `PASS=True`.
  - Re-validated against real binaries: `build_audit.py` on the Patch-86 DLL re-derives `AttestKey = 2a41b6fe…ab4ad2` and `DllSelfHash = 9b63dd1b…448e98` (matches the patch report); `dll_selfhash_verify.py`, `patch_compare.py`, `thor_list.py`, `xref.py`, `sigscan.py`, `disasm.py`, `hash_manifest.py`, `anti_cheat_map.py` all run.
- Updated [`tools/README.md`](servers/rore-rewrite/tools/README.md) with the run-from-wiki workflow, env vars, probe build command, and Patch 70/86 support; `verify_wiki.py` → `BROKEN_LINKS=0 ORPHANS=0 SANITIZATION_WARNINGS=0`.

## 2026-12-01 - Full 3-Server Patch Audit: RoRe Patch 86 (`rog_shield.dll` `783a6b6f`) + Patch 89, Eternal-Origin Patch 26 (`grf_a`), & Rune Classic Re-Verification

- Ran 2-stage read-only patch check (`guides/patcher/check_patcher.py --inspect`) across all 3 live client folders (`RoRe_v6`, `Rune-Ro`, `Eternal-Origin`):
  - **RoRe (`RoRe_v6`, local `rore.dat = 82` → remote Head `89`):**
    - **Patch 86 (`0x56`, `202611301546rogshield_dll.thor`, `1,113,236 B`, `sha256:b9e410d0…cfa5c5`) — NEW `rog_shield.dll` (`1,820,160 B`, `783a6b6f1eef05f4…480d2ca`, PE timestamp `2026-11-29 23:59:20 UTC`):**
      - Per-build crypto rotated: `AttestKey` (Mode 2) = `2a41b6fea1c26435d7cc62b2b2c8921ff7690d91105348b992f3cbefa5ab4ad2` (`.ggk` zeroed-reloc SHA-256 `6c3754f2…4e35`), `DllSelfHash` (`RSDHASH1` @ `0x1389D8`) = `9b63dd1b83afc3a7dfc0a997f1245f1d1e313b5e490345e9d7cfba4e4a448e98`, **`RSHS2` / `|q=` Shared Key `A` rotated** to `b22d47395bb0b857b7b7f8e58ed90e57` (`[0x1631DC] ^ [0x133AC8]`).
      - **`|q=` quote completely rotated** (`0x0EF080`): **11 variants** via `server_pub[0x0D] % 11` (was `% 12`), `B` nibble via `server_pub[0x16] & 0x0F` (was `[3] & 0xF`), 9/11 host-exe bound (`0,1,2,3,4,6,8,9,10`), new `T1`/`T2` (`0x133A7C`/`0x133A9C`), 11 functions `0x02FB80..0x032570`.
      - **Anti-cheat / forensics upgrades:** migrated `Process32First`/`Next` → `NtQuerySystemInformation` with slow-list watchdog strings, added `ADVAPI32` SID/DACL handle auditing (`dacl-would-deny`, `SeDebugPrivilege`, 24 h dedup), expanded remote-desktop list (`AweSun`, `ToDesk`, `SunloginClient`, `UltraViewer`, `SRServer`/`SRFeature`, `winvnc`/`tvnserver`/`vncserver`/`sunshine`, `TeamViewer_Desktop`), added click-distribution counter (`clicks outside the first 16 spots`), `Petrus Eduard Verbeek` signer, `SIGNO KB-721`/`KB-724`, and `HookDLL.dll`.
      - Created full patch report [`servers/rore-rewrite/rog-shield/patches/patch-86-783a6b6f.md`](servers/rore-rewrite/rog-shield/patches/patch-86-783a6b6f.md) and updated [`servers/rore-rewrite/README.md`](servers/rore-rewrite/README.md), [`01-architecture-and-protocol.md`](servers/rore-rewrite/rog-shield/01-architecture-and-protocol.md), and [`02-attestation-and-hwid.md`](servers/rore-rewrite/rog-shield/02-attestation-and-hwid.md).
    - **Patch 89 (`0x59`, `202611301648iteminfo.thor`, `1,197,690 B`, `sha256:3dc7ae0a…3d4f089d`) — content-only:** updates `SystemEN\itemInfo.lua` (`18,236,353 B`, `e8e1d6a4…`) and `System\monster_size_effect_new.lub` (`87,504 B`, `1147c5e8…`, unchanged).
  - **Eternal-Origin (`Eternal-Origin`, local `rag.dat = 25` → remote Head `26`):**
    - **Patch 26 (`0x1A`, `99eternal291169.thor`, `1,802,877 B`, `sha256:b776cd6a…8140919`) — content-only (`grf_a` updated):** replaces `System\itemInfo_true.lub` (`19,461,319 B`, `sha256:848d0877ed0ddee3…`), moving PlayGuard `0x5564 → 0x5567` `grf_a` to **`3a3135c1d5989f10685357d7422f515e6fbeda33cdc7d84c01eafc58319b9548`** (`PlayGuard.dll`, `Rag.exe`, `map_cache.grf`, and all 7 GRFs unchanged).
    - Updated [`servers/eternal-origin/README.md`](servers/eternal-origin/README.md), [`servers/eternal-origin/playguard/01-playguard-and-hwban.md`](servers/eternal-origin/playguard/01-playguard-and-hwban.md), and [`servers/eternal-origin/tools/openkore/eoPlayGuard/config.txt`](servers/eternal-origin/tools/openkore/eoPlayGuard/config.txt).
  - **Rune Classic (`Rune-Ro`):** Re-verified local `Rune.dat = 32` and remote head **Patch 33** (`patch_25691127_174152.craft`); no new patches since 2026-11-28, all core binaries (`gepard.dll`, `rune-ro.exe`, `cps.dll`, `patch.grf`) unchanged.
- Updated root [`README.md`](README.md) and [`INDEX.md`](INDEX.md).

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

- Audited `RoRe_v6` (local folder still at Patch 70 / `0x46`, `b1da3292`) and queried the `RoRe_Patcher.conf` live patcher feed (`http://patcher.roretro.com/rore/main.ini` → `plist.txt` → `http://dl.ro-re.com/rore-patch/`):
  - Found 3 active patches above Patch 70: **Patch 73** (`202611262251lua.thor`, 9 Lua/table files → `retro_patch.grf`), **Patch 81** (`202611272332worldmap.thor`, `worldmap.jpg` → `retro_patch.grf`), and **Patch 82** (`202611272354iteminfo.thor`, `SystemEN\itemInfo.lua` + `System\monster_size_effect_new.lub` → root).
  - Confirmed all 3 are **content-only**; the latest `rog_shield.dll` patch in `plist.txt` remains Patch 67 (`202611231801rogshield_dll.thor` = `b1da3292`), so `rog_shield.dll`, `RoRe_Client.exe`, `rog_shield.grf`, and all protocol/attestation parameters are unchanged.
- Fixed `use_grf=1` target-GRF header offset parsing in [`servers/rore-rewrite/tools/python/thor_list.py`](servers/rore-rewrite/tools/python/thor_list.py) and verified it against all 3 downloaded `.thor` archives.
- Updated [`servers/rore-rewrite/rog-shield/patches/patch-70-b1da3292.md`](servers/rore-rewrite/rog-shield/patches/patch-70-b1da3292.md), [`servers/rore-rewrite/README.md`](servers/rore-rewrite/README.md), [`README.md`](README.md), and [`INDEX.md`](INDEX.md).

## 2026-11-27 - Added Eternal-Origin OpenKore Integration & Curated Tools

- Added [`servers/eternal-origin/playguard/02-openkore-integration.md`](servers/eternal-origin/playguard/02-openkore-integration.md): direct OpenKore (`XKore 0`) + `eoPlayGuard` plugin, full login/char/map sequence, `0x5560`/`0x5561`/`0x5568`, fake `profile_*`, `0x0BF6 -1`, `recvpackets_eo.txt`, OOB monitor/assist helper, and symptom-first troubleshooting.
- Live-tested on 2026-11-27: login -> char -> map to `new_1-1.gat` with a synthetic HWID and fake CPU/RAM/disk; the server accepted the session.
- Copied the live-tested plugin + table into [`servers/eternal-origin/tools/openkore/`](servers/eternal-origin/tools/openkore/): `eoPlayGuard/` (including pure-Perl `lib/Digest/SHA.pm`; `block1.txt` is generated locally from `PlayGuard.dll`), `recvpackets_eo.txt`, `install.ps1`, and `README.md`.
- Added `tools/python/`: `eo_hwid.py`, `make_spoof_hwid.py`, `make_block1.py`, `compare_packets.py`; added `tools/powershell/capture_oob.ps1`.
- Documented the `0x0BF6` missing-length fix (kRO emote pack list, OpenKore #3915), the `Utils::launchApp` OOB launch fix, and the remaining AES-256-GCM `moniter.enc` key/nonce gap.
- Updated [`servers/eternal-origin/README.md`](servers/eternal-origin/README.md), [`servers/eternal-origin/tools/README.md`](servers/eternal-origin/tools/README.md), and [`INDEX.md`](INDEX.md).

## 2026-11-27 — Completed Eternal-Origin `HWID`, `0x5568` (`SPEC`), AES-256-GCM Monitor & Assist Verification

- Direct independent binary verification against live `Eternal-Origin` (`PlayGuard.dll` & `Rag.exe`):
  - Confirmed `0x70526231` SMBIOS parser defect (`cmp al, 1; jne 0x70526240` → `"NOSMBIOS"`) and `0x70552320` single-winner adapter scoring (`MACS`), closing the 5-field `HWID` (`0x705252D0`) specification.
  - Confirmed `0x5568` (`196 B`, `0x7058106F`) `"SPEC"` tag assembly (`0x70581300..0x705813D4`) and `SHA256(session_key + "%08X"(X) + "SPEC").upper()` block-2 formula.
  - Confirmed `moniter.enc` uses **AES-256-GCM** (`L"AES"` @ `0x2465B8`, `L"ChainingModeGCM"` @ `0x2465C0`), Assist HTTP (`168.222.60.40:3000`) is Gravity UI settings sync (`CAccountLinkedUserDataLoadAsyncWork.cpp` @ `0xBD7B95`), and `0x0BF6` (`-1`) is the modern kRO emote pack list packet.
- Updated [`servers/eternal-origin/playguard/01-playguard-and-hwban.md`](servers/eternal-origin/playguard/01-playguard-and-hwban.md) and [`servers/eternal-origin/README.md`](servers/eternal-origin/README.md).

## 2026-11-26 — Updated Eternal-Origin to Patch 23 (`0x17`) + Verified `identity`, `HWID`, `0x5561`, `PGAS` & Corrections

- Direct independent verification against live `Eternal-Origin` (no research scripts executed):
  - Confirmed Patch 23 (`rag.dat` `patch_id = 0x17` = 23): `ro-map.grf` (`853,403 B`, `308abb24...`) and `System\itemInfo_true.lub` (`19,461,242 B`, `4692d7d2...`) changed live GRF Hash `A` to `5928eefa0f7af4e29123882b0c29ebbff513b357a475bde06e7d6d259d06ed1b` (`PlayGuard.dll` & `Rag.exe` unchanged).
  - Independently derived `identity` (`x85OQnUg…ZS5PDR6`) from live `PlayGuard.dll` `.rdata` tables `0x70738B60/70/78`.
  - Confirmed `playguard_assist.dat` (`PGAS` 28 B writer @ `0x70530223`), `mode=assist(no_kick)`, `scanner_report.log`, `donate_rates.json`, `NOMAC`, and `map_cache.grf` `ws://{}:{}/ws?user={}` (`168.222.20.58:8080`).
  - Documented full Login→Char→Map flow (`0x0436` = **23 B**, `0x5561` 144 B proof, `0x5568` 196 B, `0x0283` carrying embedded `0x5562`) and **caught cross-server capture cross-talk**: `168.222.20.31:25603` (`0x0438`) is Rune Classic's map server running concurrently during capture, not Eternal-Origin's Hwban server.
- Updated [`servers/eternal-origin/playguard/01-playguard-and-hwban.md`](servers/eternal-origin/playguard/01-playguard-and-hwban.md), [`servers/eternal-origin/README.md`](servers/eternal-origin/README.md), [`README.md`](README.md), and [`INDEX.md`](INDEX.md).

## 2026-11-26 — Added Eternal-Origin `PlayGuard.dll` (`0x556x`) & `Hwban-V3` Static Architecture Page

- Independently verified all new `Eternal-Origin` claims directly against live `Eternal-Origin` (`Rag.exe`, `PlayGuard.dll`, `map_cache.grf`) without running research scripts:
  - Confirmed `Rag.exe` Debug Directory `TimeDateStamp = 1752109607` (`2025-07-10 01:06:47 UTC`) + `Release V142 C++20\Ragexe.pdb` → **Ragexe RE `2025-07-16` (`PACKETVER 20250716`)**.
  - Confirmed all 8 `0x556x` opcode getters (`0x70594D20..0x70594FC0`), `0x5560` 209 B (`0xD1`) preauth/HWID builder (`0x70527700`, `action=report_only` flag at `+0xD0`, `PlayGuard.dll` SHA-256 at `0x7052908F`), `0x5565` 8 B (`0x705666F4`), `0x5568` 196 B (`0x7058106F`), and confirmed **no RO game-packet encryption** (`pkt_session_key` at `0x706DBE80` has only 10 xrefs; `BCryptEncrypt` is only called at `0x705B3193` for `moniter.enc`).
  - Confirmed `PG-C=` 40×7 substitution table (`0x7074EF80..0x7074F0C0`, no HWID), `moniter_ws`/`moniter_shot` (`168.222.60.37:8080`, server-on-demand), and `map_cache.grf` `_DllMain@12` (`0x10005520` → startup worker `0x10004F10` → 4×32 B HWID → `168.222.20.58:8080`).
- Created [`servers/eternal-origin/playguard/01-playguard-and-hwban.md`](servers/eternal-origin/playguard/01-playguard-and-hwban.md) and updated [`servers/eternal-origin/README.md`](servers/eternal-origin/README.md) and [`INDEX.md`](INDEX.md).

## 2026-11-26 — Added Known-Plaintext GRF Keystream Attack to Eternal-Origin Case Study

- Independently verified the GRF Editor PRGA keystream-reuse attack (`i0 = size_decompressed & 0xFF`) directly on live `ro-patch.grf` + `data.grf` (`bar_01.rsm` recompressed with `zlib level=6, memLevel=2` → `ks79` SHA-256 `9c6b8149..2cfe2a` → `data\clientinfo.xml` decrypted to `<no_free_server></no_free_server>` stub, 18/18 aligned entries PASS).
- Documented known-plaintext sourcing strategy (same-client plain GRFs, cross-server decrypted kRO `data.grf` from RoRe/Rune, and loose/patch files) in [`servers/eternal-origin/grf/grf-case-study.md`](servers/eternal-origin/grf/grf-case-study.md).

## 2026-11-26 — Added Eternal-Origin GRF Case Study & PlayGuard GRF Hash Challenge

- Audited live `Eternal-Origin` directly (PE/GRF/hash/zlib checks):
  - Solved `rag.dat` (`zlib.decompress(raw[10:], 15)` → `patch_id = 0x15` = 21).
  - Confirmed `ro-patch.grf` (1,452 files, plaintext `data\bind_ip.xml` → `168.222.60.40:6900`) and `ro-main.grf` (28,294 files) are plain zlib, while both `data.grf` (222,554 files) and `ro-style.grf` (426,571 files) share GRF Editor PRGA `__encryption.info` CRC `0x25F7D264` (key inside WinLicense/Themida `.nemo` VM in `Rag.exe`, no `cps.dll`).
  - Verified `eo_grfhash.py` (`0x5564 → 0x5567` 138 B reply) byte-for-byte against live files (5/5 PASS).
- Created `servers/eternal-origin/` (`README.md`, `grf/grf-case-study.md`, `tools/README.md`, `tools/python/grf_table.py`, `tools/python/eo_grfhash.py`) and updated root `README.md` and `INDEX.md`.

## 2026-11-25 — Added RoRe OpenKore Integration & Updated Patch-70 Relay Tools

- Wrote [`servers/rore-rewrite/rog-shield/07-openkore-integration.md`](servers/rore-rewrite/rog-shield/07-openkore-integration.md) from the local working stack (pure-Python relay ↔ OpenKore, `RagexeRE_2021_11_03.pm`, `charfix.pl`, 16 `recvpackets_rore.txt` overrides, offline test commands, and troubleshooting — viewer excluded).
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

- Verified live `Rune-Ro` (`data.grf`, `patch.grf`, `gepard.grf`, `cps.dll`, `DATA.INI`, `Rune.dat = 32`) directly in Python without trusting old notes:
  - **New static key finding:** `Rune-Ro\cps.dll` at offset `0x296A4` (260 bytes, `*47` obfuscation) yields the exact 256-byte `rune_grf_sbox.bin` (`SHA-256 = 5ADE9471..0077BB`), eliminating the old 802 MB memory-dump requirement.
  - Confirmed RC4-PRGA (`i0 = size_decompressed & 0xFF, j0 = 0`) + zlib passes 40/40 random entries + named spot checks on `data.grf` (`207,446` files) and `patch.grf` (`463` files), and `gepard.grf` (`594` files) is plain zlib.
- Created `servers/rune-classic/` (`README.md`, `grf/grf-decryption.md`, `tools/README.md`, `tools/grftool/`).
- Updated root `README.md` and `INDEX.md`.

## 2026-11-25 — Direct Binary Audit of Live `RoRe_v6`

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
