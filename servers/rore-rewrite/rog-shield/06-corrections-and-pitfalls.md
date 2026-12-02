# 06 — Corrections & Known Pitfalls

> **Status:** `PROVEN (Binary + Live)` — Every item below was disproved by disassembly, DLL probes, or live server tests. Read this before trusting any legacy notes or writing a client/relay.

| # | Wrong / Obsolete Assumption | Proven Reality |
|---:|---|---|
| 1 | Frame layout is `be32(len+16) \|\| tag[16] \|\| ciphertext` | **`be32(len+16) \|\| ciphertext \|\| tag[16]`** — Poly1305 tag is ALWAYS at the end. |
| 2 | AEAD is a custom cipher (standard ChaCha20-Poly1305 fails) | Standard **RFC 8439 ChaCha20-Poly1305**; earlier tests failed because tag position, nonce, AAD, and KDF `0x01` were wrong. |
| 3 | `c2s = HMAC(noise, "rog_shield c2s")` | Must append **`0x01`** (HKDF-Expand block 1): `"rog_shield c2s\x01"` and `"rog_shield s2c\x01"`. |
| 4 | AAD is empty / same for both directions | **`direction \|\| be64(counter)`** (9 bytes): `0x00` for `c2s`, `0x01` for `s2c`. |
| 5 | Nonce is 0 or 8 bytes | **`00 00 00 00 \|\| be64(counter)`** (12 bytes). |
| 6 | Both send and receive counters start at `0` | Send (`c2s`) starts at **`0`**, receive (`s2c`) starts at **`1`** (`0` was used by `server_tag`). |
| 7 | `server_tag` is a custom Poly1305/ChaCha function | Standard AEAD tag of **empty plaintext** under `s2c`, `nonce = 12×0x00`, `aad = 01 \|\| 8×0x00`. |
| 8 | Patch 70+ client hello is 32 bytes | Patch 70+ requires **48 bytes**: `client_pub(32) \|\| HMAC-SHA256(A, "RSHS2" \|\| client_pub \|\| shared1)[:16]` (with per-build `A`: Patch 70 `865830d1…`, Patch 86 `b22d4739…`). Bare 32 B times out silently. |
| 9 | `:23684` is the login server | `:22093` = **login**, `:22592`/`:28313` = **char**, `:23684` = **map**. |
| 10 | Proof is 171 bytes (missing version field) | **175 bytes**: `"RS-ATTEST-1"` (11) + `client_pub` (32) + `server_pub` (32) + **`u32le(1)` (4)** + `exe` (32) + `dll` (32) + `grf` (32). |
| 11 | `dll_hash` in attestation is the file SHA-256 of `rog_shield.dll` | It is **`DllSelfHash`**: `SHA-256(file with 72-byte RSDHASH1 slot zeroed)`. |
| 12 | `grf_hash` in attestation is `retro_patch.grf` or `data.grf` | It is **`rog_shield.grf`** (`741f84fb…08a2`). |
| 13 | `RSMC[9]` `status = 3` means success (old Patch 42 note) | In Patch 57+: **`0` = success**, `1` = no module, `2` = bad range, `3` = read/hash failure. Sending `3` causes immediate `code 15` kick. |
| 14 | `RSMC` `flags` bit 3 (`0x08`) means top-level window | Bit 3 is **`IsIconic`** (window minimized). |
| 15 | `0x0C5B` LiveProof seed uses the client frame counter | **False (corrected in Patch 70+):** Seed uses the server's **`question_dword`** (slot ID). Frame counter (`0x1097B91C` P70 / `0x1098BE6C` P86) is only a VM host value (`HOST sel=1`) and `RSLP` frame delta. |
| 16 | Patch 70+ `\|q=` can be computed using the relay's own executable | Variants `0, 1, 5, 7, 8, 10` (6/12 in Patch 70) and `0, 1, 2, 3, 4, 6, 8, 9, 10` (9/11 in Patch 86) hash a slice of **`GetModuleFileNameW(NULL)`** — in the real client that is **`RoRe_Client.exe`**. Relay must read `RoRe_Client.exe` from disk. |
| 17 | `dev_token.bin` is needed for login or `0x52311` is a system scan | `dev_token.bin` is an optional dev/GM ECDSA token; `0x52311` only gates opening/rotating `rog_shield.log`. Login works without it. |
| 18 | `SetWindowsHookExA` is not imported in Patch 70 | **False:** Imported at IAT `0x100FA578` and installs global `WH_KEYBOARD_LL` + `WH_MOUSE_LL` (records `vkCode/flags/time` for anti-cheat, not text exfil). |
| 19 | `data.grf` (v3) uses standard DES or Rune PRGA | `data.grf` flags `0x02`/`0x04` use **Gravity keyless single-round Feistel DES**; `retro_data`/`retro_costume`/`retro_route` use **GRF Editor keyed PRGA** (`cps.dll+0x296A4`). |
| 20 | `0x0C58` can be ignored as long as `0x0C54` is answered | **False:** five unanswered `0x0C58` while answering `0x0C54` produce `0x0C57 code 17` (observed 2026-11-19). Answer with `RSUP` `status=2`. |
| 21 | Patch 86 `\|q=` is only proven offline (352/352) | **False:** the live login server accepted the Patch 86 `\|q=` model on 2026-12-01 with a synthetic HWID (no `code 4`). |
| 22 | `0x0C5B` LiveProof never appears in a headless session | **False:** a 187 B `0x0C5B` arrived on the map connection during the 2026-12-01 live session. The relay captured it but did not answer. |
| 23 | Live login requires a real machine HWID | **False:** a fresh, internally consistent **synthetic** HWID (`p=` recomputes to the sent `hwid`) was accepted on 2026-12-01. Real identifiers are not required; the account's first-login binding is what matters. |
| 24 | The ephemeral private scalar stays readable at slot `+0x08` after the handshake | **Zeroed.** A live Patch 86 slot shows `+0x08` and `+0x28` (`client_key`) as all-zero; a post-handshake dump cannot recover either. Both `RSMC` and attestation still work, so the keys were derived and then wiped. |
| 25 | One memory dump is enough to read `c2s`/`s2c` | **False.** Storage is `stored = true ^ mask64` with a **per-slot 64-byte `BCryptGenRandom` mask** that rotates ~1/s; a dump gives `stored`, not `true`. |
| 26 | `key_mask` is a one-shot XOR | It is a **delta flip**: `stored ^= new_mask ^ old_mask`, invariant `true = stored ^ current_mask` (`c2s` uses `mask[0:32]`, `s2c` uses `mask[0x20:0x40]`). |
| 27 | Slot-array VAs (`0x10B692A8`) and the frame counter (`0x1098BE6C`) are usable live | **Only the RVAs.** A live `RSMC` reported `module_base = 0x68B30000` (DLL rebased from `0x10000000`), so every absolute VA in these pages refers to the preferred-base layout. |
| 28 | `0x0C50` is a "Tick/status" packet | **False.** Live `0x0C50` is 42 B and carries a unit id at `+4` plus a NUL-terminated player name at `+19` (e.g. `BOBbe`, `orzshop.com_2`). |
| 29 | The `0x0C5x` opcode table is complete | **`0x0C5C` exists** (8 B, `u32 = 7`) and was missing from the table. |
| 30 | `0x0C5A` only checks `rog_shield.dll` (`kind=1`) | Live questions also use **`kind=0` (`RoRe_Client.exe`)** with `rva`/`size` into the EXE (2 of 3 samples). |
| 31 | Real `RSMC` renderer `flags` are `0x0D`/`0x0E` | A live Patch 86 client answered **`flags = 0x07`** (d3d9 + ddraw + visible window, not minimized) in 3/3 samples. |
| 32 | `RSLP` MAC = `"RS-LP-1"‖cpub‖spub‖ans[0:84]` under `AttestKey` (155 B) | **Only the binary's sync branch.** The live client MACs with a derived key: `K2 = HMAC-SHA256(AttestKey, "RS-LP-K2"‖c2s‖s2c)` then `HMAC-SHA256(K2, "RS-LP-2"‖cpub‖spub‖ans[0:84])` — verified 2/2 against decrypted live `RSLP`. Both labels are runtime-decoded, not strings. |
| 33 | The client does not answer `0x0C5B` | **False.** The real client answers every `0x0C5B` with `RSLP` `status=0` (2/2 in a 3.5 min capture). The 2026-12-01 "not answered" note described the relay, not the client. |
| 34 | The `RSLP` transcript is reproducible from the client files | **Only 3/15.** Programs also read the session identity struct (`0x15D4704` AID, `0x15D4708` charID, `0x15D470C` map name, `0x15D4750`/`0x15D4758` flags) **and runtime pointers** (`0x15D4728` = `0x40E24630` in the 2026-12-02 dump). Overlaying AID/GID/map/flags still matched only 3/15. |
| 35 | A relay can answer `0x0C5B` and stay connected | **Observed kick.** Three runs that answered every `0x0C5B` were disconnected with `0x0C57 code 20` + `0x0C53` after 4 m 22 s – 4 m 42 s. |
| 36 | The kick is caused by the `RSLP` content | **Not proven.** The 4 m 22–42 s spread is equally consistent with a time-based check; the token in the notice (`2WAA`/`EE63`/`SH2A`) is random. |
| 37 | The live `rog_shield.dll` base is `0x68B30000` | **ASLR per launch.** The 2026-12-02 03:33 memory dump has the DLL at `0x6D7A0000`; only RVAs are stable, never absolute VAs. |
| 38 | The relay's `CZ_PING` gets a server pong | **False.** The real client receives `0x0B1D` (14 pongs in the 16 KB plaintext ring); the relay sent `0x0B1C` 12× and received **0** pongs. |
| 39 | The kick always follows the 3rd `RSLP` answer | **Cadence coincidence.** Questions arrive every ~2 min, so the 3rd lands at ~4.5 min; the time, not the answer count, is the better fit. |
