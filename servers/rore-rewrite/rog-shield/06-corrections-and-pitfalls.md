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
