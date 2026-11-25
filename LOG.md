# Wiki Change Log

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
