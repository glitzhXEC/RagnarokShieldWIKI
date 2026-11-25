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

## Server: RoRe : Rewrite The Story (`servers/rore-rewrite/`)

Source research: `RoReClassic Rewrite` (status as of 2026-11-25, Patch 70 `b1da3292`).

| Category | Page | Summary |
|---|---|---|
| **Overview** | [`servers/rore-rewrite/README.md`](servers/rore-rewrite/README.md) | Server identity, game TCP endpoints, full patch timeline (Baseline → Patch 42 → 57 → 70), status matrix |
| **Rog Shield Core** | [`01-architecture-and-protocol.md`](servers/rore-rewrite/rog-shield/01-architecture-and-protocol.md) | 3-layer stack, X25519 + RSHS2 (48 B hello), HKDF-Expand (`0x01`), RFC 8439 ChaCha20-Poly1305, state machine, test vectors |
| **Rog Shield Core** | [`02-attestation-and-hwid.md`](servers/rore-rewrite/rog-shield/02-attestation-and-hwid.md) | Attestation frame, 175 B HMAC proof, AttestKey mode 1/2, `RSDHASH1` DllSelfHash, HWID/id8 formulas, Patch 70 `\|q=` (12 variants + host-exe `B`), `dev_token.bin`, flags |
| **Rog Shield Core** | [`03-control-plane-0c5x.md`](servers/rore-rewrite/rog-shield/03-control-plane-0c5x.md) | `0x0C50`..`0x0C65`, `RSHB` (52 B), `RSUP` (100 B), `RSMC` (116 B + Patch 57/70 status/kind=1 fixes), `0x0C5B` LiveProof VM (29 opcodes) + `RSLP` (116 B), `0x0C57` notice codes |
| **Rog Shield Core** | [`04-anti-cheat-and-forensics.md`](servers/rore-rewrite/rog-shield/04-anti-cheat-and-forensics.md) | BotWatch W1–W15, loopback/XKore detection, input hooks (`WH_KEYBOARD_LL`/`WH_MOUSE_LL`), RDP/screen-viewer forensics, Discord webhooks (redacted), negative findings |
| **Playbook** | [`05-static-inspection-playbook.md`](servers/rore-rewrite/rog-shield/05-static-inspection-playbook.md) | 8-step offline static inspection workflow, anchor table, and quick Python scanner template for new patches |
| **Pitfalls** | [`06-corrections-and-pitfalls.md`](servers/rore-rewrite/rog-shield/06-corrections-and-pitfalls.md) | Consolidated list of myths/bugs that broke earlier analysis (frame tag order, HKDF `0x01`, recv ctr=1, RSMC status, 0x0C5B seed dword, etc.) |
| **Patch Delta** | [`patches/patch-baseline-9e480bbd.md`](servers/rore-rewrite/rog-shield/patches/patch-baseline-9e480bbd.md) | Baseline / Manual patch (`9e480bbd`): mode 1 AttestKey, 32 B hello, original `.text` RVAs, live DllSelfHash |
| **Patch Delta** | [`patches/patch-42-f492a0d4.md`](servers/rore-rewrite/rog-shield/patches/patch-42-f492a0d4.md) | Patch 42 (`0x2A`, `f492a0d4`): `.ggk` section, code-bound AttestKey mode 2, BotWatch W1–W10, MemCheck `0x0C5A` |
| **Patch Delta** | [`patches/patch-57-7e2c3890.md`](servers/rore-rewrite/rog-shield/patches/patch-57-7e2c3890.md) | Patch 57 (`0x39`, `7e2c3890`): `0x0C5B` LiveProof VM, enforcing RSMC `status=0` + code 15, posted-key blocking, W11–W14 |
| **Patch Delta** | [`patches/patch-70-b1da3292.md`](servers/rore-rewrite/rog-shield/patches/patch-70-b1da3292.md) | Patch 70 (`0x46`, `b1da3292`): 48 B RSHS2 hello, `\|q=` 12 variants + `RoRe_Client.exe` slice `B`, `\|sv=1`, `dev_token.bin`, `0x52311` log gate, W15/RDP forensics |
| **GRF** | [`servers/rore-rewrite/grf/grf-decryption.md`](servers/rore-rewrite/grf/grf-decryption.md) | RoRe `DATA.ini` load order, GRF v2/v3 headers & tables, Gravity keyless DES (`data.grf`), GRF Editor PRGA + `cps.dll+0x296A4` key (`retro_*.grf`), `grftool` usage |
| **Tools** | [`servers/rore-rewrite/tools/README.md`](servers/rore-rewrite/tools/README.md) | Full catalog and usage commands for curated real tools (`python/`, `c-probes/`, `native/`, `grftool/`) |
