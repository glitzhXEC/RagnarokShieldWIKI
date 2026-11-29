# LLM Wiki Schema & Operating Rules

This document defines how AI agents and human researchers should read, maintain, and extend **RagnarokShieldWIKI**.

---

## 1. Core Principles

1. **Binary-First Truth:** Every constant, RVA, packet layout, or cipher rule must trace back to binary disassembly, test vectors, or verified captures.
2. **Explicit Verification Status:** Tag claims clearly using one of:
   - `PROVEN (Binary + Live)` — confirmed in binary and accepted by live server
   - `PROVEN (Binary / Offline)` — confirmed by disassembly and/or offline oracle/selftest against real DLL
   - `INFERRED` — deduced from code/strings without live confirmation
   - `UNKNOWN` — not yet observed or verified
3. **Scope Discipline:**
   - **Include:** Shield transport crypto, attestation, HWID, control-plane challenges (`0x0C5x`), anti-cheat/forensics, per-patch deltas, GRF container/cipher decryption, and real working tools.
   - **Exclude:** Website security audits, web portals, login/registration/CAPTCHA/OTP web flows, non-game web endpoints, and raw scratch logs.
4. **Sanitization (Mandatory):**
   - Never store account credentials, passwords, `.env` secrets, or plaintext Discord webhook tokens.
   - Redact webhook tokens (keep only IDs and truncated SHA-256 hashes if needed for identification).
   - Never copy compiled `.exe`/`.obj`/`.pyc` or multi-gigabyte `.grf` files into the wiki; keep source code and small key blobs (e.g. 260-byte `rore_grf_key.bin`) only.

---

## 2. Adding a New Server

Create `servers/<server-slug>/` with the standard layout:

```text
servers/<server-slug>/
├── README.md                  # Target identity, game endpoints, build timeline, quick links
├── <shield-name>/
│   ├── 01-architecture-and-protocol.md
│   ├── 02-attestation-and-hwid.md
│   ├── 03-control-plane-*.md
│   ├── 04-anti-cheat-and-forensics.md
│   ├── 05-static-inspection-playbook.md
│   ├── 06-corrections-and-pitfalls.md
│   └── patches/
│       └── patch-<id>-<shortsha>.md
├── grf/
│   └── grf-decryption.md
└── tools/
    ├── README.md
    ├── python/
    ├── c-probes/
    ├── native/
    └── grftool/
```

After adding or updating pages:
1. Update `INDEX.md` with links and 1-line descriptions.
2. Append a dated entry to `LOG.md`.
3. Update the server's `README.md` build timeline table.

---

## 3. Checking & Adding a New Patch to an Existing Server (AI Standard Operating Procedure)

When asked to check for or document a new patch on **any** server, an AI agent **must** follow this 2-stage workflow so every server is audited consistently and future agents can trace *how* every fact was found ("หาตรงไหน → เจออะไร → พิสูจน์ยังไง"):

### 3.0 Mandatory 2-Stage Patch Check (Local Files → Patcher Feed)
Always run both stages using [`guides/patcher/check_patcher.py`](guides/patcher/check_patcher.py) (detailed guide: [`guides/patcher/01-standard-patch-check.md`](guides/patcher/01-standard-patch-check.md); for `.craft` archives see [`guides/patcher/02-craftmaker-craft-format.md`](guides/patcher/02-craftmaker-craft-format.md); for live wire verification when static inspection is insufficient, see [`guides/capture/01-packet-capture-playbook.md`](guides/capture/01-packet-capture-playbook.md)):
1. **Stage 1 — Local Folder (Offline):** Decode the local status file (`*.dat`: Thor 49 B `zlib[10:]` or 4 B `u32le`) and hash core binaries/GRFs against the wiki's latest documented build.
2. **Stage 2 — Patcher Feed (Read-Only HTTP, never execute patcher `.exe`):**
   - **Thor Patcher** (external `*.conf` like RoRe, or embedded `ELY\x00` overlay in `*Patcher*.exe` like Eternal-Origin): parse `ELY\x00` + zlib @ `+0x12` → fetch `main.ini` → fetch `plist.txt` → compare active remote `patch_id`s > local/wiki `patch_id`.
   - **Custom Patcher** (e.g., Rune Classic `.NET` patcher): extract `patch_list.txt` URL from binary strings and fetch with a standard `User-Agent`.
3. **Classify the delta:**
   - **Content-only** (no shield DLL, client `.exe`, `cps.dll`, or hash-checked GRF change) → append a concise follow-up section with Discovery Trail + update `README.md`, `servers/<server>/README.md`, `INDEX.md`, `LOG.md`.
   - **Binary / Shield / Protocol / Hash-checked GRF change** → proceed to §3.1–§3.2 full patch report.

### 3.1 Required File Updates Checklist
1. Create `servers/<server>/rog-shield/patches/patch-<num>-<sha8>.md` using the template in §3.2.
2. Update `servers/<server>/README.md` (add a new row to the Patch Evolution Timeline & update Latest Build / Status Matrix).
3. If any wire format, attestation field, `0x0C5x` layout, or anti-cheat rule changed:
   - Update the affected core page(s) (`01`..`04`) with the new behavior.
   - If an earlier assumption turned out to be wrong, add a row to `06-corrections-and-pitfalls.md`.
4. If new verification/probe scripts were created, copy clean source files into `servers/<server>/tools/` and document them in `tools/README.md`.
5. Update root `INDEX.md` and append a dated summary to root `LOG.md`.

### 3.2 Mandatory Patch Report Template (`patches/patch-<num>-<sha8>.md`)

```markdown
# Patch <NUM> (`<SHA8>`, `patch_id 0x<HEX>`, YYYY-MM-DD) — CURRENT

> **Status:** `PROVEN (Binary / Offline)` | `PROVEN (Binary + Live)`
> **Headline Changes:** 1–2 line summary of what broke or changed compared to previous patch.

## 1. Build Identity & Changed Files
| Field | Previous Patch | Patch <NUM> |
|---|---|---|
| `rore.dat` `patch_id` | ... | ... |
| `rog_shield.dll` Size / SHA-256 | ... | ... |
| PE Timestamp / Sections (`.ggk` VA + VSize) | ... | ... |
| Other Changed Files (`retro_patch.grf`, `RoRe_Client.exe`, etc.) | ... | ... |

## 2. Per-Build Crypto & Hashes
| Parameter | Value | Changed? |
|---|---|---|
| `AttestKey` (Mode 1/2/...) | `<64 hex>` | Yes / No |
| `.ggk` Zeroed-Reloc SHA-256 | `<64 hex>` | Yes / No |
| `DllSelfHash` (`RSDHASH1` RVA) | `<64 hex>` | Yes / No |
| `client_key` / `exe_hash` / `grf_hash` | ... | Yes / No |
| Any new handshake key / salt / table | ... | Yes / No |

## 3. RVA Map (`<SHA8>`, ImageBase `0x10000000`)
| Function / Global | RVA / VA | Section | Notes |
|---|---:|---|---|

## 4. Discovery Trail (Where We Looked -> What We Found)
> Record exact anchors and evidence so the next AI can reproduce or re-verify without guessing.
| Subsystem | Search Anchor Used | Found At (RVA / File Offset) | Observed Bytes / Disassembly / String | Conclusion & Verification |
|---|---|---|---|---|
| Handshake | `"rog_shield-noise-nk-v1"` xref | `0x...` | e.g. `mov eax, 0x30` before `send` | Client hello is 48 B (`PROVEN (Binary)`) |
| Attestation | `"|sv=1"` / `push 0xAF` | `0x...` | ... | ... |
| `0x0C5x` / VM | `"RSMC"`, `"RSLP"`, `cmp *, 0x1c` | `0x...` | ... | ... |
| Anti-Cheat | `patch_compare.py` string diff | `0x...` | ... | Enforcing vs `REPORT ONLY` |

## 5. Breaking Protocol, Control-Plane & Anti-Cheat Deltas
- List every change that affects pure-Python / native clients or relays.
- Explicitly list what stayed **unchanged**.

## 6. Verification Commands (Offline)
- Exact commands and expected PASS counts.

## 7. Open Questions
- List anything `INFERRED` or `UNKNOWN` that still requires a live capture or further disassembly.
```
