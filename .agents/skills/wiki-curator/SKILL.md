---
name: wiki-curator
description: >-
  Use this skill when adding, updating, auditing, or reorganizing documentation,
  server folders, patch reports, or curated tools inside RagnarokShieldWIKI.
  Enforces SCHEMA.md rules, evidence tags, Discovery Trails, sanitization, and
  automated link/orphan verification.
---

# RagnarokShieldWIKI Curator

This skill defines the standard operating procedure for maintaining **RagnarokShieldWIKI** as a clean, reliable, LLM-first knowledge base.

## 1. Before Editing Any Page

1. Read [SCHEMA.md](../../../SCHEMA.md) and [INDEX.md](../../../INDEX.md) to align with current structure and naming.
2. **New/Unknown Server Intake:** If you are starting from a raw client folder rather than verified notes, run the `static-case-documenter` skill first (`triage_folder.py` + 5-pivot analysis) so every claim is backed by a Discovery Trail before writing wiki pages.
3. **Direct-Audit Rule:** Never copy claims, RVAs, file counts, or packet sizes blindly from old notes. Verify facts directly against the source files or evidence logs first.
4. **Evidence Tags:** Every technical claim must carry an explicit verification tag:
   - `PROVEN (Binary + Live)` — confirmed in binary and observed on live traffic
   - `PROVEN (Binary / Offline)` — confirmed by static inspection and/or offline verification
   - `INFERRED` — deduced from code/strings without live confirmation
   - `UNKNOWN` — not yet observed or verified

## 2. Scope & Sanitization Guardrails (Mandatory)

- **Include:** Client/shield architecture, protocol & telemetry documentation, GRF container/format case studies, per-patch deltas, Discovery Trails, and clean read-only/verification scripts.
- **Exclude:** Website security audits, web portals, login/registration/CAPTCHA/OTP web flows, `roBrowser` / web-viewer material, and raw scratch logs.
- **Never commit:**
  - Account credentials, passwords, `.env` files, or plaintext Discord webhook tokens (redact tokens; keep only IDs or truncated hashes if needed).
  - PII or session captures (`shield.log`, `.pcapng`, `.etl`, screenshots).
  - Compiled binaries (`.exe`, `.dll`, `.obj`, `.pyc`) or multi-megabyte `.grf` archives.

## 3. Adding or Updating Content

### Adding a New Server
1. Create `servers/<server-slug>/` following the layout in [SCHEMA.md](../../../SCHEMA.md) (`README.md`, `<shield>/`, `grf/`, `tools/`).
2. Add the server to the Active Servers table in [README.md](../../../README.md).
3. Register every new `.md` page and tool in [INDEX.md](../../../INDEX.md) with a 1-line summary.
4. Append a dated entry to [LOG.md](../../../LOG.md).

### Checking for & Adding a New Patch
1. **Always run the 2-Stage Patch Check first** (`SCHEMA.md` §3.0 / `python shields/patcher/check_patcher.py "<CLIENT_DIR>" --inspect`): check local folder files & `*.dat` first, then query the patcher feed read-only (never execute patcher `.exe`).
2. If the new patches are **content-only** (no shield/client binary or hash-checked GRF change), append a concise follow-up table + Discovery Trail to the current patch/server page and update `README.md`, `INDEX.md`, and `LOG.md`.
3. If the shield DLL, client `.exe`, or protocol changed: create `servers/<server>/<shield>/patches/patch-<num>-<sha8>.md` using the mandatory template in `SCHEMA.md` §3.2, with a full **Discovery Trail** table (`Subsystem | Search Anchor Used | Found At | Observed | Conclusion & Verification`).
4. Update `servers/<server>/README.md` (Patch Evolution Timeline & Status Matrix).
5. If an earlier assumption was proven wrong, record it in `06-corrections-and-pitfalls.md`.
6. Update root [INDEX.md](../../../INDEX.md) and [LOG.md](../../../LOG.md).

## 4. Verification (Required Before Finishing)

Run the wiki verifier from the repository root:

```powershell
python .agents/skills/wiki-curator/scripts/verify_wiki.py
```

Expected output before committing:
- `BROKEN_LINKS=0`
- `ORPHANS=0`
- `SANITIZATION_WARNINGS=0`
