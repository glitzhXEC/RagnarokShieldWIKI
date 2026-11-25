---
name: static-case-documenter
description: >-
  Use this skill when performing read-only, offline documentation of a Ragnarok
  Online client folder (PE inventory, GRF container structure, patcher metadata,
  and architectural notes) before promoting verified findings into
  RagnarokShieldWIKI.
---

# Static Client Case Documenter (Offline / Read-Only)

This skill standardizes how an AI agent surveys and documents a Ragnarok Online client folder offline before transferring verified, sanitized documentation into **RagnarokShieldWIKI**.

## 1. Safety & Operational Discipline

1. **Read-Only Offline First:** Never execute target game binaries (`Rag.exe`, patchers, unknown DLLs) or contact live game/telemetry endpoints unless explicitly requested and safe.
2. **Separate Claim Levels:** Label every statement in case notes as:
   - `OBSERVED` — directly seen in file bytes, PE headers, disassembly, or verified logs
   - `DERIVED` — calculated deterministically from observed data
   - `INFERRED` — interpreted from context/strings without direct proof
   - `UNKNOWN` — not yet determined
3. **Never Assume Across Builds:** File hashes, section layouts, RVAs, and GRF encryption settings change across patches and servers. Always verify directly on the target folder.

## 2. Standard Offline Survey Checklist

When documenting a new client folder, collect and record these baseline facts in `docs/01-TARGET.md`:

1. **File Inventory & Hashes:** Record filename, exact byte size, and SHA-256 for core executables, DLLs, `.grf` archives, `.dat` status files, and `.ini` configs.
2. **PE Surface Summary:** For each key PE (`.exe` / `.dll` / disguised PE):
   - Architecture, ImageBase, TimeDateStamp, section table (virtual/raw sizes & Shannon entropy) to identify packed vs. unpacked modules.
   - Exports, key imports (network, crypto, UI/capture, system info), Authenticode status, and PDB/version metadata.
3. **GRF Container Audit:**
   - Parse the 46-byte GRF v2 header (`Master of Magic\0`, table offset relative to `0x2E`, entry count, version `0x200`).
   - Distinguish **file records** vs. **total records (including folders)**.
   - Check each `.grf` archive individually: confirm whether entry payloads are plain zlib (`78 01`/`78 9c`/`78 da`) or encrypted (e.g., `__encryption.info` CRC32), rather than assuming all `.grf` files share one scheme.
4. **Patcher & Config Metadata:**
   - Inspect `DATA.INI`, `.dat` status files (e.g., Thor `StatusFile` zlib streams at offset `0x0A`), and plaintext server-list XMLs (`bind_ip.xml` / `clientinfo.xml` when unencrypted).
5. **Telemetry & Network Surface (Defensive / Privacy Audit):**
   - Document any secondary endpoints (e.g., monitor WebSockets, screenshot uploaders, HWID telemetry) and whether they trigger at startup or on-demand, so researchers understand privacy/telemetry behavior.

## 3. Case Documentation Hygiene

- Keep a chronological `WORKLOG.md` with reproducible read-only commands and exact file paths.
- Track unresolved questions in `docs/09-OPEN-QUESTIONS.md` and close them promptly once answered (avoid duplicate headings or stale status summaries).
- When a finding is ready for **RagnarokShieldWIKI**, activate the `wiki-curator` skill to structure, sanitize, cross-link, and validate it with `verify_wiki.py`.
