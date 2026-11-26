---
name: static-case-documenter
description: >-
  Use this skill when starting static, read-only offline analysis of a new or
  unknown Ragnarok Online client folder to classify its shield architecture,
  pin PACKETVER, audit GRF containers, map telemetry/network surfaces, and
  prepare verified Discovery Trails before ingesting into RagnarokShieldWIKI.
---

# Static Client Case Documenter — Unknown Server Triage Playbook

This skill teaches an AI agent **where to start, what to look for, and how to pivot** when handed an unknown Ragnarok Online client folder — strictly **read-only and offline**.

> **Golden Rule:** Never start by fighting a packed `.exe` (WinLicense/Themida/VMProtect, entropy > 7.5). You can map ~80% of a server's architecture in minutes from **unpacked DLLs, disguised PEs, PE Debug Directories, plain GRFs, and patcher configs**.

---

## Phase 0 — Fast Automated Triage (First 2 Minutes)

Run the read-only triage scanner against the target client directory:

```powershell
python .agents/skills/static-case-documenter/scripts/triage_folder.py "<CLIENT_DIR>"
```

Immediately inspect its output for 4 high-signal discoveries:
1. **Disguised PEs:** Any `.grf`, `.dat`, or `.bin` whose first 2 bytes are `MZ` (e.g., `map_cache.grf` = disguised Hwban DLL).
2. **Packed vs. Unpacked Split:** Which `.exe`/`.dll` files have high-entropy/protector sections (`.winlice`, `.vmp`, `.boot`, `.reloc` ~8.0) vs. unpacked `.text` you can disassemble directly.
3. **Debug Directory Fingerprint:** Even when `Rag.exe` is packed (`PE TimeDateStamp = 0`), its Debug Directory often preserves the original `TimeDateStamp` + `RSDS` PDB path (`Ragexe.pdb`), pinning the exact **`PACKETVER`**.
4. **Config & Archive Map:** `DATA.INI` load order, `*.dat` patcher status files (`zlib.decompress(raw[10:], 15)` → `patch_id`), and which `.grf` archives are plain zlib vs. encrypted.

---

## Phase 1 — Five High-Value Pivot Targets (Where to Look Next)

Always follow this priority order so you maximize verified facts per minute:

### Pivot 1: Pin `PACKETVER` & Endpoints First
- **From `Rag.exe`:** Check Debug Directory `TimeDateStamp` + `RSDS` (`Ragexe.pdb`) to identify the base Ragexe RE build.
- **From GRFs:** Check **every `.grf` in `DATA.INI` individually** — never assume all GRFs share one encryption. Smaller patch GRFs (`ro-patch.grf`, `gepard.grf`) are frequently **plain zlib** and contain plaintext `data\bind_ip.xml` or `data\clientinfo.xml` with the real login IP/port.
- **From Unpacked Shield DLLs:** Search for `ntohs` comparisons against standard RO ports (`6900`/`0x1AF4`, `6121`/`0x17E9`, `5121`/`0x1401`) and `inet_addr` / `getpeername` callers to find hardcoded IP allowlists.

### Pivot 2: Import-Profile Fingerprinting (Classify Every Unpacked DLL)
Group each DLL's imports into 4 functional buckets before reading a single function:

| Import Bucket | Key APIs | What It Tells You Immediately |
|---|---|---|
| **Socket / Protocol** | `ws2_32` (`connect`, `send`, `recv`, `getpeername`, `ntohs`) | Hooks game TCP sockets (in-band frames, allowlists, heartbeats, or transport crypto) |
| **Crypto Scope** | `bcrypt` (`BCryptEncrypt`, `BCryptCreateHash`), `mbedtls`, `crypt32` | **Count xrefs to `BCryptEncrypt`!** If it only appears in a screenshot/upload module, **RO game packets are NOT encrypted** |
| **Telemetry / Privacy** | `WinHTTP`, `BitBlt`, `PrintWindow`, `GdipSaveImageToStream`, `tbs.dll`, `GetSystemFirmwareTable` | Secondary HTTP/WebSocket monitor, screenshot capture, or HWID/TPM collection — trace whether triggered at `DllMain` startup or server-on-demand |
| **Integrity / Anti-Tamper** | `ReadProcessMemory`, `K32EnumDeviceDrivers`, `IsDebuggerPresent`, `WinVerifyTrust` | Static integrity/watchdog surface — document capabilities without executing the binary |

### Pivot 3: Anchor-Driven Disassembly (Never Read Binaries Top-to-Bottom)
Jump directly to high-signal anchors and trace **only their callers and xrefs**:
- **Protocol & State Strings:** `pkt_`, `challenge`, `session_key`, `preauth`, `heartbeat`, `login_`, `map_`, `RSHS`, `RSMC`, `RSLP`.
- **Crypto Constants:** SHA-256 IV (`0x6A09E667`, `0xBB67AE85`), ChaCha20 (`expand 32-byte k`), RC4 S-box loops (`0..255`), or hash-mixer helpers used to obfuscate opcodes.
- **Startup Entry Points:** In any disguised PE or shield DLL, disassemble `DllMain` first to see what worker threads spawn immediately on `DLL_PROCESS_ATTACH`.
- **Log Decoders:** If a `shield.log` or `.gd` log exists locally, locate the logger/encoder function in the DLL to decode obfuscated log tags (e.g., substitution tables like `PG-C=`) and check whether PII/HWID is logged.

### Pivot 4: GRF Container & Key-Location Decision Tree
For each `.grf` archive:
1. Parse the 46-byte v2 (or v3) header and table; record **file count** separately from **total records (including folders)**.
2. Test 10–20 entries for plain zlib (`78 01` / `78 9c` / `78 da`).
3. If encrypted, check for `__encryption.info` (4-byte S-box CRC32) and inspect `cps.dll` / `bind.dll` (plain zlib vs. embedded 260-byte key table like `cps.dll+0x296A4`).
4. If the key sits inside a packed `.exe` VM, document the exact boundary (`BLOCKED (Static)`) and check whether overlapping entries in plain GRFs enable a read-only known-plaintext verification.

### Pivot 5: Cross-Server Pattern Matching
Read [references/architecture-patterns.md](./references/architecture-patterns.md) to match your findings against known shield archetypes (`Transport-Crypto`, `In-Band Side-Channel`, `Disguised HWID Module`, `Legacy/Gepard`) and avoid known pitfalls.

---

## Phase 2 — Direct-Audit Discipline (Zero Assumptions)

1. **Never Trust Existing Scripts or Old Notes:** Always verify hashes, file counts, wire lengths (e.g., `0x8A` wire length inside `0xA0` buffer), and RVAs directly against the live target files.
2. **Tag Every Claim Explicitly:**
   - `OBSERVED` / `PROVEN (Binary / Offline)` — directly seen in file bytes, headers, or disassembly
   - `DERIVED` — calculated deterministically from observed bytes
   - `INFERRED` — deduced from strings/context without direct proof
   - `UNKNOWN` — not yet observed
3. **Record a Discovery Trail:** For every major finding, log `Search Anchor -> Found At (VA/Offset) -> Observed Bytes/ASM -> Conclusion` so future agents can re-verify in seconds.

---

## Phase 3 — Promote to RagnarokShieldWIKI

Once facts are verified and sanitized (no credentials, no webhook tokens, no `shield.log`/`.pcapng`, no compiled binaries):
1. Switch to the `wiki-curator` skill.
2. Create or update `servers/<server-slug>/` (`README.md`, `<shield>/`, `grf/`, `tools/`).
3. Update root `README.md`, `INDEX.md`, and `LOG.md`.
4. Run `python .agents/skills/wiki-curator/scripts/verify_wiki.py` and confirm `BROKEN_LINKS=0`, `ORPHANS=0`, `SANITIZATION_WARNINGS=0`.
