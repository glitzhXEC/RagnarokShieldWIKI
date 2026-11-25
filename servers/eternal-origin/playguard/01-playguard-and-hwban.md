# Eternal-Origin — `PlayGuard.dll` (`0x556x` Protocol) & `map_cache.grf` (`Hwban-V3`)

> **Status:** `PROVEN (Binary / Offline)` (disassembly verified directly on live `C:\Users\glitz\OneDrive\Desktop\Eternal-Origin\PlayGuard.dll`, `map_cache.grf`, and `Rag.exe` on 2026-11-26; login header sequence confirmed via passive PktMon capture)
> **Scope:** Static architecture, `PACKETVER` identification, in-band `0x556x` side-channel layouts, `shield.log` `PG-C=` encoding, and secondary telemetry/privacy channels (`moniter_ws`, `Hwban-V3`).

---

## 1. Client Build & `PACKETVER` Identification

Although `Rag.exe` (`29,730,816 B`) is repacked with **WinLicense/Themida** (`PE TimeDateStamp = 0`, `.winlice`, `.boot`, `.reloc` entropy `8.00`), its PE Debug Directory retains the original build fingerprint:

| Field | Observed Value | Verification |
|---|---|---|
| Debug Directory `TimeDateStamp` (types 2, 12, 13) | **`1752109607`** (`2025-07-10 01:06:47 UTC`) | `PROVEN (Binary)` |
| CODEVIEW (`RSDS`) PDB Path | `C:\repositories\RagnarokClient\RagnarokClient\Release V142 C++20\Ragexe.pdb` | `PROVEN (Binary)` |
| Matched Client Build | **Ragexe RE `2025-07-16`** (`PACKETVER = 20250716`) | `DERIVED` (matches WARP0716 PE timestamp `1752109607`) |
| `.nemo` Loader String Table | `map_cache.grf`, `_DllMain@12`, `PlayGuard.dll`, `IsShieldActive` (`0x1C5A35C..0x1C5A410`) | `PROVEN (Binary)` |
| Login Reject Packet (Passive Capture) | `0x083E` (`AC_REFUSE_LOGIN`, 26 B, requires `PACKETVER >= 20120000`) | `PROVEN (Live)` |

---

## 2. `PlayGuard.dll` In-Band `0x556x` Side-Channel Family

`PlayGuard.dll` (`3,736,064 B`, ImageBase `0x70500000`, SHA-256 `DFC32490261F2864E8D6FABA4FDDE08C7D56D8211C85E10B6E6FA51E3A734638`) hooks `ws2_32` (`connect`/`send`/`recv`) and injects/intercepts custom `0x556x` frames **in-band** on the game TCP sockets (`168.222.60.40:{6900, 6121, 5121}`).

### 2.1 Opcode Getters (Verified Directly on Binary)

`0x5560..0x5563` are obfuscated through the hash mixer `0x705B10C0(eax=0xA3B7C291, edx=0x1F4E8D03, ecx)` while `0x5564..0x5568` return immediates:

| Opcode | Getter VA | Direction | Length / Format | Role |
|---|---|---|---|---|
| `0x5560` | `0x70594D20` (`ecx=0xA04E` → `0xEEEF5560`) | C→S | `0x00D1` (209 B) | Login HWID/preauth proof (builder `0x70527700`) |
| `0x5561` | `0x70594D40` (`ecx=0xA04F` → `0xEEEF5561`) | ? | `UNKNOWN` | Getter present; call site not yet mapped |
| `0x5562` | `0x70594F30` (`ecx=0xA04C` → `0xEEEF5562`) | S→C | `>= 0x0C` (12+ B) | Sync challenge / `pkt_session_key` setup (`0x70586860`) |
| `0x5563` | `0x70594DE0` (`ecx=0xA04D` → `0xEEEF5563`) | ? | `UNKNOWN` | Getter present; call site not yet mapped |
| `0x5564` | `0x70594FC0` | S→C | `0x0010` (16 B) | GRF hash challenge (`[0x5564][len][A][B][C]`, handler `0x705615D0`) |
| `0x5565` | `0x70594F60` | C→S | `0x0008` (8 B) | Control/heartbeat frame (`[0x5565][0x0008][u32]`, `0x705666F4`) |
| `0x5566` | `0x70594F50` | ? | `UNKNOWN` | Getter present; call site not yet mapped |
| `0x5567` | literal `0x008A5567` | C→S | `0x008A` (138 B) | GRF hash reply (`A[64]\0 \| B[64]\0 \| C`, solved in [`grf-case-study.md`](../grf/grf-case-study.md)) |
| `0x5568` | `0x70594F90` | C→S | `0x00C4` (196 B) | In-band status/HWID report (`0x7058106F`) |

### 2.2 Observed Login Socket Sequence (`168.222.60.40:6900`)

Observed via passive PktMon capture (failed credentials, no raw payload retained):

```text
1. C->S  0x0064  CA_LOGIN         55 B fixed (u16 0x0064 | u32 ver 0x80000003 | account[24] | pass[24] | u8 type 0x07)
2. S->C  0x5564  GRF challenge    16 B (u16 0x5564 | u16 0x0010 | u32 A | u32 B | u32 C)
3. C->S  0x5567  GRF reply       138 B (u16 0x5567 | u16 0x008A | A[64] | 00 | B[64] | 00 | u32 C)
4. C->S  0x5560  Preauth/HWID    209 B (u16 0x5560 | u16 0x00D1 | payload[205])
5. S->C  0x083E  AC_REFUSE_LOGIN  26 B (on invalid credentials; 0x0AC4 expected on valid login)
```

---

## 3. `0x5560` Preauth / HWID Frame Layout (`209 B`)

Built by `0x70527700(dest, a, b)` (called from `0x705615D0` at `0x7056167D` and `0x70561A99`), staged in global buffer `0x706DBD40`:

| Offset | Size | Field | Binary Evidence |
|---|---:|---|---|
| `+0x00` | 2 | `u16 0x5560` | `0x705278F9: call 0x70594D20; mov [0x706DBD40], ax` |
| `+0x02` | 2 | `u16 0x00D1` (209) | `0x70527904: mov eax, 0xD1; mov [0x706DBD42], ax` |
| `+0x04` | 64 | HWID block (`0x40` B) | Built by `0x705252D0` (`CPUID`, SMBIOS `'RSMB'` filtering OEM placeholders at `0x7073CE4A`, `MachineGuid`, `C:\` volume serial) |
| `+0x44` | 4 | `u32 R` (client random) | `0x70527915: mov [0x706DBD84], eax` (from `0x705A0450`) |
| `+0x48` | 4 | `u32 A` | Challenge field `A` (`[0x706DC308]`) |
| `+0x4C` | 4 | `u32 B` or `C` | Challenge field `B` (`[0x706DC30C]`) or `C` (`[0x706DC280]`) |
| `+0x50` | 64 | Block 1 (uppercase ASCII hex) | SHA-256 of `PlayGuard.dll` (`0x7052908F`, `DFC32490...A734638`), cached at `0x707340F4`; falls back to 64 `'0'` if uninitialized |
| `+0x90` | 64 | Block 2 (uppercase ASCII hex) | SHA-256 digest (`0x70527130`) binding `HWID`, `R`, `A`, `B`, Block 1, and `identity` (`0x70536F50`) |
| `+0xD0` | 1 | `u8 report_only_flag` | `0x70527AE6: call 0x70541570; mov [0x706DBE10], al` — reads `[0x706EAF40]`, set to `1` by `0x705BEAA0` (`[ENV] action=report_only` at `0x707415A0`) on Wine/Sandboxie/code-integrity anomalies |

---

## 4. `0x5562` & `pkt_session_key` — No RO Game-Packet Encryption

Handler `0x70586860` processes incoming `0x5562` (`[u16 0x5562][u16 len>=0x0C][u32 sync_nonce][u32 arg]`):

1. Verifies peer IP against the allowlist (`168.222.60.40`).
2. Generates `client_nonce` (`0x705A0450`) and calls `0x70572A20` (using `%08X` at `0x7073D7FF` and the 64-byte `identity` from `0x70536F50`) to produce a 64-character `pkt_session_key`.
3. Stores the key at `0x706DBE80` and XOR-masks it in RAM with a 64-byte random mask at `0x706DC1E0` (`pkt_session_key_mask`).

**Critical Negative Finding (`PROVEN (Binary)`):**
- **PlayGuard does NOT encrypt standard RO game packets.**
- `0x706DBE80` (`pkt_session_key`) has only **10 xrefs** in the entire 3.7 MB DLL: 3 zero/clear loops on reset (`0x70533EE1`, `0x70554847`, `0x70584F80`), 3 write/mask instructions (`0x70586A64..0x70586A8F`), and 1 primary reader function (`0x705814F0`, called from 5 PlayGuard control/heartbeat sites including `0x5565` at `0x705666DB`).
- `BCryptEncrypt` is called **only once** in the entire DLL (`0x705B3193`) — strictly inside the `moniter.enc` screenshot uploader.

---

## 5. Telemetry, Monitoring & Privacy Surface

### 5.1 PlayGuard Monitor (`168.222.60.37:8080`)
- Thread `moniter_ws` (`0x705B20B0`, spawned from `0x705274C8`) maintains a persistent WebSocket connection to **`168.222.60.37:8080`** (`WinHttpConnect` at `0x705B353E`).
- Screenshot capture (`moniter_shot` at `0x705BD0E0`, spawned at `0x705B42A2`) is **server-triggered on-demand** (checks command flag `'1'` at `0x705B41A5`, caps concurrent captures at `[0x706EA850] <= 3`), captures via `BitBlt`/`PrintWindow`/`GdipSaveImageToStream`, encrypts with `BCryptEncrypt` (`0x705B3193`), and HTTP POSTs `moniter.enc` to `168.222.60.37:8080`.

### 5.2 `shield.log` `PG-C=` Encoder (`PROVEN (Binary)`)
- Uses a **40-entry × 7-character substitution table** at `PlayGuard.dll` `0x7074EF80..0x7074F0C0` (`a-z`, `0-9`, `.`, `_`, `-`, `|`).
- Decodes `PG-C=` entries in `shield.log` directly to `<process_name>|<sanitized_path>` (e.g., `garena.exe|program_files_x86.garena.garena`).
- **Contains no HWID.**

### 5.3 `map_cache.grf` — Disguised `Hwban-V3` DLL (`168.222.20.58:8080`)
- Loaded by `Rag.exe`'s `.nemo` loader (`_DllMain@12` at `0x10005520`, ImageBase `0x10000000`, PDB `R:\Zickle_Y\@EP5.0 v6_2025\Maya-Sv-DLL Hwban-V3\Release\map_cache.pdb`).
- Immediately on `DLL_PROCESS_ATTACH`, calls `DisableThreadLibraryCalls` and spawns background worker thread **`0x10004F10`**.
- `0x10004F10` initializes GDI+ (`GdiplusStartup`), invokes **`0x10008570`** to collect **4 HWID strings** (32 chars each, stored at `0x101429C9`, `0x101429EA`, `0x10142A0B`, `0x10142A2C` under SRWLock `0x10142984`), checks `PatchClient/Skin2.BMP`, and runs its anti-VM/TPM/screenshot routines.
- Both network upload paths (`0x10010FDE`, `0x1001B8B4`) target **`168.222.20.58:8080`** (multipart `username`, `flag`, `screenshot.enc`).

---

## 6. Discovery Trail (Direct Binary Verification)

| Subsystem | Search Anchor | Found At (VA / Offset) | Observed ASM / Bytes | Conclusion |
|---|---|---|---|---|
| `PACKETVER` | PE Debug Directory / `Ragexe.pdb` | `Rag.exe` Debug Dir | `TimeDateStamp = 1752109607`, `Release V142 C++20\Ragexe.pdb` | Ragexe RE `2025-07-16` (`PROVEN (Binary)`) |
| `0x556x` Getters | `0x705B10C0` mixer callers | `0x70594D20..0x70594FC0` | `mix(0xA3B7C291, 0x1F4E8D03, 0xA04C..0xA04F)` → `0x5562/63/60/61` | Complete `0x5560..0x5568` table (`PROVEN (Binary)`) |
| `0x5560` Layout | `0x70527700` builder | `0x705278F9..0x70527AEB` | `0x5560`, `len=0xD1`, `+0x44=R`, `+0xD0=0x70541570()` | 209 B HWID/preauth frame (`PROVEN (Binary + Live)`) |
| `0x5560` Block 1 | SHA-256 IV `0x6A09E667` | `0x7052908F` | `mov [ebp-0x38c], 0x6a09e667; mov [ebp-0x388], 0xbb67ae85` | SHA-256 of `PlayGuard.dll` (`PROVEN (Binary)`) |
| `pkt_session_key` | Xrefs to `0x706DBE80` | 10 xrefs total | Only reader `0x705814F0` (5 control callers); `BCryptEncrypt` only at `0x705B3193` | No RO game-packet encryption (`PROVEN (Binary)`) |
| `PG-C=` Table | `PG-C=` encoder | `0x7074EF80..0x7074F0C0` | 40 × 7-char substitution table | Plain `<process>\|<path>`, no HWID (`PROVEN (Binary)`) |
| `moniter_shot` | `moniter_shot` thread spawn | `0x705B41A5..0x705B42A2` | `cmp dl, 0x31` (`'1'`), `[0x706EA850] <= 3`, spawn `0x705BD0E0` | Server-on-demand screenshot (`PROVEN (Binary)`) |
| `map_cache.grf` | `_DllMain@12` | `0x10005520` → `0x10004F10` | Immediate worker thread → `0x10008570` (4×32 B HWID) → `168.222.20.58:8080` | Runs at game startup (`PROVEN (Binary)`) |
