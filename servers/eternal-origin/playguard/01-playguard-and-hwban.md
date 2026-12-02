# Eternal-Origin — `PlayGuard.dll` (`0x556x` Protocol), HWID & `map_cache.grf` (`Hwban-V3`)

> **Status:** `PROVEN (Binary + Live)` — verified directly against live `Eternal-Origin` (`Rag.exe`, `PlayGuard.dll`, `map_cache.grf`, local `rag.dat = 25` / remote **Patch 26 `0x1A`** as of 2026-12-01), cross-checked with passive PktMon login/char/map captures.
> **Scope:** Client build / `PACKETVER`, full Login → Char → Map wire flow, `PlayGuard.dll` `0x556x` side-channel frames, `identity` derivation, `HWID` / `session_key` / `0x5561` proof formulas, local footprint (`PGAS`), secondary telemetry (`moniter_ws`, `Hwban-V3`), screenshot crypto keys/layouts (`moniter.enc`, `screenshot.enc`), and corrections/pitfalls.

---

## 1. Client Build & `PACKETVER` Identification

Although `Rag.exe` (`29,730,816 B`) is repacked with **WinLicense/Themida** (`PE TimeDateStamp = 0`, `.winlice`, `.boot`, `.reloc` entropy `8.00`), its PE Debug Directory retains the original build fingerprint:

| Field | Observed Value | Verification |
|---|---|---|
| Debug Directory `TimeDateStamp` (types 2, 12, 13) | **`1752109607`** (`2025-07-10 01:06:47 UTC`) | `PROVEN (Binary)` |
| CODEVIEW (`RSDS`) PDB Path | `C:\repositories\RagnarokClient\RagnarokClient\Release V142 C++20\Ragexe.pdb` | `PROVEN (Binary)` |
| Matched Client Build | **Ragexe RE `2025-07-16`** (`PACKETVER = 20250716`) | `DERIVED` (matches WARP0716 PE timestamp `1752109607`) |
| `.nemo` Loader String Table | `map_cache.grf`, `_DllMain@12`, `PlayGuard.dll`, `IsShieldActive` (`0x1C5A35C..0x1C5A410`) | `PROVEN (Binary)` |
| Live Login/Char/Map Packets | `0x0064` (55 B), `0x0AC4` (224 B), `0x083E` (26 B), `0x0065` (17 B), `0x082D` (29 B), `0x006B` (27+175n B), `0x0436` (**23 B**), `0x02EB` (13 B) | `PROVEN (Live)` |

---

## 2. Full Login → Char → Map Wire Sequence (`PROVEN (Live)`)

All standard RO game packets on TCP `6900` / `6121` / `5121` are **plaintext** (see §4.4). PlayGuard injects/intercepts custom `0x556x` frames **in-band** on the same sockets:

```text
[LOGIN — 168.222.60.40:6900]
  C->S  0x0064  CA_LOGIN          55 B fixed (u16 0x0064 | u32 ver 0x80000003 | account[24] | pass[24] | u8 type 0x07)
  S->C  0x5564  GRF challenge     16 B (u16 0x5564 | u16 0x0010 | u32 A | u32 B | u32 C)
  C->S  0x5567  GRF reply        138 B (u16 0x5567 | u16 0x008A | A[64] | 00 | B[64] | 00 | u32 C)
  C->S  0x5560  Preauth / HWID   209 B (u16 0x5560 | u16 0x00D1 | payload[205])
  S->C  0x0AC4  AC_ACCEPT_LOGIN  224 B (char server "Eternal Origin Era" @ 168.222.60.40:6121)
        (or 0x083E AC_REFUSE_LOGIN 26 B on invalid credentials)

[CHAR — 168.222.60.40:6121]
  C->S  0x0065  CZ_ENTER          17 B
  S->C  0x082D  HC_ACCEPT_ENTER2  29 B (slot counts)
  S->C  0x006B  HC_ACCEPT_ENTER   27 + 175*n B (character list)
  S->C  0x0B72  HC_ACK_CHARINFO_PER_PAGE
  C->S  0x0066  CZ_SELECT_CHAR     3 B (slot)
  S->C  0x0AC5  HC_NOTIFY_ZONESVR 156 B (map host/port/name)

[MAP — 168.222.60.40:5121]
  C->S  0x0436  CZ_ENTER2         23 B (PACKETVER 20250716 — NOT 19 B!)
  S->C  0x0283  (wrapper)         34 B:
           +0x00  u16 0x0283
           +0x02  u32 account_id (live value redacted; NOT a length)
           +0x06  u16 0x5395 | u16 0x000C | 8 B map-gate payload
           +0x12  u16 0x5562 | u16 0x000C | u32 A | u32 B
           +0x1E  u32 tail (live value redacted; outside 0x5562)
         Live 34 B sample (account id and session values redacted):
           83 02 <account_id:4> 95 53 0C 00 0C 00 00 00 00 00 00 00
           62 55 0C 00 <A:4> <B:4> <tail:4>
  C->S  0x5561  Session proof    144 B (sync_nonce, session_id, HWID, GetTickCount, proof)
        ...   0x5561  re-sent       144 B every 12-18 s while the map session is open
  C->S  0x5568  Status report    196 B (CPU/disk descriptor + two 64-char hex blocks)
  S->C  0x02EB  ZC_ACCEPT_ENTER   13 B (enter map)
  ...   0x5565  Heartbeat / ack    8 B (in-band)
```

---

## 3. `PlayGuard.dll` `0x556x` Side-Channel Opcode Family

`PlayGuard.dll` (`3,736,064 B`, ImageBase `0x70500000`, SHA-256 `DFC32490261F2864E8D6FABA4FDDE08C7D56D8211C85E10B6E6FA51E3A734638`) obscures `0x5560..0x5563` through hash mixer `0x705B10C0(0xA3B7C291, 0x1F4E8D03, ecx)` while `0x5564..0x5568` return immediates:

| Opcode | Getter VA | Builder / Handler | Dir | Wire Size | Layout Summary |
|---|---|---|---|---:|---|
| `0x5560` | `0x70594D20` (`0xEEEF5560`) | `0x70527700` | C→S | `0x00D1` (209 B) | `64B HWID \| u32 R \| u32 A \| u32 B/C \| 64B blk1 \| 64B blk2 \| u8 report_only` |
| `0x5561` | `0x70594D40` (`0xEEEF5561`) | `0x705625B0` | C→S | `0x0090` (144 B) | `u32 sync_nonce \| u32 session_id \| 64B HWID \| u32 GetTickCount \| 64B proof` |
| `0x5562` | `0x70594F30` (`0xEEEF5562`) | `0x70586860` | S→C | `>= 0x0C` (12 B) | `u32 A (sync_nonce) \| u32 B (arg)` — embedded in the 34 B map `0x0283` at `+0x12` (A at `+0x16`, B at `+0x1A`) |
| `0x5563` | `0x70594DE0` (`0xEEEF5563`) | `0x70578E90` | C→S | `0x00F4` (244 B) | `4×u32 \| 64B \| 96B (0x70522CC0) \| 64B` |
| `0x5564` | `0x70594FC0` | `0x705615D0` | S→C | `0x0010` (16 B) | `u32 A \| u32 B \| u32 C` (GRF hash challenge) |
| `0x5565` | `0x70594F60` | `0x70566620` | C→S | `0x0008` (8 B) | `u32 value` (heartbeat / control ack) |
| `0x5566` | `0x70594F50` | *(no call site)* | ? | — | Getter defined, unused in this build |
| `0x5567` | literal `0x008A5567` | `0x70532570` | C→S | `0x008A` (138 B) | `A[64] \| 00 \| B[64] \| 00 \| u32 C` (GRF hash reply — see [`grf-case-study.md`](../grf/grf-case-study.md)) |
| `0x5568` | `0x70594F90` | `0x7058106F` | C→S | `0x00C4` (196 B) | `3×u32 \| 64B hex \| 52B CPU/NVMe/SATA descriptor \| 64B hex` |

---

## 4. Cryptographic & Identity Formulas

### 4.1 Constant 64-Char `identity` (`0x70536F50`, `PROVEN (Binary)`)

`identity` is a compile-time constant expanded from three `.rdata` tables in `PlayGuard.dll` (`t3 = 0x70738B60[16]`, `t2 = 0x70738B70[8]`, `t1 = 0x70738B78[64]`):

```python
ebp = 0x3D
out = bytearray(64)
for b in range(64):
    r = b & 7
    v = ((t2[(3*b + 1) & 7] << r) | (t2[(3*b + 1) & 7] >> (8 - r))) & 0xFF
    v = (v ^ ((ebp ^ t3[(5*b + 3) & 0xF]) & 0xFF)) & 0xFF
    if v >= 0xFE:
        v += 2
    x = (v + 1) & 0xFF
    out[b] = (t1[b] - x) % 255
    ebp = (ebp + 0x11) & 0xFF
# -> "x85OQnUg2MCaykZNUxbhkVtZWx3ClhQ3zhA6nO8Rmj1pAFDdAAKcmrn2qZS5PDR6"
```

### 4.2 `HWID` (`0x705252D0`, `PROVEN (Binary + Live)`)

Cached as a 64-char uppercase SHA-256 hex string at `0x70733EC8`:

```text
HWID = SHA256(
    VOL8 "|" MACS "|" MACHINE_GUID "|" SMBIOS "|" CPU_VENDOR + "%08x"(CPUID1_EAX)
).hexdigest().upper()
```

- `VOL8`: `GetVolumeInformationA("C:\\")` serial formatted `%08X` (uppercase, 8 chars).
- `MACS`: **single highest-scoring adapter** from `GetAdaptersInfo` (`0x70552320`, called from `0x705255DC`), formatted as **12 lowercase hex chars** (no separator), or `NOMAC` (`0x23B22D`) if none:
  ```text
  score = type_score + (DhcpEnabled ? 1 : 0)
          - 6 if lower(Description) contains virtual|vmware|virtualbox|hyper-v|vbox|qemu|xen
          - 4 if lower(Description) contains vpn|wireguard|tap
  type_score: Ethernet(6)=+4, IEEE80211(71)=+3, PPP(23)=-3, Loopback(24)=-8, other=0
  ```
- `MACHINE_GUID`: raw `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` string.
- `SMBIOS`: **effectively constant `NOSMBIOS`** on normal hardware (`0x70526231: cmp al, 1; jne 0x70526240` → `0x4D534F4E` `"NOSMBIOS"`). The parser only inspects the first structure at `table+8`, which is Type 0 (BIOS) on real SMBIOS tables, so it falls through to `NOSMBIOS`.
- `CPU`: `CPUID` leaf 0 12-byte vendor + leaf 1 EAX formatted `%08x` (lowercase).

### 4.3 `0x5560` Login Preauth (`PROVEN (Binary + Live)`)

Staged at `0x706DBD40` (`0xD1` = 209 B) by `0x70527700`:
- `+0x50` **Block 1 (`64 B`):** `SHA256(PlayGuard.dll).hexdigest().upper()` (`DFC32490...A734638`, computed at `0x7052908F`, cached at `0x707340F4`; falls back to 64 `'0'` if uninitialized).
- `+0x90` **Block 2 (`64 B`):** `SHA256(HWID + "%08X"(R) + "%08X"(A) + "%08X"(B) + block1 + "P0T2" + identity).hexdigest().upper()`.
- `+0xD0` **`u8 report_only`:** `0x70541570()` reads `[0x706EAF40]`, set to `1` by `0x705BEAA0` (`[ENV] action=report_only` at `0x707415A0`) on Wine/Sandboxie/code-integrity anomalies.

### 4.4 `0x5562` `pkt_session_key`, `0x5561` Proof & `0x5568` Report (`PROVEN (Binary + Live)`)

```text
session_key  = SHA256(HWID + "%08X"(A) + "%08X"(B) + "PLAYSYNC" + identity).hexdigest().upper()
0x5561_proof = SHA256(session_key + "%08X"(GetTickCount) + "SYNC").hexdigest().upper()
0x5568_blk2  = SHA256(session_key + "%08X"(X) + "SPEC").hexdigest().upper()
```

- **`0x5568` (`196 B`, builder `0x7058106F`):** `+0x04 = A`, `+0x08 = S` (client-generated map session ID matching `0x5561+0x08`), `+0x0C = X` (`GetSystemTimeAsFileTime` low dword), `+0x10 = 64B HWID`, `+0x50 = 52B hardware struct` (`0x705A5690`: `u32 + u16 + 6B zero + 36B CPU/NVMe/SATA + u8 'C' + 3B zero`), `+0x84 = 64B block2` (tag `"SPEC"` assembled byte-by-byte at `0x70581300..0x705813D4`).
- **Periodic `0x5561` (required):** after the `0x5562` challenge, PlayGuard's watchdog `sub_7056AE30` calls the `0x5561` sender `sub_705625A0` every 12-18 s (`Sleep` loop over a 12,000-18,000 ms random window) while `byte_706DC360` is set. `0x5568` is sent only on the first successful `0x5561` (`dword_706EB090 == 1`); later rounds re-send `0x5561` with a fresh `GetTickCount` and proof. Sending `0x5561` once and stopping leaves the challenge timer to expire (`sync_challenge_timeout`; 120 s normal / 180 s assist) and the session is dropped. OpenKore saw `0x0081` type 3 about 90 s after map entry until the `0x5561` loop was added.
- Stored at `0x706DBE80` and XOR-masked in RAM with 64 random bytes at `0x706DC1E0` (`pkt_session_key_mask`).
- **No RO Game-Packet Encryption (`PROVEN (Binary)`):** `0x706DBE80` has only **10 xrefs** in the entire DLL (3 clear loops, 3 write+mask sites, and 1 reader `0x705814F0` with 5 PlayGuard control callers). `BCryptEncrypt` is called **only once** (`0x705B3193`) — exclusively inside the `moniter.enc` screenshot uploader (**AES-256-GCM**, `L"AES"` @ `0x2465B8`, `L"ChainingModeGCM"` @ `0x2465C0`).

### 4.5 Monitor Screenshot Crypto (`moniter.enc`) — `PROVEN (Binary)`

`moniter_shot` (`0x705BD0E0` → worker `sub_705B2E10`) captures the game
window as a GDI+ **PNG** (`PrintWindow` + `BitBlt`, `image/png` encoder), then
encrypts it with **AES-256-GCM**:

- Static 32-byte key (immediates at `0x705B2E..`, verified against the
  `BCryptGenerateSymmetricKey` call):
  `2def63a892f3e85eb670fbc3c0c024ac2f0bb79ea74e8cdba09a2a52f8db62bf`
- 12-byte nonce from `BCryptGenRandom`; 16-byte tag; **no AAD**.
- Blob layout: **`nonce[12] || tag[16] || ciphertext`**. The code reserves
  `plain_len + 0x1C` bytes, appends the nonce, appends the tag from the
  `BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO`, then appends the ciphertext.
- Upload: `POST /screenshot` to the monitor host (`168.222.60.37:8080`) with
  `Content-Type: multipart/form-data; boundary=----PlayGuardMoniterBoundary7MA4YWxkTrZu0gW`.
  Fields: `username`, `flag` (from the WS `"flag"` value), and `image`
  (`filename="moniter.enc"`, `Content-Type: application/octet-stream`).
- `oob.py` implements this with a pure-Python AES-256-GCM and a generated
  all-black PNG (see [`02` §4.5](02-openkore-integration.md)).

---

## 5. Local Footprint, Telemetry & Out-of-Band Channels

| Component | Endpoint / File | Verified Behavior |
|---|---|---|
| **PlayGuard Monitor** | `168.222.60.37:8080` (`GET /ws?user=<account>`, `POST /screenshot`) | `moniter_ws` (`0x705B20B0`) opens **after** map connect (no auth token in WS handshake); `moniter_shot` (`0x705BD0E0`) is **server-triggered on-demand** (`flag == '1'` at `0x705B41A5`, max 3 concurrent), encrypts a PNG via **AES-256-GCM** (`BCryptEncrypt` @ `0x705B3193`), POSTs `moniter.enc` — exact key/layout/upload in §4.5 |
| **Hwban V3 (`map_cache.grf`)** | `168.222.20.58:8080` (`ws://{}:{}/ws?user={}`, `POST /screenshot`) | Disguised PE32 DLL (`Maya-Sv-DLL Hwban-V3`); `_DllMain@12` (`0x10005520`) immediately spawns worker `0x10004F10` → collects **4×32-char HWIDs** (`0x10008570`) + TPM/VM signals + `screenshot.enc` (absent in login→map capture). Static AES key and upload shape recovered — see §5.1 |
| **Assist HTTP** | `168.222.60.40:3000` | **Account/char UI settings sync (NOT anti-cheat):** `Rag.exe` `CAccountLinkedUserDataLoadAsyncWork.cpp` (`0xBD7B95`) → `POST /userconfig/load` (AID, WorldName) and `/charconfig/load` (`0xBD9F88`) |
| **Donate Client** | `RPG.ini [Donate] ApiUrl` | HTTPS fetch into local `donate_rates.json` (`0x23E338`) |
| **`playguard_assist.dat`** | Local 28-byte file (`PGAS`) | Writer `0x70530223` / reader `0x705318B0`: `'PGAS' \| u32 ver=1 \| u32 mode(1/2) \| HWID[0:16]`. Local HWID-pinned client policy (`mode=0` kick, `1` assist, `2` `mode=assist(no_kick)` at `0x23951C`) |
| **`shield.log` `PG-C=`** | Local log (`0x7074EF80..0x7074F0C0`) | **40-entry × 7-char substitution table** (`a-z`, `0-9`, `.`, `_`, `-`, `\|`) → decodes to `<process_name>\|<sanitized_path>`. **No HWID** |
| **`scanner_report.log`** | Local diagnostic log (`0x705F26D0`) | Timestamped list of loaded modules & scanner findings (local only, not uploaded) |

### 5.1 Hwban Screenshot Path (`screenshot.enc`) — `PROVEN (Binary)`

`map_cache.grf` reuses the same AES-256-GCM screenshot shape with a
**different** static key. The key is assembled at `0x1000428C`: 32 bytes at
`0x10125B98` XOR the 16-byte pattern `A5 × 16` repeated.

```text
Hwban screenshot key (32 B):
a3fcc6a157a2d1b052887e8b6203be1fcca4b4af66a8a8531a3ee3d04ed19be1
```

- 12-byte nonce (`BCryptGenRandom` @ `0x10004384`), 16-byte tag, **no AAD**.
- Blob: **`nonce[12] || tag[16] || ciphertext`**, same as `moniter.enc`
  (worker reserves `plain_len + 0x1C`).
- Upload: `POST /screenshot` (UTF-16LE path `0x1012642C`, verb
  `0x10126444`) with
  `boundary=----SkynetBoundary7MA4YWxkTrZu0gW`; fields `username`, `flag`,
  and `image` (`filename="screenshot.enc"`, `application/octet-stream`).
- WS endpoint: `ws://168.222.20.58:8080/ws?user=<account>` (format string
  `0x10129464`, default host `0x1012641C`).

**Still open:** the initial client WS frame/auth payload. Hwban was not
connected during the login→map capture, so the server's expected 4×32-char
HWID/TPM message and its trigger are unknown. `oob.py --hwban` only opens the
handshake; it does not emulate the channel.

---

## 6. Discovery Trail (Direct Binary Verification)

| Subsystem | Search Anchor | Found At (VA / Offset) | Observed ASM / Bytes | Conclusion |
|---|---|---|---|---|
| `PACKETVER` | PE Debug Directory / `Ragexe.pdb` | `Rag.exe` Debug Dir | `TimeDateStamp = 1752109607`, `Release V142 C++20\Ragexe.pdb` | Ragexe RE `2025-07-16` (`PROVEN (Binary)`) |
| `identity` | `.rdata` tables | `0x70738B60/70/78` | Closed-form expansion → `x85OQnUg…ZS5PDR6` | Compile-time constant (`PROVEN (Binary)`) |
| `0x556x` Getters | `0x705B10C0` mixer | `0x70594D20..0x70594FC0` | `0xEEEF5560..63` + immediate `0x5564..68` | Complete opcode table (`PROVEN (Binary)`) |
| `0x5560` Layout | `0x70527700` builder | `0x705278F9..0x70527AEB` | `0x5560`, `len=0xD1`, SHA-256 IV @ `0x7052908F`, `+0xD0=0x70541570()` | 209 B preauth (`PROVEN (Binary + Live)`) |
| `pkt_session_key` | Xrefs to `0x706DBE80` | 10 xrefs total | Only reader `0x705814F0`; `BCryptEncrypt` only @ `0x705B3193` | No RO packet encryption (`PROVEN (Binary)`) |
| `PGAS` Local Pin | `0x70530223` writer | `0x7053023F..0x70530253` | Stack-built `"playguard_assist.dat"`, `"PGAS"` @ `0x31787` | 28 B local HWID pin (`PROVEN (Binary)`) |
| `PG-C=` Table | `PG-C=` encoder | `0x7074EF80..0x7074F0C0` | 40 × 7-char substitution table | `<process>\|<path>`, no HWID (`PROVEN (Binary)`) |
| `0x5568` `SPEC` | Tag builder in `0x7058106F` | `0x70581300..0x705813D4` | Writes `'S','P','E','C'` (`0x53/50/45/43`) into `0x70733FDC` | `0x5568` block2 formula (`PROVEN (Binary + Live)`) |
| `HWID` SMBIOS | `0x70526231` | `0x70526231..0x70526246` | `cmp al, 1; jne 0x70526240` → `0x4D534F4E` (`"NOSMBIOS"`) | Constant `NOSMBIOS` on real BIOS tables (`PROVEN (Binary)`) |
| `moniter.enc` | UTF-16LE cipher strings | `0x2465B8` / `0x2465C0` | `L"AES"` + `L"ChainingModeGCM"` | AES-256-GCM screenshot encryption (`PROVEN (Binary)`) |
| `moniter.enc` key/layout | `BCryptGenRandom` + `BCryptEncrypt` | `0x705B2E10..0x705B3200` | 32-byte key `2def63a8…db62bf`; reserves `len+0x1C`; `nonce ‖ tag ‖ ct` | Key + wire layout recovered (`PROVEN (Binary)`) |
| Hwban screenshot key | `0x1000428C` XOR loop | `0x10125B98` ^ `A5×16` | key `a3fcc6a1…4ed19be1`; boundary `----SkynetBoundary…` | Same GCM shape, different key (`PROVEN (Binary)`) |
| Assist HTTP | `Rag.exe` strings | `0xBD7B95` / `0xBD7C0C` | `CAccountLinkedUserDataLoadAsyncWork.cpp`, `/userconfig/load` | UI settings sync, not anti-cheat (`PROVEN (Binary)`) |
| `map_cache.grf` | `_DllMain@12` | `0x10005520` → `0x10004F10` | Startup worker → `0x10008570` (4×32 B HWID) + `ws://{}:{}/ws?user={}` @ `0x127A64` | Runs at game startup (`PROVEN (Binary)`) |

---

## 7. Corrections & Pitfalls (`PROVEN`)

1. **No `0x6F3D` Map Frame:** Earlier captures parsed `0x0436` (`CZ_ENTER2`) as 19 bytes instead of **23 bytes** (`PACKETVER 20250716`), shifting the stream by 4 bytes and misreading bytes `3d 6f 00 01` as a fake 256-byte `0x6F3D` opcode. The real map sequence is `0x0436` (23 B) + `0x5561` (144 B) + `0x5568` (196 B).
2. **`168.222.20.31:25603` Is Rune Classic Cross-Talk (NOT Eternal-Origin Hwban):** Earlier capture notes (`evidence/18`, `23`) observed `168.222.20.31:25603` with 10-byte `0x0438` frames and inferred it was a runtime-supplied Hwban endpoint. Direct verification confirms `168.222.20.31` does **not** exist in any Eternal-Origin binary; `168.222.20.31:25603` is **Rune Classic's map server** (see [`rune-classic/gepard/01-protocol-and-gates.md`](../../rune-classic/gepard/01-protocol-and-gates.md)) running concurrently on the capture host, and `0x0438` (10 B) is standard RO `CZ_USE_SKILL`. Eternal-Origin's actual Hwban endpoint in `map_cache.grf` is `168.222.20.58:8080`.
3. **`login_challenge` Is a Log Reason, Not a File:** `0x7073DFA3` (`"login_challenge"`) is passed as the reason argument to `0x705615D0(socket, reason)` for `[GRF] 0x5567 not built reason=...`.
4. **`0x0BF6` Variable-Length Packet in Map Stream:** The `PACKETVER 20250716` map stream includes `0x0BF6` (variable length `-1`, observed 10 B — kRO emote pack list, OpenKore issue #3915) which is absent from 2021 `recvpackets` tables.
5. **Patch 23 → 26 (`rag.dat patch_id = 0x17..0x1A`) Changed GRF Hash `A`:** Archives `95eternal...` (`ro-map.grf` `62 B → 853,403 B`, Patch 22) and `96eternal261169.thor` (`System\itemInfo_true.lub` → `19,461,242 B`, Patch 23) changed `A` from `dc3fc602…83af` to `5928eefa0f7af4e29123882b0c29ebbff513b357a475bde06e7d6d259d06ed1b` (Patch 23); subsequent content-only Patches 24 (`97eternal261169.thor`), 25 (`98eternal261169.thor`), and 26 (`99eternal291169.thor`, `19,461,319 B`) updated `System\itemInfo_true.lub`, moving `A` to `a1f85564…41a0` (Patch 24), `2df4e0d4…1f703` (Patch 25), and **`3a3135c1d5989f10685357d7422f515e6fbeda33cdc7d84c01eafc58319b9548`** (Patch 26) while `PlayGuard.dll` and `Rag.exe` remained byte-identical.
6. **`0x0283` Map Wrapper Is 34 B, Not 6 B:** The map packet starts with `83 02 <account_id:4>` (live value redacted) and continues with a 12 B `0x5395` ack at `+0x06`, the 12 B `0x5562` key at `+0x12`, and a 4 B tail at `+0x1E` (live value redacted; purpose not identified). The `+0x02` field is the account id, **not** a length. Forcing the tokenizer to 6 B splits the wrapper into fake standalone `0x5395`/`0x5562` packets and leaves the 4 B tail in the map stream; the stream then desyncs and the server can send `0x0081` type 3 (`Out of sync`) after ~90 s. Force `%rpackets{'0283'}=34` on the map connection.
