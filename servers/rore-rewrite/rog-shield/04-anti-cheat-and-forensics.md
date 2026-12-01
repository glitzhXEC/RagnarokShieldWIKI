# 04 — Anti-Cheat, BotWatch, Input Hooks & Forensics

> **Status:** `PROVEN (Binary / Static)` through Patch 86 (`783a6b6f`; Patch 70 `b1da3292` baseline + Patch 86 additions below). A **live Patch 86 session on 2026-12-01** (login → create → map → logout) produced no BotWatch/RDP/forensics notices; `0x0C5B` was issued on the map connection.
> **Important Distinction:** Most BotWatch / W-series checks carry `"REPORT ONLY: the bot watch itself blocks, changes and closes nothing"` / `"close is off"`. Hard client termination (`BotKill` / virus check / proxy DLL rejection) applies only to critical findings.

---

## 1. BotWatch Census & Heuristics (W1–W15)

| Module | Patch Added | What It Inspects | Behavior |
|---|---|---|---|
| **W1** | Patch 42 | Module capture (non-Windows modules, spoofed/proxy DLLs, private executable memory) | Report / CRITICAL closes game |
| **W2** | Patch 42 | Connection & channel census (TCP/UDP, pipes, named objects, handles, threads) | Report |
| **W3** | Patch 42 | `SENT` packets by calling module origin | Report |
| **W4** | Patch 42 | Action packets (`walk/attack/skill/pick/item`) vs real `keys/clicks/mouse moves` per minute (`>= 10` actions with zero real input) | Report |
| **W5** | Patch 42 | Hook map (all IAT entries of game & `rog_shield.dll`, entry jumps) | Report / CRITICAL |
| **W6 / W8** | Patch 42 | Shipped module list / non-game-server network destinations | Report |
| **W10** | Patch 42 | Start context (parent process chain, command line, IFEO/AppInit/AppCert, unsigned tools started from shell/script/AI agent) | Report |
| **W11** | Patch 57 | Foreign frame — game engine called from a thread other than main loop (`POSSIBLE BOT` + call chain) | Report |
| **W12** | Patch 57 | Foreground program while game is in background (sampled every 10 s) | Report |
| **W14** | Patch 57 | Game mouse state (`CMouse 0x011BF328`) vs real mouse movement on action packets | Report |
| **W15 / W15b** | Patch 70 | Window messages per minute (`queue` vs `sent`), programs capable of driving the game window | Report |

---

## 2. Specific Detection Mechanisms

### 2.1 Loopback & Proxy / XKore Detection
- Scans `GetExtendedTcpTable` for loopback listeners and `loopback-connect` attempts (explicitly mentions OpenKore's default XKore port `6901` in Patch 70 strings).
- When a loopback listener is found, BotWatch resolves its PID, full executable path (`QueryFullProcessImageNameW`), parent process, folder listing (`name (size)`, up to 16 files), and PE metadata/SHA-256 (`OriginalName`, `InternalName`, `PDB`, signer, company, product).
- **Proxy DLL Rejection:** Placing a custom `d3d9.dll` or `dinput.dll` proxy in the game folder is detected and rejected by module scan.

### 2.2 Global Input Hooks & Key Blocking
- **Global Low-Level Hooks (Patch 70 confirmed):** `USER32!SetWindowsHookExA` is called at `0x100500B6` (`WH_KEYBOARD_LL`, callback `0x1004F240`) and `0x100502C8` (`WH_MOUSE_LL`, callback `0x1004F880`), with no `UnhookWindowsHookEx`.
- Keyboard callback records `(vkCode, flags, time)` into a ring buffer (`0x10E4A328`), checks `LLKHF_INJECTED` (`flags >> 4 & 1`), and ignores `dwExtraInfo == 0x52534950` (`"RSIP"`, shield's own input).
- **Posted/Sent Key Blocking (Patch 57+):** Keys injected via `PostMessage`/`SendInput` are dropped from the queue when the hook is intact; mouse injection is counted/reported.

### 2.3 Remote Desktop, Screen-Viewers & Input Drivers (Patch 70)
- **Flagged / Forensics:** Windows RDP, Chrome Remote Desktop (`R4r` — counted as no real input), AnyDesk (`connection_trace.txt`, `system.conf`), TeamViewer (`Connections_incoming.txt`), Interception driver, Input Director, Lan Mouse, Windows Remote Assistance, NVIDIA GameStream, Sunshine.
- **Read-Only Info:** LDPlayer OSLink (`R9v` — logged as `INFO`, does not close game).

### 2.4 Process / Handle / Thread / Virus Guards
- Flags external processes holding handles to the game with `read/write/thread/dup/suspend` rights, foreign threads, suspended threads (`SUSPENDED by another program`), and exception hooks.
- Hard-closes the game for `BotKill` CRITICAL triggers and known virus/spoof DLLs (`lpk.dll`, fake `symsrv.dll` / FloodFix).
- `ParentKill` / `HolderWatch`: Do not launch `RoRe_Client.exe` under a debugger or elevated shell.

### 2.5 Patch 86 (`783a6b6f`) Forensics & Detection Additions
- **Process Enumeration (`NtQuerySystemInformation`):** Removed `KERNEL32!Process32First` / `Process32Next` imports (added `LoadLibraryExA`) and added slow-enumeration watchdog diagnostics (`"Windows process list slow (inside NtQuerySystemInformation), report only, no close even past"`, `up to 1800 s while it keeps progressing`).
- **SID / DACL Handle Auditing (`ADVAPI32`):** Added `CopySid`, `EqualSid`, `GetLengthSid`, `IsValidSid`, `IsWellKnownSid` with handle-holder classification (`dacl-would-deny`, `SeDebugPrivilege`, `SYSTEM (allowed)`, `our launcher`, `started the game`, `same user`/`other account`/`service account`, and 24-hour per-PC dedup).
- **Expanded Remote-Desktop List:** Added `TeamViewer_Desktop.exe`, `UltraViewer.exe`, `UltraViewer_Desktop.exe`, `SRServer.exe`, `SRFeature.exe`, `ToDesk.exe`, `AweSun.exe`, `SunloginClient.exe`, `winvnc.exe`, `tvnserver.exe`, `vncserver.exe`, `winvnc4.exe`, and `sunshine.exe`.
- **Input / Hardware / Signer Checks:** Added click-distribution metric (`clicks outside the first 16 spots`), UTF-16LE signer `Petrus Eduard Verbeek`, `\Program Files (x86)\SIGNO KB-721 Device\`, `\Program Files (x86)\SIGNO KB-724 Device\`, and `HookDLL.dll`. See [`patches/patch-86-783a6b6f.md`](patches/patch-86-783a6b6f.md).

---

## 3. Telemetry & Discord Webhook Exfiltration (Sanitized)

`rog_shield.dll` uses WinHTTP (`discord.com` only — two `WinHttpConnect` call sites: `0x3DFEA` multipart report, `0x638D8` `AtCmdLog` JSON). No other HTTP host is called.

### 3.1 Encrypted Webhook Blobs (`RSWEBHK1`..`RSWEBHK6`)
Each blob is `0x188` bytes: `[0:8]` tag, `[8:40]` 32-byte XOR key, `[0x28]` length (`0x66`), `[0x29:]` ciphertext (`plain[i] = ct[i] ^ key[i & 31]`). All six decode to `/api/webhooks/<id>/<68-char-token>` *(tokens intentionally redacted)*.

| Slot | VA (Patch 70) | Webhook ID | Purpose |
|---|---|---|---|
| `RSWEBHK1` | `0x1012B228` | `1557240906694922260` | Direct `POSSIBLE BOT` alert (`0x3205F`) / fallback |
| `RSWEBHK2` | `0x1012FD18` | `1562846861289857034` | `AtCmdLog` JSON (`rog_shield-atlog/1.0`, `0x637A0`) |
| `RSWEBHK3` | `0x10128770` | `1564666717035036682` | Freeze / crash reports |
| `RSWEBHK4` | `0x101327F8` | `1564940239489998929` | Report path `0xC5FA0` |
| `RSWEBHK5` | `0x101330F0` | `1567004529541652564` | Report path `0xF9B80` |
| `RSWEBHK6` | `0x1012B3B0` | `1573504128833814580` | BotWatch `mod-info` (`0x65EA0` when shield mode == 2) |

### 3.2 What Is Uploaded vs Negative Findings

- **Uploaded in `evidence.txt` + JSON:** Process path/parent, up to 16 filenames + sizes in the flagged process's folder (**does NOT read config file contents**), PE metadata/SHA-256 of the executable, computer/user name, OS/memory/firmware, hardware IDs, process/module/thread/TCP/registry/event-log inventories, and input statistics.
- **Confirmed Negative Findings (Not Present in Patch 70):**
  - **No screenshots** (no `BitBlt`, `PrintWindow`, or `GetDIBits` imports).
  - **No text keylogger** (global hooks record `vkCode/flags/time` statistics, not typed characters; no keystroke exfil to Discord).
  - **No clipboard exfiltration** (clipboard read at `0x9B71D` stays in bounded UI buffer).
  - **No browser credential theft** (no `Login Data`, `Cookies`, `sqlite`, or `CryptUnprotectData`).
  - **Local encrypted crash dumps (Patch 70):** `rsdseal-v1` → `crashdump_sealed.bin`.
