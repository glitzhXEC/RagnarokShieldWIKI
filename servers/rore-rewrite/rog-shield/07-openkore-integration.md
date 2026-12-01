# 07 — OpenKore Integration & Troubleshooting (No DLL, No Viewer)

> **Status:** `PROVEN (Live)` on Patch 42, 57, and **86** — the 2026-12-01 Patch 86 run completed Login → Char (empty list) → create → Map → logout with a synthetic HWID and no `0x0C57` notices; `0x0C5B` was observed but not answered. Patch 70 remains `PROVEN (Offline Fake-Server + Live Login Path)`; the Patch 86 offline suite (`test_build.py --expect patch86`) and `patch86_q.py --selftest` (352/352) still pass.
> **Scope:** Pure-Python `rog_shield` relay (`rore_proxy3.py`) ↔ **OpenKore** only (viewer/roBrowser/wsproxy excluded).
> **Ready-to-Copy Files:** [`../tools/openkore/`](../tools/openkore/) (`Send/Receive RagexeRE_2021_11_03.pm`, `recvpackets_rore.txt`, `charfix.pl` — **unchanged on Patch 86**) and [`../tools/python/`](../tools/python/) (`rore_build.py`, `rore_proto.py`, `rore_proxy3.py`, `patch70_q.py`, `patch86_q.py` - **Patch 70 & 86**; `rore_proto.py` auto-selects the build from `AttestKey`).

---

## 1. Architecture (Why OpenKore Talks to Localhost Instead of `rog_shield.dll`)

OpenKore speaks plaintext RO TCP. `rore_proxy3.py` acts as a local 3-port transport bridge that handles all `rog_shield` crypto, attestation, and `0x0C5x` challenges in pure Python (no `rog_shield.dll` loaded):

```text
OpenKore (XKore 0; serverType kRO_RagexeRE_2021_11_03)
  │ plaintext RO TCP
  │   127.0.0.1:6910 (Login)
  │   127.0.0.1:6911 (Char)
  │   127.0.0.1:6912 (Map)
  ▼
rore_proxy3.py + rore_proto.py + rore_build.py + patch70_q.py + patch86_q.py
  │ - Auto-derives AttestKey (mode 2), DllSelfHash, exe/grf hashes, & |q= B from RoRe_v6/
  │   (Patch 70 / Patch 86 selected automatically from AttestKey)
  │ - Performs 48 B RSHS2 handshake + ChaCha20-Poly1305 + attestation (|q= / |sv=1 / |pramool=1)
  │ - Answers 0x0C54 (RSHB), 0x0C58 (RSUP, status=2), 0x0C5A (RSMC) before forwarding
  │ - Captures 0x0C5B (LiveProof) to liveproof.log; does not answer it yet
  │ - Rewrites 0x0AC4 / 0x0AC5 server IPs to 127.0.0.1:6911 / :6912
  │ - Translates RoRe map-entry packets (0x0B18 / 0x0091) for OpenKore
  ▼
RoRe Live Servers (35.186.213.204:22093 / :22592 / :23684)
```

---

## 2. Minimal Diff Checklist (Clean OpenKore Checkout)

1. Copy [`../tools/openkore/Receive/kRO/RagexeRE_2021_11_03.pm`](../tools/openkore/Receive/kRO/RagexeRE_2021_11_03.pm) → `src/Network/Receive/kRO/RagexeRE_2021_11_03.pm`
2. Copy [`../tools/openkore/Send/kRO/RagexeRE_2021_11_03.pm`](../tools/openkore/Send/kRO/RagexeRE_2021_11_03.pm) → `src/Network/Send/kRO/RagexeRE_2021_11_03.pm`
3. Copy [`../tools/openkore/recvpackets_rore.txt`](../tools/openkore/recvpackets_rore.txt) → `tables/kRO/recvpackets_rore.txt`
4. Copy [`../tools/openkore/charfix.pl`](../tools/openkore/charfix.pl) → `plugins/charfix/charfix.pl` (enable `charfix` **only** in `profiles/rore-rewrite/sys.txt` — never in global `control/sys.txt`, and exclude `profiles` when launching with `--control`)
5. Add `[RoRe Classic Rewrite]` to `tables/servers.txt` pointing to `127.0.0.1:6910`.
6. Generate a valid HWID JSON (`python tools/python/gen_synthetic_hwid.py --out rore-hwid.json`) — see [`02-attestation-and-hwid.md`](02-attestation-and-hwid.md) §4.
7. Start `rore_proxy3.py` first, then start OpenKore (`XKore 0`).
8. **Empty account:** load the `autocreate` plugin and set `autocreate 1`; **stand-still:** set `charfix_roam 0` and `charfix_chase 0` and start with `--ai=manual`.

---

## 3. OpenKore Module Changes

### 3.1 `src/Network/Receive/kRO/RagexeRE_2021_11_03.pm`
Key changes over stock kRO `2021-11-03`:
- **Pin 2021 packet LUT IDs:** `account_server_info => '0AC4'`, `map_loaded => '02EB'`, `received_character_ID_and_Map => '0AC5'`.
- **Register RoRe / shield packets** (prevents `Unknown switch` stream desync):
  - `0AF5` (8 B), `07EF` (8 B), `0A80` (6 B), **`0B04` (190 B — guessing 90 B desyncs the whole stream!)**, `0B6E` (14 B cash shop).
  - `0C50`, `0C54`, `0C58`, `0C59`, `0C5A`, `0C65`, `0BF6` → no-op `rore_custom_0c5x` (variable `-1`).
  - `0C57` → `rore_server_notice` (unpacks `u16 code` + ASCII text and logs warning so operators immediately see `code 4/9/13/15/16/17`).
- **Fix 2021 "entry 11" actor layouts (`09FF` `actor_exists` & `09FD` `actor_moved`):**
  - RoRe encodes `weapon` and `shield` as **4-byte (`V2`)** instead of stock 2-byte shorts; without this override, coordinates and actor names decode as garbage.
- **Safe `0x083E` (`login_error`) handling:**
  - Disconnects cleanly and waits **300 seconds** before retrying instead of popping up a blocking prompt or hammering the login server (burst logins trigger IP/ASN blocks).

### 3.2 `src/Network/Send/kRO/RagexeRE_2021_11_03.pm`
- Pins `0436` to 23 bytes (`a4 a4 a4 V2 C`), `0AF5` (8 B), `0825` (8 B), `0B6D` (6 B), `0118` (2 B).

### 3.3 `plugins/charfix/charfix.pl` (Essential Runtime Fixes)
RoRe has 4 server behaviors that break stock OpenKore if `charfix.pl` is not loaded:
1. **Pre-create `$char` (`Actor::You`) on connect:** `0x0091` (`ZC_NPCACK_MAPMOVE`) can arrive before own-character info; without `$char`, inventory/status/spawn handlers die.
2. **Re-send `CZ_NOTIFY_ACTORINIT` (`0x007D`) 5× every 2 s after `in_game`:** A single early `0x007D` often lands too soon and leaves the map empty (no monsters/players streamed).
3. **Relax watchdogs (`play` & `maplogin` = `86400`):** RoRe is idle-quiet (no `0x007F` sync). Never set `0` (`Utils::timeOut()` treats `0` as expired).
4. **Send `CZ_TICK` (`0x0360`, 6 B) every 10 s in `mainLoop_pre`:** RoRe closes the map socket after ~80 s–6 min without client ticks. Putting the timer in `mainLoop_pre` (not `AI_pre`) keeps the session alive even when AI is paused/manual.

> **Stand-still:** `charfix_roam 0` + `charfix_chase 0` + `--ai=manual` stops movement/attacks while the `0x0360` tick still keeps the map socket open.

---

## 4. `tables/kRO/recvpackets_rore.txt` Overrides

Base: `tables/kRO/Ragexe_2021_11_03/recvpackets.txt` (1,584 entries) + **16 measured overrides** (3 replaced: `0AF5`/`0AF6`/`0AF9`, 13 added → **1,597 total entries**):

| Packet ID | Stock 2021-11-03 | RoRe Override | Purpose |
|---|---:|---:|---|
| `0A0D` | — | `-1` | Variable custom |
| `0AF5` | `3` | `8` | `ROPLAY_IDENTIFY` |
| `0AF6` | `88` | `4` | `ROPLAY_ACK` |
| `0AF9` | `6` | `8` | `ROPLAY_MOB_HP_WATCH` |
| `0BB5` | — | `10` | Custom fixed |
| `0BF6` | — | `-1` | Variable custom |
| `0C50` / `0C54` / `0C57` / `0C58` / `0C59` / `0C5A` / `0C65` | — | `-1` | `rog_shield` `0x0C5x` control family (`u16` length at `+2`) |
| `0C71` | — | `-1` | `STORAGE_TAB_COUNTS` (variable) |
| `0C73` | — | `5` | `ACK_STORAGE` |
| `524F` | — | `6` | Custom fixed |

---

## 5. Configuration (`servers.txt` & `config.txt`)

### `tables/servers.txt`
```ini
[RoRe Classic Rewrite]
ip 127.0.0.1
port 6910
private 1
master_version 1
version 55
serverType kRO_RagexeRE_2021_11_03
serverEncoding Thai
addTableFolders rore;kRO
recvpackets recvpackets_rore.txt
charBlockSize 175
secureLogin 0
gameGuard 0
pinCode 0
```

### `profiles/rore-rewrite/sys.txt` (Required — Keep Stock Utilities like `reconnect`, Exclude `profiles`)
```ini
loadPlugins 2
loadPlugins_list macro,breakTime,raiseStat,raiseSkill,map,reconnect,eventMacro,item_weight_recorder,xconf,OTP,LatamChecksum,AdventureAgency,LATAMTranslate,charfix
```
*(Do **not** include `profiles` in `loadPlugins_list` when launching with `--control`, or `profiles.pl` will hang waiting for interactive menu input.)*

### `profiles/rore-rewrite/config.txt` - Mode A: Normal Login (Default, Enters Map)
```ini
master RoRe Classic Rewrite
server 0
char 0
XKore 0
# Avoid the stock "Compile portals?" console prompt on first run.
portalCompile 1
```
*(Put account credentials in a local, untracked config only - never commit credentials. **This is the default:** if the operator does not request a hold, OpenKore proceeds through the character list to the map.)*

### `profiles/rore-rewrite/config.txt` - Mode B: Hold at Character Selection (Opt-in Only)
```ini
master RoRe Classic Rewrite
server 0
char
XKore 0
pauseCharLogin 86400
# Avoid the stock "Compile portals?" console prompt on first run.
portalCompile 1
```
Set `charlogin 86400` in `profiles/rore-rewrite/timeouts.txt`. **Use Mode B only when the operator explicitly asks to stop at the character list**; otherwise keep Mode A.

> **Caveat:** `pauseCharLogin 86400` expires after 24 hours and then calls `CharacterLogin()`; raise it if you need to hold longer.

Expected console **only when Mode B is explicitly selected**:
```text
Connecting to Account Server...
... Account Info ...
Connecting to Character Server...
... Character List ...
# Stops here - no 0x0066 sent, no "Connecting to Map Server..."
```

### `autocreate` plugin (optional — empty account → create → map)
> **Note:** `autocreate.pl` is **not** bundled in `tools/openkore/` (it was an optional local helper used during the 2026-12-01 fresh-account test). Without it, create a character on the account first or use OpenKore's interactive character creation prompt.

```ini
autocreate 1
autocreate_name <name>
autocreate_slot 0
autocreate_hair_style 7
autocreate_hair_color 1
autocreate_sex 1
autocreate_delay_create 2.5
autocreate_delay_map 2.5
```
If using a local `autocreate.pl`, add `autocreate` to `loadPlugins_list` in `profiles/rore-rewrite/sys.txt`.

### `charfix` (stand-still)
```ini
charfix_roam 0
charfix_chase 0
```
The `0x0360` tick still runs every 10 s, so the map socket stays open without walking or attacking.

---

## 6. Running the Stack (Offline Self-Test → Live)

### 6.1 Offline Verification (No Server Contact)
```powershell
cd servers\rore-rewrite\tools\python

# 1) Verify per-build key & hash derivation (Patch 70 or Patch 86)
python rore_build.py "C:\path\to\RoRe_v6"

# 2) Patch 86 fake-server handshake + attestation + |q= + dummy login
python test_build.py --game-dir "C:\path\to\RoRe_v6" --expect patch86
# Expected: hello48 True token_ok=True, q_sent == q_expected, proof_sent == proof_exp, PASS=True

# 3) Build-aware loopback (valid q + tampered-q negative)
python loopback_patch70.py --game-dir "C:\path\to\RoRe_v6"

# 4) Patch 86 |q= oracle selftest (352/352)
python patch86_q.py --selftest --dll "C:\path\to\RoRe_v6\rog_shield.dll"
```

### 6.2 Starting Relay + OpenKore (No Viewer)
```powershell
# 1) Start 3-port proxy (6910 login / 6911 char / 6912 map)
python rore_proxy3.py `
  --login-upstream 35.186.213.204:22093 `
  --dll "C:\path\to\RoRe_v6\rog_shield.dll" `
  --recvpackets "C:\path\to\openkore\tables\kRO\recvpackets_rore.txt" `
  --hwid <16-hex> --parts <p-string> --s-byte 80

# 2) Start OpenKore once port 6910 is listening (see guides/openkore/01-multi-server-profiles.md)
cd C:\path\to\openkore
.\start.exe `
  --control="profiles\rore-rewrite;control" `
  --sys=profiles\rore-rewrite\sys.txt `
  --logs=profiles\rore-rewrite\logs `
  --ai=manual
```
*(Follow [`guides/openkore/01-multi-server-profiles.md`](../../../guides/openkore/01-multi-server-profiles.md) for shared multi-server installs: keep `charfix` only in `profiles/rore-rewrite/sys.txt` and avoid mutating shared `RagexeRE_2021_11_03.pm` without `$masterServer->{serverType}` guards.)*

### 6.3 Live Patch 86 Expected Sequence (2026-12-01)
With an empty account and `autocreate 1`, the live run produced:
```text
Connecting (127.0.0.1:6910)... connected
Received characters from Character Server
autocreate: no characters on this account; waiting 2.5s before creating "<name>"
autocreate: creating "<name>" now
Character <name> (0) created.
autocreate: "<name>" created in slot 0; entering the map in 2.5s
autocreate: entering the map now (slot 0)
Received character ID and Map IP from Character Server
MAP Name: new_1-1.gat
Connecting (127.0.0.1:6912)... connected
You are now in the game
Your Coordinates: 53, 111
```
- No `0x0C57` notice (no code 4/9/15/16/17).
- `rore_proxy3.py` logs `map liveproof 0x0C5B captured (len=187; not answered yet)` during the map session; the test logged out shortly after the capture with no kick observed.

---

## 7. Quick Diagnostic Flow (Troubleshooting)

| Symptom | Root Cause & Fix |
|---|---|
| Handshake hangs / 0 of 48 bytes from server | Either sent 32 B legacy hello, used a stale per-build `RSHS2` Key `A` (Patch 70 `865830d1…` vs Patch 86 `b22d4739…`), OR your IP/ASN is filtered by server infra |
| `0x0C57 code 4` (`proof mismatch`) | `AttestKey`, `DllSelfHash`, or `\|q=` variant is from an older patch — point `--dll` to current `rog_shield.dll` and ensure `\|q=` matches the build (Patch 86 uses 11 variants via `server_pub[0x0D] % 11`) |
| `0x0C57 code 16` (`hardware-id frame not made by rog_shield.dll`) | HWID does not match `RSID2\|p_smbios\|p_disk` formula — generate with `gen_synthetic_hwid.py` |
| `0x0C57 code 9` / `code 17` | `0x0C54` must be answered with `RSHB`; `0x0C58` must be answered with `RSUP` `status=2`. Five unanswered `0x0C58` produce `code 17` (observed 2026-11-19; fixed in the current `rore_proxy3.py`). |
| Login returns `0x083E` (26 B) | Invalid credentials / account state. The receiver waits 300 s before retrying; do not burst logins. |
| `0x0C57 code 15` (disconnect on MemCheck) | `RSMC[9]` `status` must be `0` (not Patch 42's `3`), and `kind=0`/`1` must hash `RoRe_Client.exe` / `rog_shield.dll` respectively |
| `0x0C57 code 13` (`no renderer present`) | `RSMC` `flags` was `0`; set `RORE_MEMCHECK_FLAGS=0x0E` (DX7) or `0x0D` (DX9) |
| Map loads, but no players/monsters appear | `0x007D` (`CZ_NOTIFY_ACTORINIT`) landed too early — ensure `charfix.pl` is loaded |
| Map drops after ~80 s – 6 min while idle/paused | Missing `0x0360` tick every 10 s — ensure `charfix.pl` `mainLoop_pre` hook is active |
| `Unknown switch` / garbled actor names or coords | Check `recvpackets_rore.txt` overrides (`0B04` 190 B, `0C5x -1`) and `09FF`/`09FD` entry-11 layouts in `RagexeRE_2021_11_03.pm` |
| `0x0C5B` LiveProof received live | Observed 2026-12-01: 187 B on the map connection. The relay captures it to `liveproof.log` but does not answer; staying in map may kick after the VM timeout. Exit before it or implement `RSLP` (see [`03-control-plane-0c5x.md`](03-control-plane-0c5x.md) §5). |
