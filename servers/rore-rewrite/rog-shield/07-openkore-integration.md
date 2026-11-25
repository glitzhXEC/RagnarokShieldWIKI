# 07 — OpenKore Integration & Troubleshooting (No DLL, No Viewer)

> **Status:** `PROVEN (Live)` on Patch 42 & 57 (Login → Char → Map → In-Game + Walk), and `PROVEN (Offline Fake-Server + Live Login Path)` on **Patch 70** (`b1da3292`, `test_default_build.py` PASS).
> **Scope:** Pure-Python `rog_shield` relay (`rore_proxy3.py`) ↔ **OpenKore** only (viewer/roBrowser/wsproxy excluded).
> **Ready-to-Copy Files:** [`../tools/openkore/`](../tools/openkore/) (`Send/Receive RagexeRE_2021_11_03.pm`, `recvpackets_rore.txt`, `charfix.pl`) and [`../tools/python/`](../tools/python/) (`rore_build.py`, `rore_proto.py`, `rore_proxy3.py`, `patch70_q.py`).

---

## 1. Architecture (Why OpenKore Talks to Localhost Instead of `rog_shield.dll`)

OpenKore speaks plaintext RO TCP. `rore_proxy3.py` acts as a local 3-port transport bridge that handles all `rog_shield` crypto, attestation, and `0x0C5x` challenges in pure Python (no `rog_shield.dll` loaded):

```text
OpenKore (XKore 0, serverType kRO_RagexeRE_2021_11_03)
  │ plaintext RO TCP
  │   127.0.0.1:6910 (Login)
  │   127.0.0.1:6911 (Char)
  │   127.0.0.1:6912 (Map)
  ▼
rore_proxy3.py + rore_proto.py + rore_build.py + patch70_q.py
  │ - Auto-derives AttestKey (mode 2), DllSelfHash, exe/grf hashes, & |q= B from RoRe_v6/
  │ - Performs 48 B RSHS2 handshake + ChaCha20-Poly1305 + attestation (|q= / |sv=1 / |pramool=1)
  │ - Answers 0x0C54 (RSHB), 0x0C58 (RSUP), 0x0C5A (RSMC) before forwarding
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
4. Copy [`../tools/openkore/charfix.pl`](../tools/openkore/charfix.pl) → `plugins/charfix/charfix.pl` (and load `charfix` first in `control/sys.txt`)
5. Add `[RoRe Classic Rewrite]` to `tables/servers.txt` pointing to `127.0.0.1:6910`.
6. Generate a valid HWID JSON (`python tools/python/gen_synthetic_hwid.py --out rore-hwid.json`) — see [`02-attestation-and-hwid.md`](02-attestation-and-hwid.md) §4.
7. Start `rore_proxy3.py` first, then start OpenKore (`XKore 0`).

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

---

## 4. `tables/kRO/recvpackets_rore.txt` Overrides

Base: `tables/kRO/Ragexe_2021_11_03/recvpackets.txt` (1,584 entries) + **16 measured overrides** (total 1,597 entries):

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

### `control/config.txt` (Minimal XKore 0)
```ini
master RoRe Classic Rewrite
server 0
char 0
XKore 0
```
*(Put account credentials in `.env` or local `config.txt` only — never commit credentials.)*

---

## 6. Running the Stack (Offline Self-Test → Live)

### 6.1 Offline Patch-70 Verification (No Server Contact)
```powershell
cd servers\rore-rewrite\tools\python

# 1) Verify per-build key & hash derivation from your RoRe_v6 folder
python rore_build.py --game-dir "C:\path\to\RoRe_v6"

# 2) Run full local fake-server handshake + attestation + |q= + dummy login
python test_build.py --game-dir "C:\path\to\RoRe_v6" --expect patch70
# Expected: hello48 True token_ok=True, q_sent == q_expected, proof_sent == proof_exp, PASS=True
```

### 6.2 Starting Relay + OpenKore (No Viewer)
```powershell
# 1) Start 3-port proxy (6910 login / 6911 char / 6912 map)
python rore_proxy3.py `
  --login-upstream 35.186.213.204:22093 `
  --dll "C:\path\to\RoRe_v6\rog_shield.dll" `
  --recvpackets "C:\path\to\openkore\tables\kRO\recvpackets_rore.txt" `
  --hwid <16-hex> --parts <p-string> --s-byte 80

# 2) Start OpenKore once port 6910 is listening
cd C:\path\to\openkore
.\start.exe --ai=manual
```

---

## 7. Quick Diagnostic Flow (Troubleshooting)

| Symptom | Root Cause & Fix |
|---|---|
| Handshake hangs / 0 of 48 bytes from server | Either sent 32 B legacy hello on Patch 70 (must use 48 B `RSHS2`), OR your IP/ASN is filtered by server infra |
| `0x0C57 code 4` (`proof mismatch`) | `AttestKey` or `DllSelfHash` is from an older patch — point `--dll` to the current `RoRe_v6\rog_shield.dll` |
| `0x0C57 code 16` (`hardware-id frame not made by rog_shield.dll`) | HWID does not match `RSID2\|p_smbios\|p_disk` formula — generate with `gen_synthetic_hwid.py` |
| `0x0C57 code 9` / `code 17` | Proxy failed to answer `0x0C54` (`RSHB`) or `0x0C58` (`RSUP`) |
| `0x0C57 code 15` (disconnect on MemCheck) | `RSMC[9]` `status` must be `0` (not Patch 42's `3`), and `kind=0`/`1` must hash `RoRe_Client.exe` / `rog_shield.dll` respectively |
| `0x0C57 code 13` (`no renderer present`) | `RSMC` `flags` was `0`; set `RORE_MEMCHECK_FLAGS=0x0E` (DX7) or `0x0D` (DX9) |
| Map loads, but no players/monsters appear | `0x007D` (`CZ_NOTIFY_ACTORINIT`) landed too early — ensure `charfix.pl` is loaded |
| Map drops after ~80 s – 6 min while idle/paused | Missing `0x0360` tick every 10 s — ensure `charfix.pl` `mainLoop_pre` hook is active |
| `Unknown switch` / garbled actor names or coords | Check `recvpackets_rore.txt` overrides (`0B04` 190 B, `0C5x -1`) and `09FF`/`09FD` entry-11 layouts in `RagexeRE_2021_11_03.pm` |
| `0x0C5B` LiveProof received live | Headless blocker: requires live game process memory + render frame counter (`0x1097B91C`); see [`03-control-plane-0c5x.md`](03-control-plane-0c5x.md) §5 |
