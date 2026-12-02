# 07 — OpenKore Integration & Troubleshooting (No DLL, No Viewer)

> **Status:** `PROVEN (Live)` on Patch 42, 57, and **86** — the 2026-12-01 Patch 86 run completed Login → Char (empty list) → create → Map → logout with a synthetic HWID and no `0x0C57` notices; `0x0C5B` was observed but not answered. Patch 70 remains `PROVEN (Offline Fake-Server + Live Login Path)`; the Patch 86 offline suite (`test_build.py --expect patch86`) and `patch86_q.py --selftest` (352/352) still pass. **Update 2026-12-02:** the real client's `RSLP` is decoded and the MAC derived ([`03` §5.4](03-control-plane-0c5x.md#54-rslp-answer-116-b)); with the corrected VM operand order the relay reproduces the real client's **transcript 15/15** and **MemCheck 22/22** offline ([`03` §7.9](03-control-plane-0c5x.md#79-offline-re-validation-after-the-alu-fix-2026-12-02)). Live acceptance of a relay's `0x0C5B` is still **unproven** (see the warning below).
> **Scope:** Pure-Python `rog_shield` relay (`rore_proxy3.py`) ↔ **OpenKore** only, **no `RoRe_Client.exe` and no viewer** (viewer/roBrowser/wsproxy excluded).
> **Runtime subset:** the relay needs only the **10 files** in §2.1; copy those, **not** the whole `tools/python/` catalog. OpenKore needs the four files in [`../tools/openkore/`](../tools/openkore/) (`Send/Receive RagexeRE_2021_11_03.pm`, `recvpackets_rore.txt`, `charfix.pl` — unchanged on Patch 86). `tools/python/` also ships offline verifiers, RE scripts and probes; see the **do-not-vendor** list in §2.1.
>
> **⚠ LIVE WARNING (2026-12-02) — answering `0x0C5B` is not proven safe.** Three relay runs that answered every LiveProof were disconnected with `0x0C57 code 20` + `0x0C53` after **4 m 22 s – 4 m 42 s**, right after the 3rd answer. The `RSLP` MAC/steps were correct, and the transcript is now reproducible offline (15/15); the open variable is **server policy** (time-based vs. transcript). Use a throwaway account, keep `0x0C57` decoding on, and read [`03` §7.8](03-control-plane-0c5x.md) before enabling it live.

---

## 0. What Is Achievable Without a Game Client (Read This First)

The design target is **XKore 0: no `RoRe_Client.exe`, no `rog_shield.dll` loaded, no viewer**. Every
shield exchange is answered by `rore_proxy3.py` + `rore_client_side.py` in pure Python. With the
current data, the following are reproducible from the installed files plus the live session's own
packets:

| Layer | Reproduced by the relay | Evidence |
|---|---|---|
| X25519 + 48 B `RSHS2` hello | yes | live login 2026-12-01 |
| 175 B attestation + `\|q=` + synthetic HWID | yes | live login; server `code 16` recompute passes |
| `0x0C54` → `RSHB`, `0x0C58` → `RSUP` | yes | live sessions |
| `0x0C5A` → `RSMC` | yes, **22/22** fields/digest/MAC | `03` §7.9 |
| `0x0C5B` → `RSLP` | body **15/15** offline; live acceptance unproven | `03` §7.9 / §7.8 |
| `0x0C5C` renderer flags | parse + apply, **no answer** | `03` §4 |
| `0x0B1C` `CZ_PING` | send if desired; **no server reply exists** | `03` §7.8 |
| Client identity (AID/GID/map) | parsed from `0x0AC4`/`0x006B`/`0x0436`/`0x0091` | `rore_client_side.py` |

What **cannot** be reproduced — and must not be faked:

- The live render **frame counter** and **heap pointers** for the few `0x0C5B` programs that read them
  (`0x15D4728`). The relay emulates the frame counter and reports `status=2`/fault instead of
  pretending to walk a live heap.
- Anything that requires the client **process** to exist (BotWatch, module census, window flags). With
  XKore 0 those checks never run, so there is nothing to fake.
- **Server-side policy** — whether an otherwise-correct relay `RSLP` is accepted, and whether a
  cadence/behaviour heuristic exists. That is the only open live question; it is not a missing packet.

**Bottom line:** a no-client OpenKore that answers exactly like the real client is viable through
attestation, HWID, MemCheck and all four control-plane challenges. The handshake and HWID are already
proven live; the remaining risk is the `0x0C5B` verdict, not the crypto or the identity.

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
rore_proxy3.py + rore_proto.py + rore_build.py + rore_client_side.py
  + liveproof_vm.py + rslp_build.py + patch70_q.py + patch86_q.py + _paths.py
  │ - Auto-derives AttestKey (mode 2), DllSelfHash, exe/grf hashes, & |q= B from RoRe_v6/
  │   (Patch 70 / Patch 86 selected automatically from AttestKey)
  │ - Performs 48 B RSHS2 handshake + ChaCha20-Poly1305 + attestation (|q= / |sv=1 / |pramool=1)
  │ - Answers 0x0C54 (RSHB), 0x0C58 (RSUP, status=2), 0x0C5A (RSMC) before forwarding
  │ - Answers 0x0C5B (LiveProof) with a VM-built RSLP (on by default; `--no-liveproof`
  │   disables). MAC uses K2 = HMAC(AttestKey,"RS-LP-K2"||c2s||s2c) -> "RS-LP-2".
  │   Body is 15/15 vs the real client offline, but live safety is unproven:
  │   3 relay runs were kicked at ~4m40s -- see the warning above.
  │ - Parses 0x0C5C and applies the server's renderer flags (no answer).
  │ - Learns AID/GID/map from 0x0AC4 / 0x006B / 0x0436 / 0x0091 for the LiveProof
  │   identity overlay; optionally POSTs /userconfig/load + /charconfig/load.
  │ - Rewrites 0x0AC4 / 0x0AC5 server IPs to 127.0.0.1:6911 / :6912
  │ - Translates RoRe map-entry packets (0x0B18 / 0x0091) for OpenKore
  ▼
RoRe Live Servers (35.186.213.204:22093 / :22592 / :23684)
```

---

## 2. Minimal Setup (Runtime Subset + OpenKore)

### 2.1 Relay runtime subset (copy these 10 files, not the whole folder)

The relay is **10 files** from [`../tools/python/`](../tools/python/):

| File | Role |
|---|---|
| `_paths.py` | resolve the game folder / DLL / evidence dir |
| `rore_build.py` | `AttestKey`, `DllSelfHash`, exe/grf hashes, build select |
| `rore_proto.py` | X25519 + 48 B `RSHS2`, record layer, attestation, `RSHB`/`RSUP`/`RSMC` |
| `patch70_q.py` / `patch86_q.py` | Patch 70/86 quote (`q`) variants (imported by `rore_proto.py`) |
| `liveproof_vm.py` | `0x0C5B` decoder + 29-opcode VM (ALU first operand = destination) |
| `rslp_build.py` | 116 B `RSLP` + `K2`/`RS-LP-2` MAC |
| `rore_client_side.py` | LiveProof responder, PE memory/overlay, frame clock, HTTP config, session meta |
| `rore_proxy3.py` | 3 listeners, IP rewrite, filters, `0x0C5C` apply, log redaction |
| `gen_synthetic_hwid.py` | synthetic HWID / `p=` / `s_byte` |

Optional (validation/launcher, not needed by the relay itself): `test_client_side.py` and
`start-rore.ps1`.

Machine-readable copy list: [`../tools/python/RUNTIME-MANIFEST.txt`](../tools/python/RUNTIME-MANIFEST.txt).

> **Do not vendor the catalog.** `tools/python/` also contains offline verifiers, RE/audit
> scripts and a fake server; `tools/c-probes/`, `tools/native/` and `tools/grftool/` are separate
> toolsets. Copying the whole `tools/python/` directory (≈36 `.py` files) into a runtime folder is
> a red flag that the catalog was vendored instead of the runtime subset. Only the 10 files above
> (plus optional `test_client_side.py` / `start-rore.ps1`) belong next to `rore_proxy3.py`.

> **Spec-first option:** the relay can be reimplemented instead of copied. The role table above plus
> the protocol/control-plane pages (`01`, `02`, `03`) are the contract; equivalence is checked by
> §6.1 and the 15/15 / 22/22 regression in [`03` §7.9](03-control-plane-0c5x.md#79-offline-re-validation-after-the-alu-fix-2026-12-02).

### 2.2 OpenKore file checklist (clean checkout)

1. Copy [`../tools/openkore/Receive/kRO/RagexeRE_2021_11_03.pm`](../tools/openkore/Receive/kRO/RagexeRE_2021_11_03.pm) → `src/Network/Receive/kRO/RagexeRE_2021_11_03.pm`
2. Copy [`../tools/openkore/Send/kRO/RagexeRE_2021_11_03.pm`](../tools/openkore/Send/kRO/RagexeRE_2021_11_03.pm) → `src/Network/Send/kRO/RagexeRE_2021_11_03.pm`
3. Copy [`../tools/openkore/recvpackets_rore.txt`](../tools/openkore/recvpackets_rore.txt) → `tables/kRO/recvpackets_rore.txt`
4. Copy [`../tools/openkore/charfix.pl`](../tools/openkore/charfix.pl) → `plugins/charfix/charfix.pl` (enable `charfix` **only** in `profiles/rore-rewrite/sys.txt` — never in global `control/sys.txt`, and exclude `profiles` when launching with `--control`)
5. Add `[RoRe Classic Rewrite]` to `tables/servers.txt` pointing to `127.0.0.1:6910`.
6. Generate a valid HWID JSON (`python tools/python/gen_synthetic_hwid.py --out rore-hwid.json`) — see [`02-attestation-and-hwid.md`](02-attestation-and-hwid.md) §4.
7. Start `rore_proxy3.py` from the runtime subset (§2.1) first, then start OpenKore (`XKore 0`).
8. **Empty account:** load the `autocreate` plugin and set `autocreate 1`; **stand-still:** set `charfix_roam 0` and `charfix_chase 0` and start with `--ai=manual`.

---

## 3. OpenKore Module Changes

### 3.1 `src/Network/Receive/kRO/RagexeRE_2021_11_03.pm`
Key changes over stock kRO `2021-11-03`:
- **Pin 2021 packet LUT IDs:** `account_server_info => '0AC4'`, `map_loaded => '02EB'`, `received_character_ID_and_Map => '0AC5'`.
- **Register RoRe / shield packets** (prevents `Unknown switch` stream desync):
  - `0AF5` (8 B), `07EF` (8 B), `0A80` (6 B), **`0B04` (190 B — guessing 90 B desyncs the whole stream!)**, `0B6E` (14 B cash shop).
  - `0C50`, `0C54`, `0C58`, `0C59`, `0C5A`, `0C65`, `0BF6` → no-op `rore_custom_0c5x` (variable `-1`).
  - `0C5B` / `0C5C` are **consumed by the relay** (answered / applied) and never reach OpenKore, so the shipped `Receive` module and `recvpackets_rore.txt` do **not** register them. If you change the relay to forward them, add `0C5B -1` / `0C5C -1` and the no-op handler, otherwise OpenKore prints `Unknown switch: 0C5C` and can desync.
  - `0C57` → `rore_server_notice` (unpacks `u16 code` + ASCII text and logs warning so operators immediately see `code 4/9/13/15/16/17`).
- **Fix 2021 "entry 11" actor layouts (`09FF` `actor_exists` & `09FD` `actor_moved`):**
  - RoRe encodes `weapon` and `shield` as **4-byte (`V2`)** instead of stock 2-byte shorts; without this override, coordinates and actor names decode as garbage.
- **Safe `0x083E` (`login_error`) handling:**
  - Disconnects cleanly and waits **300 seconds** before retrying instead of popping up a blocking prompt or hammering the login server (burst logins trigger IP/ASN blocks).

### 3.2 `src/Network/Send/kRO/RagexeRE_2021_11_03.pm`
- Pins `0436` to 23 bytes (`a4 a4 a4 V2 C`), `0AF5` (8 B), `0825` (8 B), `0B6D` (6 B), `0118` (2 B).

### 3.3 `plugins/charfix/charfix.pl` (Essential Runtime Fixes)
RoRe has 5 server behaviors that break stock OpenKore if `charfix.pl` is not loaded:
1. **Pre-create `$char` (`Actor::You`) on connect:** `0x0091` (`ZC_NPCACK_MAPMOVE`) can arrive before own-character info; without `$char`, inventory/status/spawn handlers die.
2. **Re-send `CZ_NOTIFY_ACTORINIT` (`0x007D`) 5× every 2 s after `in_game`:** A single early `0x007D` often lands too soon and leaves the map empty (no monsters/players streamed).
3. **Relax watchdogs (`play` & `maplogin` = `86400`):** RoRe is idle-quiet (no `0x007F` sync). Never set `0` (`Utils::timeOut()` treats `0` as expired).
4. **Send `CZ_TICK` (`0x0360`, 6 B) every 10 s in `mainLoop_pre`:** RoRe is idle-quiet (no `0x007F` sync) and a session with no client traffic is eventually closed. Putting the timer in `mainLoop_pre` (not `AI_pre`) keeps the tick running even when AI is paused/manual.
5. **Send `CZ_PING` (`0x0B1C`, 2 B) every 25 s:** matches the real client's cadence (~25–35 s). The server has no reply for it — `0x0B1D` is the server's own keepalive — so it is harmless liveness, **not** what prevents `0x0C57 code 20`.

> **Stand-still:** `charfix_roam 0` + `charfix_chase 0` + `--ai=manual` stops movement/attacks while the `0x0360` tick still keeps the map socket open.

---

## 4. `tables/kRO/recvpackets_rore.txt` Overrides

Base: `tables/kRO/Ragexe_2021_11_03/recvpackets.txt` (1,584 entries) + **14 added + 3 replaced** → **1,598 total entries**:

| Packet ID | Stock 2021-11-03 | RoRe Override | Purpose |
|---|---:|---:|---|
| `0A0D` | — | `-1` | Variable custom |
| `0AF5` | `3` | `8` | `ROPLAY_IDENTIFY` |
| `0AF6` | `88` | `4` | `ROPLAY_ACK` |
| `0AF9` | `6` | `8` | `ROPLAY_MOB_HP_WATCH` |
| `0BB5` | — | `10` | Custom fixed |
| `0BF6` | — | `-1` | Variable custom |
| `0C50` / `0C54` / `0C57` / `0C58` / `0C59` / `0C5A` / `0C65` | — | `-1` | `rog_shield` `0x0C5x` control family (`u16` length at `+2`) |
| `0C67` | — | `105` | Currency list (`Zeny`/`CP`/`CC`) |
| `0C71` | — | `-1` | `STORAGE_TAB_COUNTS` (variable) |
| `0C73` | — | `5` | `ACK_STORAGE` |
| `524F` | — | `6` | Custom fixed |

> `0C5B` (LiveProof) and `0C5C` (renderer flags) are intentionally **not** in the shipped table: the relay answers/applies and drops them before OpenKore. Add `0C5B -1` / `0C5C -1` only if you change the relay to forward them (§3.1).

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

# 5) Relay-side smoke test: LiveProof VM + RSLP + HTTP body + identity + PE memory
python test_client_side.py
# Expected: ALL OFFLINE CHECKS PASS
```

Full-capture regression (research workspace, not shipped in the wiki because the scripts embed the
capture's session keys): `validate_fixed.py` → **transcript match 15/15**; `verify_rsmc.py` →
**22/22** fields/digest/MAC, `flags=0x07`, `elapsed=0`. See [`03` §7.9](03-control-plane-0c5x.md#79-offline-re-validation-after-the-alu-fix-2026-12-02).

### 6.2 Starting Relay + OpenKore (No Viewer)
```powershell
# 1) Start 3-port proxy (6910 login / 6911 char / 6912 map)
python rore_proxy3.py `
  --login-upstream 35.186.213.204:22093 `
  --game-dir "C:\path\to\RoRe_v6" `
  --recvpackets "C:\path\to\openkore\tables\kRO\recvpackets_rore.txt" `
  --hwid <16-hex> --parts <p-string> --s-byte 80
# --game-dir is required for LiveProof: the VM reads BOTH RoRe_Client.exe (kind=0)
# and rog_shield.dll (kind=1). Add --no-liveproof to stop answering 0x0C5B.
# Optional: --http-port 28313 (default) or --no-http-config.

# 2) Start OpenKore once port 6910 is listening (see guides/openkore/01-multi-server-profiles.md)
cd C:\path\to\openkore
.\start.exe `
  --control="profiles\rore-rewrite;control" `
  --sys=profiles\rore-rewrite\sys.txt `
  --logs=profiles\rore-rewrite\logs `
  --ai=manual
```
*(Follow [`guides/openkore/01-multi-server-profiles.md`](../../../guides/openkore/01-multi-server-profiles.md) for shared multi-server installs: keep `charfix` only in `profiles/rore-rewrite/sys.txt` and avoid mutating shared `RagexeRE_2021_11_03.pm` without `$masterServer->{serverType}` guards.)*

> **Shortcut:** [`../tools/python/start-rore.ps1`](../tools/python/start-rore.ps1) starts the relay, waits for `:6910`, then launches OpenKore with the `rore-rewrite` profile (Mode A/B comes from its `config.txt`). Pass `-GameDir`, `-Hwid`, `-Parts`, and (because the wiki does not ship an OpenKore tree) `-KoreRoot <path-to-openkore>`. It stores no credentials or HWID, and its logs go to `%TEMP%\rore-smoke\relay-logs`.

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
- **2026-12-02:** the real client answers every `0x0C5B` (`RSLP status=0`) and its MAC uses `K2` ([`03` §5.4](03-control-plane-0c5x.md#54-rslp-answer-116-b)). The relay now builds the same body; with the corrected VM operand order the transcript matches **15/15** offline ([`03` §7.9](03-control-plane-0c5x.md#79-offline-re-validation-after-the-alu-fix-2026-12-02)). Before the fix, only 3/15 matched.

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
| `0x0C57 code 13` (`no renderer present`) | `RSMC` `flags` was `0`; the relay now defaults to **`0x07`** and applies the server's `0x0C5C` value when it arrives. Do not force `0x0E`; `0x0C5C` must not be answered, only applied |
| `0x0B1C` sent but no `0x0B1D` reply | **Expected.** `0x0B1C` is client liveness; rAthena has no parse handler and never answers it. `0x0B1D` is the server's own 30 s write-idle keepalive and is not paired with the client's ping ([`03` §7.8](03-control-plane-0c5x.md)). Do not treat 0 pongs as a fault |
| `0x0C5C` received | It is a **setter**, not a challenge. The relay parses `dword[+4] & 7`, calls `set_render_flags()`, and drops it. Never send a reply; applying it matters for the next `0x0C5A`/`0x0C5B` |
| Map loads, but no players/monsters appear | `0x007D` (`CZ_NOTIFY_ACTORINIT`) landed too early — ensure `charfix.pl` is loaded |
| Map drops after ~80 s – 6 min while idle/paused | Missing `0x0360` tick every 10 s — ensure `charfix.pl` `mainLoop_pre` hook is active |
| `Unknown switch` / garbled actor names or coords | Check `recvpackets_rore.txt` overrides (`0B04` 190 B, `0C5x -1`, `0C67 105`) and `09FF`/`09FD` entry-11 layouts in `RagexeRE_2021_11_03.pm`. `Unknown switch: 0C67` is the RoRe currency list (`Zeny`/`CP`/`CC`): the relay now drops it (`0x0C50..0x0C65` + `0x0C67`); if you use another transport, register `0C67 105` |
| `0x0C5B` LiveProof received live | Observed 2026-12-01 (187 B) and 2026-12-02 (178/221 B). The relay answers it by default (`--no-liveproof` disables) and now builds the correct `K2`/`RS-LP-2` body with a **15/15** offline transcript — **but live safety is unproven**: 3 runs were disconnected with `0x0C57 code 20` after ~4 m 40 s ([`03` §7.8](03-control-plane-0c5x.md)). If that happens, turn answering off first and investigate before retrying. |

---

## 8. Detection Surface & Risk Model (XKore 0)

> **Status:** `INFERRED` from the Patch 86 binary analysis and the two live sessions. Only the server-side
> policy is unverified; everything below about *what cannot run* follows from the architecture.

### 8.1 What disappears when the official client is not running

Every client-side anti-cheat in `rog_shield.dll` executes **inside `RoRe_Client.exe`**. With XKore 0 there
is no client process, so none of it runs:

| Client-side check | Why it cannot fire |
|---|---|
| BotWatch W1–W15 (module census, hook map, input-vs-action, window messages, RDP/screen viewers) | no game process to inspect |
| `PROCESS_VM_READ` / handle-holder / thread audit, `ParentKill` | nothing opens a handle to the game |
| Global `WH_KEYBOARD_LL` / `WH_MOUSE_LL` hooks, key blocking | never installed |
| DLL/module scan, `DllSelfHash`, proxy-DLL rejection (`d3d9.dll`/`dinput.dll`) | the DLL is never loaded |
| Loopback / XKore detection (`GetExtendedTcpTable`, port 6901) | it scans from *inside* the client; there is no client |
| `RSMC` live-process digests, frame counter, `EnumWindows` renderer flags | nothing to measure |
| Discord forensics / `evidence.txt` uploads | no telemetry process |

### 8.2 What still sees you (server side)

| Server check | Relay status | Residual risk |
|---|---|---|
| 48 B `RSHS2` + `AttestKey` proof + `\|q=` + HWID recompute | works (`rore_proxy3.py`) | needs the current `rog_shield.dll` + `RoRe_Client.exe` on disk for `B`/digests |
| `0x0C54` heartbeat → `RSHB` | works | timing must stay under the server window |
| `0x0C58` unitpos → `RSUP` | works with `status=2` | **always** `status=2`; a server-side heuristic could flag it |
| `0x0C5A` memcheck → `RSMC` | works from file images, **22/22** offline | relay reports the live DLL's rebased base (`0x68B30000`), the EXE base (`0x400000`) and `flags=0x07`; `0x0C5C` overrides the flags when the server sends it |
| `0x0C5B` liveproof → `RSLP` | MAC known; body **15/15** offline | the relay reproduces `status`/`steps`/transcript for the 31.5 min capture; programs that dereference the runtime heap pointer `0x15D4728` still need live state. Three relay runs that answered were kicked at ~4 m 40 s (cause open) — `03` §7.6 / §7.8 |
| `0x0B1C` ping / `0x0B1D` keepalive | ping optional; **no reply exists** | `0x0B1D` is the server's 30 s write-idle keepalive; rAthena never answers `0x0B1C`. 0 pongs is not a failure |
| Behaviour / cadence | — | no movement, fixed 10 s ticks, identical answers: a server-side statistical check is the least-understood surface |
| Account / identity | — | HWID is bound on first login; running the relay while the real client is online on the same HWID kicks the live session |

### 8.3 Practical risk notes

- **No client-side detection is a real advantage, but it is not invisibility.** The server still validates
  attestation, heartbeat, unitpos and memcheck; the only way to learn the rest is a live test.
- **RSLP is now byte-correct for the captured session** (15/15 transcript, 22/22 MemCheck), but whether
  the server accepts a relay's answer is still **policy, not protocol** — the binary cannot answer that.
- **Do not expect a pong** for `0x0B1C`. The only keepalive on the wire is the server's `0x0B1D`
  (`clif_ping`), and it is not a reply to the client's ping.
- **Never run relay and official client simultaneously on the same account/HWID** (documented kick).
- **Identity consistency**: one synthetic HWID per account, no reuse across accounts, avoid login bursts
  (the receiver waits 300 s on `0x083E`).
- **Rules/ToS**: anti-cheat evasion can violate the server's rules regardless of technical feasibility;
  treat that as a separate, non-technical risk.
- **The evidence logs must not contain credentials.** `rore_proxy3.py` redacts the login/account frames before writing `frames*.log` — `0x0064`/`0x0065`/`0x0ACF`/`0x0436` (C2S) and `0x0AC4`/`0x0AC5`/`0x006B` (S2C) are stored as their 2-byte opcode only, and the `map identity` line no longer prints AID/GID. Keep OpenKore `config.txt` out of the repo and delete `%TEMP%\rore-smoke` after a test; if a config or full-frame log was ever shared, rotate the account password.
- **Instrument everything**: keep `rog_shield.log`-style logs and the `0x0C57` notice decoder so a kick
  names the exact check that failed (code 4/9/11/13/15/16/17).
