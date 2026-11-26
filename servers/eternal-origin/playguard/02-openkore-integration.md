# 02 - OpenKore Integration & Troubleshooting (No DLL, No Viewer)

> **Status:** `PROVEN (Live)` - OpenKore completed Login -> Char -> Map on
> 2026-11-27 with a synthetic HWID and the fake `0x5568` hardware profile.
> **Scope:** Direct OpenKore (`XKore 0`) + the `eoPlayGuard` plugin + the
> monitor/assist helper. Viewer/roBrowser/rOBrowser relays are excluded.
> **Ready-to-Copy Files:** [`../tools/openkore/`](../tools/openkore/)
> (`eoPlayGuard/`, `recvpackets_eo.txt`, `install.ps1`) and
> [`../tools/python/`](../tools/python/) (`eo_hwid.py`, `make_spoof_hwid.py`,
> `make_block1.py`, `compare_packets.py`).

---

## 1. Architecture (Why No DLL)

Eternal-Origin's PlayGuard work is **in-band** on the normal RO TCP sockets
(login `6900`, char `6121`, map `5121`). OpenKore can speak plaintext RO
packets directly; the `eoPlayGuard` plugin adds the `0x556x` frames at the
right points.

```text
OpenKore (XKore 0, serverType kRO_RagexeRE_2021_11_03)
  |
  |-- login 168.222.60.40:6900
  |     0x0064 + 0x5567 + 0x5560
  |
  |-- char  168.222.60.40:6121
  |     0x0065 + 0x09A1 x3 + 0x0066
  |
  |-- map   168.222.60.40:5121
  |     0x0436 + 0x5561 + 0x5568 + 0x007D
  |
  +-- OOB helper (oob.py)
        POST /userconfig/load  -> 168.222.60.40:3000
        WS /ws?user=<account>  -> 168.222.60.37:8080
```

There is no RO game-packet encryption, so no relay/proxy is required. The
optional `d3d9.dll` proxy in the research case is only for the **official
client**, not for OpenKore.

---

## 2. Minimal Diff Checklist (Clean OpenKore Checkout)

1. Copy [`eoPlayGuard/`](../tools/openkore/eoPlayGuard/) to
   `<openkore>/plugins/eoPlayGuard/`.
2. Copy [`recvpackets_eo.txt`](../tools/openkore/recvpackets_eo.txt) to
   `<openkore>/tables/kRO/recvpackets_eo.txt`.
3. Append [`servers-entry.txt`](../tools/openkore/eoPlayGuard/servers-entry.txt)
   to `<openkore>/tables/servers.txt`.
4. Add `eoPlayGuard` to `loadPlugins_list` in `<openkore>/control/sys.txt`
   (stock config is `loadPlugins 2`, so an unlisted plugin never loads).
5. Add `debugPacket_exclude 0BF6` to `<openkore>/control/config.txt`
   (suppresses the known no-handler warning).
6. Create `<openkore>/plugins/eoPlayGuard/hwid.txt` - a 64-char HWID:
   - synthetic: `python tools/python/make_spoof_hwid.py --write hwid.txt
     --sync-openkore <openkore>/plugins/eoPlayGuard/hwid.txt`
   - real machine: `python tools/python/eo_hwid.py --write
     <openkore>/plugins/eoPlayGuard/hwid.txt`
7. Keep `block1.txt` from the package. Regenerate after a
   `PlayGuard.dll` patch:
   `python tools/python/make_block1.py --dll <Eternal-Origin>/PlayGuard.dll
   --write <openkore>/plugins/eoPlayGuard/block1.txt`.
8. Ensure Python 3 is in PATH for `oob.py`, or set `oob_python` to a full path.

Or run the installer:

```powershell
powershell -File servers\eternal-origin\tools\openkore\install.ps1 `
  -OpenKore C:\path\to\openkore `
  -Dll C:\path\to\Eternal-Origin\PlayGuard.dll
```

---

## 3. Server Entry & Config

### `tables/servers.txt`

```ini
[Eternal Origin (20250716)]
ip 168.222.60.40
port 6900
master_version 7
version 2147483651
serverType kRO_RagexeRE_2021_11_03
addTableFolders kRO/Ragexe_2021_11_03;kRO
recvpackets recvpackets_eo.txt
serverEncoding Thai
charBlockSize 175
```

- `master_version 7` is the last byte of the official `0x0064`; `55` is
  wrong for this server.
- `version 2147483651` (`0x80000003`) matches the official `0x0064`.
- `charBlockSize 175` matches `0x006B` (`4 + 3 + 20 + 175`).
- Live run used `serverEncoding Western`; Thai system text was garbled. Use
  `Thai` first; fall back to `Korean` if the text is CP949.
- If `recvpackets_eo.txt` is not used, the live-tested equivalent is to
  append `0BF6 -1` to `tables/recvpackets.txt` and
  `tables/kRO/Ragexe_2021_11_03/recvpackets.txt`.

### `control/config.txt`

```ini
master Eternal Origin (20250716)
server 0
char 0
XKore 0
debugPacket_exclude 0BF6
```

Credentials and the HWID stay local; do not commit `config.txt` or
`hwid.txt`.

---

## 4. Plugin Internals (`eoPlayGuard.pl`)

### 4.1 Login: `0x5564 -> 0x5567 + 0x5560`

- `0x5564` (16 B) carries `A`, `B`, `C`.
- Reply `0x5567` (138 B):
  `A[64] | 00 | B[64] | 00 | u32 C`, with
  `B = SHA256(HMAC-SHA256(identity, decimal(C) + A_hex))` (lowercase).
- Then `0x5560` (209 B):
  `HWID[64] | u32 R | u32 A | u32 B | block1[64] | block2[64] | u8 flag`.
  - `block1 = SHA256(PlayGuard.dll).upper()`
  - `block2 = SHA256(HWID + "%08X"(R) + "%08X"(A) + "%08X"(B) +
    block1 + "P0T2" + identity).upper()`
- All formulas are verified against the live capture (see
  [`01-playguard-and-hwban.md`](01-playguard-and-hwban.md) section 4).

### 4.2 Map: `0x0283 -> 0x5561 + 0x5568`

- `0x0283` is **6 bytes on login/char** (`account_id`) but **34 bytes on
  map**. The plugin swaps `%rpackets{'0283'}` per connection:
  `Network::serverConnect/master|char` -> 6,
  `Network::serverConnect/mapserver` -> 34.
- The embedded `0x5562` is at frame `+0x12`; `A` at `+0x16`, `B` at `+0x1A`.
- `session_key = SHA256(HWID + "%08X"(A) + "%08X"(B) + "PLAYSYNC" +
  identity).upper()`.
- `0x5561` (144 B):
  `A | S | HWID[64] | u32 tick | 64B proof`, with
  `proof = SHA256(session_key + "%08X"(tick) + "SYNC").upper()`.
  `S` is client-generated; the plugin defaults to `random` and uses the same
  value in both frames.
- `0x5568` (196 B):
  `A | S | tick | HWID[64] | fake_mid[52] | block2[64]`, with
  `block2 = SHA256(session_key + "%08X"(tick) + "SPEC").upper()`.

### 4.3 Fake `0x5568` Hardware Profile

The plugin never sends the real CPU/RAM/disk. `config.txt` controls:

```ini
profile_ram_mb = 16384
profile_cpus = 12
profile_free_mb = 512000
profile_cpu = AMD Ryzen 5 5600X
profile_disk = SATA
profile_drive = C
```

Packing (52 B):

```text
pack('V v v V', ram_mb, cpus, 0, free_mb)   # 12
. pack('a24', cpu_token)                    # 24 (parentheses removed, spaces -> _)
. "\0" x 8                                  # 8
. disk4                                     # 4
. drive . "\0" x 3                          # 4
```

The layout was verified byte-exact against the real capture before replacing
the values.

### 4.4 `0x0BF6` and the 2021 Table

`PACKETVER 20250716` sends `0x0BF6` with a u16 length at `+2` (observed 10 B;
kRO emote pack list, OpenKore issue #3915). The stock 2021 table has no
entry, so the tokenizer desyncs. The package adds:

```text
0BF6 -1
```

`recvpackets_eo.txt` already contains it; the plugin also sets
`$rpackets{'0BF6'} = {length => -1}` at `start3`. The harmless parser warning
is hidden by `debugPacket_exclude 0BF6`.

### 4.5 OOB Helper (`oob.py`)

- Started after the char connection (`/userconfig/load`) and after map accept
  `0x02EB` (monitor WS), matching the official local-port order.
- Assist: `POST http://168.222.60.40:3000/userconfig/load` multipart
  `AID` + `WorldName` (`Eternal Origin Era`). This is UI settings sync, not
  anti-cheat.
- Monitor: `GET /ws?user=<account>` to `168.222.60.37:8080`; keeps the
  socket open, answers pings, logs text frames (`screencap`, `flag`).
- Launch on Windows uses OpenKore's own
  `Utils::launchApp(1, @cmd)` (`Win32::Process`). Do **not** use
  `system("start ...")`: `start` is a `cmd.exe` builtin and fails silently.
- `screencap` is **logged but not answered**. `moniter.enc` is
  AES-256-GCM (32-byte secret); the key/nonce/tag are not solved. Do not send
  an unencrypted/zero-filled image.
- Hwban (`168.222.20.58:8080`) was not connected by the official client in
  the full login->map capture; `hwban_enabled` is off.

---

## 5. Live Verification (2026-11-27)

Expected console:

```text
[eoPlayGuard] ready (identity=64 grf_a=64 hwid=64 block1=64)
Connecting to Account Server...
... Account Info ...
Connecting to Character Server...
... Character List ...
Connecting to Map Server...
[eoPlayGuard] OOB helper started (monitor)
You are now in the game
Your Coordinates: 57, 113
```

`plugins/eoPlayGuard/packets.log` (op + length only):

```text
S 0064 55
R 5564 16
S 5567 138
S 5560 209
R 0AC4 224
S 0065 17
...
S 09A1 2   (x3)
S 0066 3
R 0AC5 156
S 0436 23
R 0283 34
S 5561 144
S 5568 196
R 02EB 13
S 007D 2
```

Pass criteria: map entry, coordinates shown, no `Packet Tokenizer: Unknown
switch`, and the map stream continues through `00B6`/`02C1`/`02D9`/`08CA`.
The official map stream is 2,388 B / 87 packets when `0BF6` is framed.

---

## 6. Troubleshooting

| Symptom | Root Cause & Fix |
|---|---|
| `Can't locate Digest/SHA.pm` | OpenKore has no `Digest::SHA`; the package bundles `lib/Digest/SHA.pm` and `use lib abs_path(dirname(__FILE__)) . '/lib'`. Do not rely on Strawberry's XS module. |
| `Unable to load the file recvpackets.txt` | Server entry lacks `addTableFolders`/`recvpackets`. Use `addTableFolders kRO/Ragexe_2021_11_03;kRO` and `recvpackets recvpackets_eo.txt` (or append `0BF6 -1` to the 2021 table). |
| `0x083E` -> "Password Error" | Credentials are wrong, or the account is HWID-bound to a different value. Test with the real HWID (`eo_hwid.py`) before assuming anti-cheat. |
| `Packet Tokenizer: Unknown switch: 0BF6` | Missing length. Add `0BF6 -1` to the table/plugin. |
| `Packet Parser: Unknown switch: 0BF6` | Framing is fixed; only the handler is missing. Add `debugPacket_exclude 0BF6` if the warning is unwanted. |
| `Packet Parser: Unknown switch: 5564` | `eoPlayGuard` is not loaded/registered. Check `loadPlugins_list` and that the plugin loaded without syntax errors. |
| Login works, map fails at `0x0436` | `0x0436` must be 23 B (`a4 a4 a4 V2 C`), and `0x0283` must be 34 B on map; check the plugin phase swap. |
| Map enters but no actors/monsters | OpenKore serverType is 2021; 2025 actor layouts may differ. Check `debugPacket_received` and the `0x0B20`/`0x08CA` stream. |
| `oob.log` missing | The helper was launched with `system("start ...")`. Use `Utils::launchApp` (already in the package), ensure Python is in PATH, and use absolute/valid script/log paths. |
| Garbled system text | `serverEncoding Western` vs server text. Try `Thai` (server) or `Korean` (client). ASCII names are unaffected. |
| `screencap` in `oob.log` but no image | AES-256-GCM key/nonce/tag unsolved. Do not send a fake ciphertext; capture a real `moniter.enc` request first. |

---

## 7. Open Questions

- `moniter.enc` key material, nonce/IV, GCM tag placement, and whether the
  server validates the image.
- Hwban message format (4x32-char HWID / `screenshot.enc`); not observed in
  the login->map capture.
- `0x5563` (244 B telemetry) and `0x5565` (8 B heartbeat) triggers.
- `serverEncoding` / 2025 map actor layouts.
- Skill list data for 2025 fourth-stage jobs (separate from PlayGuard).

---

## 8. Links

- Protocol/HWID/`0x556x` formulas:
  [`01-playguard-and-hwban.md`](01-playguard-and-hwban.md)
- GRF hash challenge: [`../grf/grf-case-study.md`](../grf/grf-case-study.md)
- Ready-to-copy tools: [`../tools/openkore/README.md`](../tools/openkore/README.md),
  [`../tools/python/`](../tools/python/)
