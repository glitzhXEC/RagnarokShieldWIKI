# OpenKore Package - Eternal-Origin (`eternal-origin`)

> Ready-to-copy OpenKore plugin + table for the live-tested Eternal-Origin
> flow (`PROVEN (Live)`, 2026-11-27). No DLL, no viewer, no credentials.

---

## Contents

| Path | Purpose |
|---|---|
| `eoPlayGuard/eoPlayGuard.pl` | in-band `0x5564 -> 0x5567 + 0x5560`, `0x0283` -> `0x5561 + 0x5568`, `0x0BF6` length, `%rpackets` |
| `eoPlayGuard/config.txt` | identity, `grf_a`, HWID/block1 paths, fake `profile_*`, OOB endpoints |
| `eoPlayGuard/oob.py` | monitor WS + Assist `/userconfig/load` helper |
| `eoPlayGuard/lib/Digest/SHA.pm` | pure-Perl SHA-256 (OpenKore has no `Digest::SHA`) |
| `eoPlayGuard/block1.txt` | precomputed `SHA256(PlayGuard.dll)` |
| `eoPlayGuard/servers-entry.txt` | `tables/servers.txt` block |
| `recvpackets_eo.txt` | kRO 2021-11-03 base + `0BF6 -1` |
| `install.ps1` | copy/install helper |

Private, never committed: `hwid.txt` (real or synthetic). Generate it with
`../python/make_spoof_hwid.py` or `../python/eo_hwid.py`.

---

## Install (manual)

1. Copy `eoPlayGuard/` to `<openkore>/plugins/eoPlayGuard/`.
2. Copy `recvpackets_eo.txt` to `<openkore>/tables/kRO/recvpackets_eo.txt`.
3. Append `eoPlayGuard/servers-entry.txt` to `<openkore>/tables/servers.txt`.
4. Create `<openkore>/profiles/eternal-origin/sys.txt` with `loadPlugins 2` and `loadPlugins_list macro,breakTime,raiseStat,raiseSkill,map,reconnect,eventMacro,item_weight_recorder,xconf,OTP,LatamChecksum,AdventureAgency,LATAMTranslate,eoPlayGuard` (**exclude `profiles`** when launching with `--control`).
5. Create `<openkore>/profiles/eternal-origin/config.txt` with `debugPacket_exclude 0BF6` (and `master Eternal Origin (20250716)`, `server 0`, `XKore 0`).
6. Create `<openkore>/plugins/eoPlayGuard/hwid.txt`:
   ```powershell
   python tools\python\make_spoof_hwid.py --write hwid.txt `
     --sync-openkore <openkore>\plugins\eoPlayGuard\hwid.txt
   ```
   Or use the real machine value:
   ```powershell
   python tools\python\eo_hwid.py --write <openkore>\plugins\eoPlayGuard\hwid.txt
   ```
7. `block1.txt` is included. Regenerate after a `PlayGuard.dll` patch:
   ```powershell
   python tools\python\make_block1.py --dll <Eternal-Origin>\PlayGuard.dll `
     --write <openkore>\plugins\eoPlayGuard\block1.txt
   ```
8. Ensure Python 3 is in PATH (or set `oob_python` to the full path).

Or run (pass `-Profile eternal-origin` for multi-server `profiles/` layout; omit `-Profile` for a single-server checkout):

```powershell
powershell -File servers\eternal-origin\tools\openkore\install.ps1 `
  -OpenKore C:\path\to\openkore `
  -Dll C:\path\to\Eternal-Origin\PlayGuard.dll `
  -Profile eternal-origin `
  -SpoofHwid
```

---

## Live-tested server entry

The live run used `serverEncoding Western` (text was garbled); this package
recommends `Thai` for Thai system text. ASCII account/character names are
unaffected.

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

If `recvpackets_eo.txt` is not used, the equivalent live-tested fix is to
append `0BF6 -1` to both `tables/recvpackets.txt` and
`tables/kRO/Ragexe_2021_11_03/recvpackets.txt`.

---

## Verify

1. Console: `[eoPlayGuard] ready (identity=64 grf_a=64 hwid=64 block1=64)`.
2. Login -> char -> map; `You are now in the game`.
3. `plugins/eoPlayGuard/packets.log` contains:
   ```
   S 0064 55
   R 5564 16
   S 5567 138
   S 5560 209
   ...
   S 0436 23
   R 0283 34
   S 5561 144
   S 5568 196
   R 02EB 13
   S 007D 2
   ```
4. `plugins/eoPlayGuard/oob.log` exists after the monitor/assist helper
   starts.

---

## Sanitization

No account credentials, passwords, real HWID, or private capture files are
in this package. `hwid.txt` is generated locally and must not be committed.
