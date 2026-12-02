# Curated Real Tools - Eternal-Origin (`eternal-origin`)

> Clean, real tools verified against live `Eternal-Origin` (local Patch 25 /
> remote **Patch 26**) and the live OpenKore run (2026-11-27). No credentials,
> no real HWID values stored in the wiki, no compiled binaries.

---

## `python/`

| Script | Purpose | Example Command |
|---|---|---|
| [`python/grf_table.py`](python/grf_table.py) | Parses GRF v2 file tables (all GRFs) and extracts plain zlib entries (`ro-patch.grf`, `ro-main.grf`; `data.grf` / `ro-style.grf` contents are PRGA-encrypted) | `python python\grf_table.py --grf <CLIENT_DIR>\ro-patch.grf --find bind_ip` *(or set `EO_GAME_DIR`)* |
| [`python/grf_ks_extract.py`](python/grf_ks_extract.py) | Known-plaintext PRGA keystream extraction (`dec % 256 == 79`) for `data.grf` case study | `python python\grf_ks_extract.py --help` |
| [`python/eo_grfhash.py`](python/eo_grfhash.py) | Computes the `0x5564 -> 0x5567` 138-byte GRF hash reply (`XXH3-128` + SHA-256 + HMAC-SHA256, live selftest) | `python python\eo_grfhash.py --selftest` |
| [`python/eo_hwid.py`](python/eo_hwid.py) | Real HWID (**64 uppercase hex `^[0-9A-F]{64}$`**) from volume/MAC/MachineGuid/NOSMBIOS/CPUID; `--write` for `hwid.txt`; `--selftest` for the mock vector | `python python\eo_hwid.py --write <openkore>\plugins\eoPlayGuard\hwid.txt` |
| [`python/make_spoof_hwid.py`](python/make_spoof_hwid.py) | Generates a synthetic **64 uppercase hex (`^[0-9A-F]{64}$`)** HWID and optionally syncs OpenKore (never hand-write lowercase placeholders) | `python python\make_spoof_hwid.py --write spoof_hwid.txt --sync-openkore <openkore>\plugins\eoPlayGuard\hwid.txt` |
| [`python/make_block1.py`](python/make_block1.py) | Writes precomputed `block1 = SHA256(PlayGuard.dll).upper()` | `python python\make_block1.py --dll <Eternal-Origin>\PlayGuard.dll --write <openkore>\plugins\eoPlayGuard\block1.txt` |
| [`python/compare_packets.py`](python/compare_packets.py) | Compares `plugins/eoPlayGuard/packets.log` with the official login/char/map sequence | `python python\compare_packets.py <openkore>\plugins\eoPlayGuard\packets.log` |

`eo_hwid.py` does not store machine values; it reads the local APIs at run
time. `make_spoof_hwid.py` output is a synthetic value, safe to keep out of
git.

---

## `openkore/`

| Path | Purpose |
|---|---|
| [`openkore/eoPlayGuard/`](openkore/eoPlayGuard/) | Live-tested plugin: `0x5564 -> 0x5567 + 0x5560`, `0x0283` phase swap, initial `0x5561`/`0x5568` + periodic `0x5561` every 12-18 s, `0x0BF6`, OOB helper ([plugin README](openkore/eoPlayGuard/README.md)) |
| [`openkore/recvpackets_eo.txt`](openkore/recvpackets_eo.txt) | kRO 2021-11-03 base + `0BF6 -1` (`0x0283` stays 6; plugin swaps to 34 on map) |
| [`openkore/install.ps1`](openkore/install.ps1) | Copies the plugin/table, adds the server entry, `loadPlugins_list`, `debugPacket_exclude 0BF6`, and optionally `block1.txt`/HWID |
| [`openkore/README.md`](openkore/README.md) | Install steps, server/config blocks, verification |

The plugin folder includes:

- `eoPlayGuard.pl` (in-band frames, fake profile, OOB launch via `Utils::launchApp`)
- `config.txt` (identity, `grf_a`, fake `profile_*`, OOB endpoints)
- `oob.py` (monitor WS + Assist `/userconfig/load` + fake `screencap` as an
  AES-256-GCM `moniter.enc`; stdlib only)
- `lib/Digest/SHA.pm` (pure-Perl SHA; OpenKore lacks `Digest::SHA`)
- `block1.txt` (generated locally from `PlayGuard.dll`; ignored by git, not shipped)
- `servers-entry.txt`

Private files (`hwid.txt`, `hwid_real.txt`, `packets.log`, `oob.log`) are not
copied into the wiki.

---

## `powershell/`

| Script | Purpose | Example |
|---|---|---|
| [`powershell/capture_oob.ps1`](powershell/capture_oob.ps1) | PktMon capture for a fixed post-map window (OOB monitor/assist/Hwban) | `powershell -File powershell\capture_oob.ps1 -Seconds 120` |

---

## Verification

```powershell
# 1) real HWID (or use make_spoof_hwid.py for a synthetic one)
python python\eo_hwid.py --selftest
python python\eo_hwid.py --write <openkore>\plugins\eoPlayGuard\hwid.txt

# 2) precomputed block1 after a PlayGuard.dll patch
python python\make_block1.py --dll <Eternal-Origin>\PlayGuard.dll `
  --write <openkore>\plugins\eoPlayGuard\block1.txt

# 3) compare the live packet trace with the official sequence
python python\compare_packets.py <openkore>\plugins\eoPlayGuard\packets.log

# 4) optional post-map OOB capture
powershell -File powershell\capture_oob.ps1 -Seconds 120
```

Live pass criteria and troubleshooting: [`../playguard/02-openkore-integration.md`](../playguard/02-openkore-integration.md).
