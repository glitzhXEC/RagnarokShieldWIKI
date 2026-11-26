# eoPlayGuard - Eternal Origin (20250716) frames

Experimental OpenKore plugin for the Eternal Origin / PlayGuard handshake.

Requirements:

- no external Perl modules: `Digest/SHA.pm` (pure Perl) is bundled under
  `plugins/eoPlayGuard/lib/`;
- `block1.txt` holds the precomputed `SHA256(PlayGuard.dll)` (regenerate if
  the client patches the DLL; the fallback hashes the DLL with pure Perl and
  is slow);
- Python 3 in PATH for the OOB helper (`oob.py`).

It sends:

| frame | when | built from |
|---|---|---|
| `0x5567` (138 B) | after server `0x5564` | A = config `grf_a`, B = SHA256(HMAC-SHA256(identity, decimal(C)+A)), C from `0x5564` |
| `0x5560` (209 B) | right after `0x5567` | HWID, R, A'/B' from `0x5564`, block1 = SHA256(PlayGuard.dll), block2 |
| `0x5561` (144 B) | after server `0x0283` | A/B from the `0x5562`, proof = SHA256(session_key + %08X(tick) + "SYNC") |
| `0x5568` (196 B) | right after `0x5561` | A/S/tick/HWID + **fake** 52-byte hardware profile (`profile_*`) + SHA256(session_key + %08X(tick) + "SPEC") |

It also registers the custom frame lengths in `%rpackets` so the tokenizer
does not desync.

## Setup

1. Put this folder under `plugins/eoPlayGuard/`.
2. Create `plugins/eoPlayGuard/hwid.txt` with a 64-char HWID.
   - For a synthetic value:
     `python tools\make_spoof_hwid.py --write spoof\spoof_hwid.txt --sync-openkore plugins\eoPlayGuard\hwid.txt`
   - For the real value: `python tools\eo_hwid.py --write plugins\eoPlayGuard\hwid.txt`
3. Edit `config.txt`:
   - `grf_a` must match the current client files (run
     `python tools\eo_grfhash.py` from the Eternal-Origin case and copy A).
   - `playguard_dll` must point at the shipped `PlayGuard.dll`.
   - `profile_*` is the fake hardware sent in `0x5568`; the real machine
     values are never used. Set the CPU name, RAM MB, logical CPU count,
     free disk MB, disk type and drive letter.
4. Add the server entry from `plugins/eoPlayGuard/servers-entry.txt`
   to `tables/servers.txt`.

`5568.bin` is no longer needed: `0x5568` is built from scratch.

## OOB helper (monitor + assist)

After login the plugin starts `oob.py` twice (needs Python in PATH):

- after the char connection: `POST /userconfig/load` with `AID` and
  `WorldName` (account/server data, not machine data).
- after map accept `0x02EB`: monitor WebSocket
  `GET /ws?user=<account>` to `168.222.60.37:8080`; keeps it open, answers
  pings, logs text commands to `plugins/eoPlayGuard/oob.log`.
- `hwban_enabled = 1` only opens the Hwban WS handshake (no message format yet).

Config: `oob_enabled`, `oob_python`, `oob_script`, `oob_log`,
`monitor_host/port`, `assist_host/port`, `world_name`, `hwban_*`.
It does not fake screenshots.

Packet trace: `packets.log` (op + length only) and
`python tools\compare_packets.py <packets.log>` compare it with the official
sequence.

## Status / caveats

- Login path (`0x5567` + `0x5560`) is fully implemented from the reverse
  engineering; it was verified against a live capture.
- `hwid.txt` can be the real or a synthetic 64-char HWID. The formula is
  solved: `SHA256_upper(VOL8|MACS|GUID|NOSMBIOS|CPUVENDOR+%08x)` where
  `MACS` is the best-scoring adapter; `tools/eo_hwid.py --write` regenerates
  the real one, `tools/make_spoof_hwid.py` generates a synthetic one. The
  value is used in `0x5560`, `0x5561` and `0x5568`.
- `0x5561` proof is verified offline against the live capture
  (`Eternal-Origin/tools/check_5561.py`), but the map `session_id` value is
  not fully understood; `session_id_source` lets you try `account`, `char`
  or a literal.
- `0x5568` is built entirely in the plugin from `profile_*`: RAM MB, logical
  CPU count, free disk MB, CPU brand (normalized), disk type and drive
  letter. No captured/realtime machine value is used. Block2 is verified
  byte-exact: `SHA256(session_key + %08X(tick) + "SPEC")`.
- `session_id` for `0x5561`/`0x5568` is client-generated; the default
  `session_id_source = random` uses one value for both frames.
- `master_version 7`, `version 2147483651` and `charBlockSize 175` were
  checked against the official client capture.
- `0x0283` is 6 bytes (`account_id`) on the login/char servers but 34 bytes
  on the map server. The plugin swaps the length per connection
  (`Network::serverConnect/master|char` -> stock 6,
  `.../mapserver` -> 34); do not pin it globally or login will desync.
- Add `eoPlayGuard` to `loadPlugins_list` in `control/sys.txt` (stock config
  uses `loadPlugins 2`, so a plugin that is not listed never loads).
- `hwid.txt` may be the real HWID or a synthetic one. If the official client
  uses the `Eternal-Origin/spoof/d3d9.dll` proxy, sync OpenKore to the same
  value:
  `python tools\make_spoof_hwid.py --write spoof\spoof_hwid.txt --sync-openkore <this hwid.txt>`.
  The first sync backs up the real value to `hwid_real.txt`.
- OpenKore's newest server type is 2021-11-03; the 2025 char/map packet
  layouts may need a new ServerType. Start with the entry in
  `servers-entry.txt`, then check the console for packet parser warnings.
- This is a private-server research tool. Connecting may violate the
  server's rules; use at your own risk.
