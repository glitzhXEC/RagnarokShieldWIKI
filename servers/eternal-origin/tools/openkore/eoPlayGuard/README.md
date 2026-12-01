# eoPlayGuard — Eternal-Origin (`PACKETVER 20250716`) OpenKore Plugin

> **Status:** `PROVEN (Binary + Live)` — live-tested Login → Char → Map with synthetic HWID + fake `profile_*`. See [`02-openkore-integration.md`](../../../playguard/02-openkore-integration.md) for the full integration guide.

Requirements:

- no external Perl modules: `Digest/SHA.pm` (pure Perl) is bundled under `plugins/eoPlayGuard/lib/`;
- `block1.txt` holds the precomputed `SHA256(PlayGuard.dll).upper()` (generate locally with `tools/python/make_block1.py`; regenerate if the client patches `PlayGuard.dll`, as the pure-Perl fallback is slow);
- Python 3 in `PATH` for the OOB helper (`oob.py`).

It sends:

| Frame | When | Built From |
|---|---|---|
| `0x5567` (138 B) | after server `0x5564` | `A` = config `grf_a`, `B = SHA256(HMAC-SHA256(identity, decimal(C) + A))`, `C` from `0x5564` |
| `0x5560` (209 B) | right after `0x5567` | HWID, `R`, `A'/B'` from `0x5564`, `block1 = SHA256(PlayGuard.dll)`, `block2` |
| `0x5561` (144 B) | after server `0x0283` | `A/B` from embedded `0x5562`, `proof = SHA256(session_key + %08X(tick) + "SYNC")` |
| `0x5568` (196 B) | right after `0x5561` | `A/S/tick/HWID` + **fake** 52-byte hardware profile (`profile_*`) + `SHA256(session_key + %08X(tick) + "SPEC")` |

It also registers the custom frame lengths in `%rpackets` so the tokenizer does not desync.

## Setup (Run From Repository Root)

1. Copy this folder to `<openkore>\plugins\eoPlayGuard\` and `../recvpackets_eo.txt` to `<openkore>\tables\kRO\recvpackets_eo.txt` (or run [`../install.ps1`](../install.ps1)).
2. Create `<openkore>\plugins\eoPlayGuard\hwid.txt` (**64 uppercase hex `^[0-9A-F]{64}$`** — never hand-write lowercase placeholders; the plugin normalizes with `uc()` and validates format on startup):
   - Synthetic: `python servers\eternal-origin\tools\python\make_spoof_hwid.py --sync-openkore <openkore>\plugins\eoPlayGuard\hwid.txt`
   - Real machine: `python servers\eternal-origin\tools\python\eo_hwid.py --write <openkore>\plugins\eoPlayGuard\hwid.txt`
3. Create `<openkore>\plugins\eoPlayGuard\block1.txt`:
   - `python servers\eternal-origin\tools\python\make_block1.py --dll <CLIENT_DIR>\PlayGuard.dll --write <openkore>\plugins\eoPlayGuard\block1.txt`
4. Review `config.txt`:
   - Keep `grf_a` synced with the current patch (run `python servers\eternal-origin\tools\python\eo_grfhash.py --target <CLIENT_DIR>` after any GRF/`itemInfo_true.lub` patch).
   - `profile_*` sets the fake hardware reported in `0x5568` (real machine values are never sent).
5. Add [`servers-entry.txt`](servers-entry.txt) to `tables\servers.txt` and add `eoPlayGuard` to the full stock-utility `loadPlugins_list` in `profiles\eternal-origin\sys.txt` (**exclude `profiles`**; exact block in [`../../../playguard/02-openkore-integration.md`](../../../playguard/02-openkore-integration.md) §3).

## OOB Helper (Monitor + Assist)

After login the plugin launches `oob.py` twice (requires Python 3 in `PATH`):

- After char connect: `POST /userconfig/load` with `AID` and `WorldName`.
- After map accept `0x02EB`: monitor WebSocket `GET /ws?user=<account>` to `168.222.60.37:8080` (idle keepalive + ping/pong; logs frames to `plugins/eoPlayGuard/oob.log`).
- `hwban_enabled = 1` opens only the Hwban WebSocket handshake (message format not yet captured). It does not fake screenshots.

Packet trace: `packets.log` (opcode + length only) can be compared against the official sequence via:
`python servers\eternal-origin\tools\python\compare_packets.py <openkore>\plugins\eoPlayGuard\packets.log`

## Key Notes

- `session_id` for `0x5561` / `0x5568` is client-generated; `session_id_source = random` (default) uses one consistent value for both frames.
- `0x0283` is 6 bytes on login/char servers and 34 bytes on the map server (carries embedded `0x5562`); the plugin swaps `%rpackets{'0283'}` per connection — do not pin it globally.
- `recvpackets_eo.txt` includes `0BF6 -1` (modern kRO emote pack list) to prevent map-entry desync on `PACKETVER 20250716`.
- Research tool only; use at your own risk.
