# GRF v3 support - implemented and verified (2026-11-15)

> **Status:** `PROVEN (Binary / Offline)` — v3 file table and content ciphers implemented in `Program.cs` and verified against `data.grf` (4.4 GB) plus `retro_data.grf` / `retro_costume.grf`. v2 behaviour is unchanged (`retro_patch.grf` yielded 61 entries in the 2026-11-15 snapshot; grew to 72 entries by Patch 70 — see [`../../grf/grf-decryption.md`](../../grf/grf-decryption.md)).
Entry *contents* are solved in `Program.cs` — see "Entry content ciphers" below.

## Header layout (measured, corrected)

Both versions use a 46-byte (0x2E) header. Two claims in the original notes
were wrong; they are corrected here from the raw bytes and from walking the
real tables.

| offset | size | meaning |
|---|---|---|
| 0x00 | 16 | magic: `Master of Magic\0` (v2) / `Event Horizon\0` + 2 bytes (v3) |
| 0x10 | 14 | header key `01 02 .. 0E` |
| 0x1E | 8 | file table pointer, **u64**, relative to 0x2E (v2 only uses the low u32) |
| 0x26 | 4 | file count, u32: v3 = exact record count, v2 = count including folders |
| 0x2A | 4 | version, u32: 0x200 = v2, 0x300 = v3 |
| 0x2E | - | end of header = base of the pointer |

Corrections:

* the "file count = 92 at 0x20" was really the middle of the u64 table pointer
  (`04 FE 5C 00 00 00 00 00` = 6094340 for `retro_patch.grf`); the count is at
  0x26 (68 there, 61 records + 7 folder entries).
* the v3 table pointer is `0x104C8FFF7` for `data.grf`, so v3 entry offsets do
  not fit a u32 - `EntryRef.ExactOffset` is now `long`.

## File table

**v2 (unchanged):** pointer is `u32 @0x1E`; at pointer+0x2E there are two u32
sizes and a plain zlib stream; records are
`name\0 + comp u32 + align u32 + dec u32 + flags u8 + offset u32` (17 bytes),
offset relative to 0x2E.

**v3:** pointer is `u64 @0x1E`; at pointer+0x2E there is one extra u32 (zero in
all three RoRe files), then the same two u32 sizes, then the stream. The
payload is plain zlib when its first byte is 0x78; otherwise it is single-DES
(ECB, 8-byte blocks, key = header bytes 0x10..0x17) followed by zlib. Records
are `name\0 + comp u32 + align u32 + dec u32 + flags u8 + offset u64`
(21 bytes), offset relative to 0x2E.

The "16-byte name" in the old notes is wrong: v3 names are variable length and
NUL terminated, exactly like v2. Confirmed by walking the whole table - 223620
records for `data.grf` consume the stream byte for byte and end exactly at the
declared uncompressed size, offsets are monotonic, and the decoded
names/offsets/sizes match `grf.dll`'s own reader (`data\06guild_r.gat`
off=46 comp=3911 dec=800014, `data\MsgStringTable.csv` last at off=4375132085).

The extra 4 bytes before the two sizes are real, not padding: reading sizes at
pointer+0x2E+4 and inflating yields exactly the declared uncompressed size
(16149692 for `data.grf`).

## Verified counts

| file | version | table ptr | table bytes (zlib) | records | files (flags&1) | count @0x26 |
|---|---|---|---|---|---|---|
| `retro_patch.grf` | v2 | 0x5CFE04 | 3725 | 61 | 61 | 68 (incl. folders) |
| `retro_palette.grf` | v2 | 0x90168 | 52626 | 1046 | 1046 | 1053 |
| `retro_route.grf` | v2 | 0x828 | 240 | 4 | 4 | 11 |
| `rog_shield.grf` | v2 | 0x18916D0 | 36704 | 601 | 594 | 608 |
| `retro_data.grf` | v3 | 0x1F39390 | 83332 | 1218 | 1218 | 1218 |
| `retro_costume.grf` | v3 | 0x309CEE60 | 22306142 | 308618 | 308618 | 308618 |
| `data.grf` | v3 | 0x104C8FFF7 | 16149692 | 223620 | 223035 | 223620 |

For v3 the decoded record count equals the header count on every file; for v2
the header count is higher because it also counts folder entries.

## DES

`Program.cs` now contains a self-contained single-DES (ECB block decrypt, no
external packages): standard IP/FP/E/P/PC1/PC2/S-box tables, key schedule,
16 rounds, key = header bytes 0x10..0x17.

It was checked against `System.Security.Cryptography.DES` on 200 random blocks
(200/200 identical) and against the FIPS vector
`key=133457799BBCDFF1 plain=0123456789ABCDEF -> 85E813540F0AB405` (match).
Caveat: **no v3 GRF on this machine has a DES-encrypted table** - all three
store plain zlib - so the DES branch is code-verified but never taken here.

## Other changes in `Program.cs`

* accepts both magics, branches on `u32 @0x2A` (0x200 v2, 0x300 v3, anything
  else keeps the old v2 path with a warning).
* `Load` no longer treats every file named `data.grf` as Rune-PRGA encrypted
  when it is a v3 container (`IsEncryptedFile` would have shredded RoRe's
  `data.grf`); v2 files keep the old filename rule.
* `verify` reports `skipped_crypted=N` for entries whose flags carry 0x02/0x04
  (contents encrypted by design) instead of calling them bad data.
* `get` prints `no entry matching '...'` instead of throwing when the name does
  not exist (that is what the `new_1-1` request hits).
* v3 load prints one line: `v3 table @0x... (+4): N records, M files, zlib B bytes`,
  and warns when the container's contents are ciphered.

## Commands and outputs (2026-11-15)

```
cd servers\rore-rewrite\tools\grftool

> dotnet run -- verify <CLIENT_DIR>\retro_patch.grf
loaded <CLIENT_DIR>\retro_patch.grf: 61 entries (61 new) encrypted=False
verify <CLIENT_DIR>\retro_patch.grf: ok=61 bad=0 skipped_crypted=0 sampled=61/61

> dotnet run -- verify <CLIENT_DIR>\data.grf
v3 table @0x104C8FFF7 (+4): 223620 records, 223035 files, zlib 16149692 bytes
loaded <CLIENT_DIR>\data.grf: 223035 entries (223035 new) encrypted=False
verify <CLIENT_DIR>\data.grf: ok=403 bad=0 skipped_crypted=97 sampled=500/223035

> dotnet run -- find <CLIENT_DIR>\data.grf new_1-1
v3 table @0x104C8FFF7 (+4): 223620 records, 223035 files, zlib 16149692 bytes
loaded <CLIENT_DIR>\data.grf: 223035 entries (223035 new) encrypted=False
(no match - see "new_1-1.gat in GRF vs live spawn" below)

> dotnet run -- get <CLIENT_DIR>\data.grf data\new_1-1.gat out\new_1-1.gat
no entry matching 'data\new_1-1.gat' in <CLIENT_DIR>\data.grf (223035 entries)
```

Substitute extraction of a real, unencrypted map (`new_1-1.gat` is not inside `data.grf`):

```
> dotnet run -- get <CLIENT_DIR>\data.grf data\iz_int03.gat out\iz_int03.gat
data\iz_int03.gat flags=1 comp=1535 dec=128014 got=128014 head=47-52-41-54-01-02-50-00

iz_int03.gat  128014 bytes
GRAT, version 0x0201, width 80, height 80 -> 14 + 80*80*20 = 128014  (plausible)
sha256 = 245EA72ABF7E3A219B9DF82208BC77B451E6F1BF1046A6F132D7CAC48E9984FC
```

The same file extracted from `Rune-Ro\data.grf` (v2, the known-good PRGA path)
has the identical sha256 - the v3 reader returns the exact same bytes.

HTTP serve test (port 8080 was already taken by a `System`/HTTP.sys listener
that is not ours, so 8123 was used; the server was stopped afterwards):

```
GRF server on http://localhost:8123/ (223035 entries, 398459 keys, encrypted=True)
GET /data/iz_int03.gat -> 200, 128014 bytes, same sha256
port 8123 free again after stop
```

## `new_1-1.gat` in GRF vs live spawn

`new_1-1.gat` was not found in `data.grf`, `retro_data.grf`, `retro_costume.grf`,
or `retro_patch.grf` during the 2026-11-15 GRF scan (`data.grf` carries 1075 `.gat`
maps). Note: the 2026-12-01 live Patch 86 session confirmed that newly created
characters **do** spawn on `new_1-1.gat` at `(53, 111)` (see
[`patch-86-783a6b6f.md`](../../rog-shield/patches/patch-86-783a6b6f.md) §9).

## Entry content ciphers (Solved 2026-11-15)

Both content ciphers are implemented in `Program.cs`; see
[`../../grf/grf-decryption.md`](../../grf/grf-decryption.md) for the full
algorithms and verification vectors:

* `data.grf` flags `0x02`/`0x04` use Gravity's **keyless** single-round Feistel
  ("DesDecryption" in `utilities.dll`), not standard DES; shuffle applies to the
  non-decoded blocks every 7th block. All 41,281 ciphered entries inflate cleanly.
* `retro_data.grf` / `retro_costume.grf` / `retro_route.grf` use GRF Editor's
  keyed PRGA; the 260-byte key was recovered from `RoRe_v6\cps.dll+0x296A4`
  (seed + S-box obfuscated with `*47`, CRC32 = `F9C38A6D`), stored as
  `rore_grf_key.bin` next to this tool.
