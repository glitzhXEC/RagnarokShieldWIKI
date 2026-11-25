# GRF v3 support - implemented and verified (2026-11-15)

Status: **v3 file table implemented in `Program.cs`** and verified against
`data.grf` (4.4 GB) plus `retro_data.grf` / `retro_costume.grf`. v2 behaviour
is unchanged (`retro_patch.grf` still yields 61 entries, all verifying).
Entry *contents* are a second, separate gate - see "Still open".

Copied here from `X0gepard\tools\grftool` on 2026-11-15 so the RoRE project owns it.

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
cd C:\Users\glitz\OneDrive\Desktop\RoRE\tools\grftool

> dotnet run -- verify C:\Users\glitz\OneDrive\Desktop\RoRe_v6\retro_patch.grf
loaded C:\Users\glitz\OneDrive\Desktop\RoRe_v6\retro_patch.grf: 61 entries (61 new) encrypted=False
verify C:\Users\glitz\OneDrive\Desktop\RoRe_v6\retro_patch.grf: ok=61 bad=0 skipped_crypted=0 sampled=61/61

> dotnet run -- verify C:\Users\glitz\OneDrive\Desktop\RoRe_v6\data.grf
v3 table @0x104C8FFF7 (+4): 223620 records, 223035 files, zlib 16149692 bytes
loaded C:\Users\glitz\OneDrive\Desktop\RoRe_v6\data.grf: 223035 entries (223035 new) encrypted=False
verify C:\Users\glitz\OneDrive\Desktop\RoRe_v6\data.grf: ok=403 bad=0 skipped_crypted=97 sampled=500/223035

> dotnet run -- find C:\Users\glitz\OneDrive\Desktop\RoRe_v6\data.grf new_1-1
v3 table @0x104C8FFF7 (+4): 223620 records, 223035 files, zlib 16149692 bytes
loaded C:\Users\glitz\OneDrive\Desktop\RoRe_v6\data.grf: 223035 entries (223035 new) encrypted=False
(no match - see "new_1-1 does not exist" below)

> dotnet run -- get C:\Users\glitz\OneDrive\Desktop\RoRe_v6\data.grf data\new_1-1.gat C:\Users\glitz\OneDrive\Desktop\RoRE\tools\grftool\new_1-1.gat
no entry matching 'data\new_1-1.gat' in C:\Users\glitz\OneDrive\Desktop\RoRe_v6\data.grf (223035 entries)
```

Substitute extraction of a real, unencrypted map (the requested `new_1-1.gat`
does not exist in this GRF):

```
> dotnet run -- get C:\Users\glitz\OneDrive\Desktop\RoRe_v6\data.grf data\iz_int03.gat C:\Users\glitz\OneDrive\Desktop\RoRE\tools\grftool\iz_int03.gat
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

## new_1-1 does not exist

`new_1-1` is not in `data.grf`, nor in `retro_data.grf`, `retro_costume.grf`,
the `retro_patch*`/`retro_route`/`retro_palette` GRFs, nor in
`Rune-Ro\data.grf`. `data.grf` carries 1075 `.gat` maps, all with the
`1@xxx` / `prontera`-style kRO names (`1@cata`, `iz_int03`, `prt_fild08`, ...).
Whatever the RoRe start map is, it is one of those, not `new_1-1`.

## Still open: entry contents

**RESOLVED 2026-11-15** — both content ciphers are now implemented; see
`C:\Users\glitz\OneDrive\Desktop\X0gepard\investigations\grf-cipher.md` for the
algorithms and proof. Summary:

* `data.grf` flags 0x02/0x04 uses Gravity's **keyless** single-round Feistel
  ("DesDecryption" in `utilities.dll`), not standard DES; shuffle applies to the
  non-decoded blocks every 7th block. All 41281 ciphered entries now inflate to
  their declared size.
* `retro_data.grf` / `retro_costume.grf` / `retro_route.grf` use GRF Editor's
  keyed PRGA; the 260-byte key was recovered from `RoRe_v6\cps.dll+0x296A4`
  (seed + S-box obfuscated with `*47`, CRC32 = `F9C38A6D`), stored as
  `rore_grf_key.bin` next to this tool.

The history below records what was known before the fix.

* `data.grf`, flags per record: 0x01 181754, 0x03 30621, 0x05 10660,
  0x00 585. The 41281 records with 0x02/0x04 set hold ciphered contents
  (18.5% of the archive). Not DES with key 01..08, not the Rune PRGA with
  `rune_grf_sbox.bin`.
* `retro_data.grf` (1218 entries) and `retro_costume.grf` (308618) are
  ciphered **entirely** even though their flags say 0x01, so they cannot be
  served as-is either.
* `grf.dll` (Tokei's GRF library, already referenced by `grftool`) does decode
  them - it exposes `FileEntry.DesDecrypt` / `DesDecryptPrealigned` /
  `GrfEditorDecrypt`, so the scheme is implemented there and can be recovered
  from that assembly (or from the client) next.

**Solved** (2026-11-15): `data.grf` uses the keyless "Gravity DES" from
`utilities.dll!DesDecryption` (single-round Feistel, fixed S-boxes) and the
`retro_*.grf` family uses GRF Editor's whole-file PRGA with the 260-byte key
shipped as `rore_grf_key.bin`. `serve` and `get` now decode every entry;
algorithm and evidence: `X0gepard\investigations\grf-cipher.md`.
