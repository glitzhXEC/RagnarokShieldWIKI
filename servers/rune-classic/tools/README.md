# Curated Real Tools — Rune Classic (`rune-classic`)

> Real working GRF decryption tools copied from `XghostKore\cases\rune-classic\tools\` and verified against live `C:\Users\glitz\OneDrive\Desktop\Rune-Ro` (2026-11-25).

---

## `grftool/` (C# / .NET 10)

| File | Purpose |
|---|---|
| `Program.cs` | Raw GRF v2 table parser + RC4-PRGA (`i0 = size_decompressed & 0xFF`) decryptor + CLI (`find`, `get`, `extract`, `serve`, `verify`) |
| `grftool.csproj` | .NET 10 project file |
| `rune_grf_sbox.bin` | 256-byte GRF S-box (`SHA-256 = 5ADE947125458B44A63D4F2DB24F6AB507E3CB38F5433CEA25962456100077BB`), also statically derivable from `Rune-Ro\cps.dll+0x296A4` |

Full usage commands and cipher specification: [`../grf/grf-decryption.md`](../grf/grf-decryption.md).

---

## `openkore/` (Perl Server Modules & Packet Table)

| File | Target Path in OpenKore | Purpose |
|---|---|---|
| [`openkore/Send/kRO/RuneRO.pm`](openkore/Send/kRO/RuneRO.pm) | `src/Network/Send/kRO/RuneRO.pm` | 10 B `0x08B8` PIN, `0x0AF5`, 8 B `0x0825`, 23 B `0x0436` |
| [`openkore/Receive/kRO/RuneRO.pm`](openkore/Receive/kRO/RuneRO.pm) | `src/Network/Receive/kRO/RuneRO.pm` | 88 B `0x0B18` accept-enter, `0x5395` ack, `IN_GAME` state & `play` watchdog |
| [`openkore/recvpackets_rune.txt`](openkore/recvpackets_rune.txt) | `tables/kRO/recvpackets_rune.txt` | kRO `2021-11-03` base + measured Rune Classic overrides |

Integration hooks and troubleshooting: [`../gepard/02-openkore-integration.md`](../gepard/02-openkore-integration.md).
