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
