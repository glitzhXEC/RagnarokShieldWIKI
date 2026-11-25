# Curated Real Tools — Eternal-Origin (`eternal-origin`)

> Clean offline Python tools copied from `yEncryp\Eternal-Origin\tools\` and verified against live `C:\Users\glitz\OneDrive\Desktop\Eternal-Origin` (2026-11-26).

---

## `python/`

| Script | Purpose | Example Command |
|---|---|---|
| [`python/grf_table.py`](python/grf_table.py) | Parses GRF v2 file tables (`ro-patch.grf`, `ro-main.grf`, `data.grf`, `ro-style.grf`) and extracts plain zlib entries | `python python\grf_table.py --find bind_ip` |
| [`python/eo_grfhash.py`](python/eo_grfhash.py) | Computes PlayGuard `0x5564 → 0x5567` 138-byte GRF hash reply (`XXH3-128` + `SHA-256` + `HMAC-SHA256`, 5/5 live selftest) | `python python\eo_grfhash.py --selftest` |

Full case study and formulas: [`../grf/grf-case-study.md`](../grf/grf-case-study.md).
