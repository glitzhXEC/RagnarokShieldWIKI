# RagnarokShieldWIKI

> **LLM-First Reverse Engineering Knowledge Base** for Ragnarok Online private-server shields (`rog_shield`, `gepard.dll`, `PlayGuard.dll`, and future targets), GRF container decryption, and verified offline/live research tools.

---

## How an AI Agent Should Use This Wiki

1. **Start at [`INDEX.md`](INDEX.md)** to locate the target server, patch, or subsystem in one hop.
2. **Read [`SCHEMA.md`](SCHEMA.md)** before adding a new server, patch delta, or tool so formatting, evidence tags, and sanitization rules stay consistent.
3. **Never trust old RVAs across patches** — always check the server's latest patch page and verify against the binary using the Static Inspection Playbook.
4. **Scope boundary:** This wiki covers **shield protocol, anti-cheat mechanics, per-patch deltas, GRF decryption, and real working tools** only. Website/web-portal/OTP/account-registration audits are intentionally excluded.

---

## Directory Layout

```text
RagnarokShieldWIKI/
├── README.md                  # You are here
├── SCHEMA.md                  # Wiki rules, evidence levels, and templates for AI agents
├── INDEX.md                   # Master catalog of all pages and tools
├── LOG.md                     # Chronological changelog of wiki ingests/updates
├── shields/                   # Cross-server shield / anti-cheat architectures
│   └── gepard/                # Gepard Shield + RoPlay bypass mechanics (reusable across servers)
├── guides/                    # Cross-server methodologies & reusable tooling
│   ├── patcher/               # Standard 2-stage patch check, ThorPatcher (.thor) & CraftMaker (.craft) tools
│   ├── capture/               # Generic packet-capture playbook, pktmon wrapper (capture.ps1) & pcapng tools
│   └── openkore/              # Multi-server OpenKore profile standard (profiles/<slug>/, CLI isolation, hold rules)
└── servers/
    ├── rore-rewrite/          # RoRe : Rewrite The Story (RoRe_v6 + rog_shield.dll)
    │   ├── README.md          # Server overview, build timeline, quick commands
    │   ├── rog-shield/        # Protocol, attestation, 0x0C5x, anti-cheat, playbook, corrections
    │   │   └── patches/       # Per-patch deltas (Baseline 9e480bbd, Patch 42, 57, 70, 86)
    │   ├── grf/               # GRF v2/v3 structure, Gravity DES, GRF Editor PRGA + key
    │   └── tools/             # Curated working Python scripts, C probes, native C port, grftool
    ├── rune-classic/          # Rune Classic (Rune-Ro + gepard.dll + cps.dll)
    │   ├── README.md          # Server overview, live inventory, status matrix
    │   ├── gepard/            # Rune Classic endpoints, gates, PIN, 0x0436/0x0B18, recvpackets
    │   ├── grf/               # GRF v2, static cps.dll+0x296A4 S-box, RC4-PRGA, .craft
    │   └── tools/             # Curated grftool + rune_grf_sbox.bin + openkore modules
    └── eternal-origin/        # Eternal-Origin (WinLicense Rag.exe + PlayGuard.dll + map_cache.grf)
        ├── README.md          # Server overview, verified identity, endpoints, status matrix
        ├── playguard/         # PlayGuard 0x556x protocol, HWID, Hwban-V3, OpenKore integration
        ├── grf/               # GRF case study (plain vs WinLicense-blocked PRGA + 0x5564 challenge)
        └── tools/             # Curated grf_table.py, eo_grfhash.py, HWID tools, OpenKore plugin
```

---

## Active Servers

| Server | Shield | Latest Documented Patch | GRF Status | Entry Point |
|---|---|---|---|---|
| **RoRe : Rewrite The Story** (`rore-rewrite`) | `rog_shield.dll` (X25519 + ChaCha20-Poly1305 + HMAC + LiveProof VM) | **Patch 89** (`0x59`, 2026-12-01 content-only; **`rog_shield.dll` updated at Patch 86 `783a6b6f`**) · live Patch 86 login 2026-12-01 | **Solved** (v2/v3, Gravity DES + GRF Editor PRGA) | [`servers/rore-rewrite/README.md`](servers/rore-rewrite/README.md) |
| **Rune Classic** (`rune-classic`) | `gepard.dll` (**Bypassed** via 8 B `0x0825` + `0x0AF5`) | **Patch 33** (`2026-11-28` content-only; re-verified 2026-12-01, `gepard.dll`/GRFs unchanged) | **Solved** (v2, RC4-PRGA + static `cps.dll+0x296A4` S-box) | [`servers/rune-classic/README.md`](servers/rune-classic/README.md) |
| **Eternal-Origin** (`eternal-origin`) | `PlayGuard.dll` (`0x556x` + `PGAS`) + `map_cache.grf` (`Hwban-V3`) | **Patch 26** (`0x1A`, 2026-12-01 content-only — updates `itemInfo_true.lub` & `grf_a`; `PACKETVER 20250716`) | **Case Study** (`ro-patch`/`ro-main` plain; `data`/`ro-style` PRGA + `ks79`; `0x5564`/`0x5560`/`0x5561` solved) | [`servers/eternal-origin/README.md`](servers/eternal-origin/README.md) |
