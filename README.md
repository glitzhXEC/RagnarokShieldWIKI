# RagnarokShieldWIKI

> **LLM-First Reverse Engineering Knowledge Base** for Ragnarok Online private-server shields (`rog_shield` and future targets), GRF container decryption, and verified offline/live research tools.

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
└── servers/
    └── rore-rewrite/          # RoRe : Rewrite The Story (RoRe_v6 + rog_shield.dll)
        ├── README.md          # Server overview, build timeline, quick commands
        ├── rog-shield/        # Protocol, attestation, 0x0C5x, anti-cheat, playbook, corrections
        │   └── patches/       # Per-patch deltas (Baseline 9e480bbd, Patch 42, 57, 70)
        ├── grf/               # GRF v2/v3 structure, Gravity DES, GRF Editor PRGA + key
        └── tools/             # Curated working Python scripts, C probes, native C port, grftool
```

---

## Active Servers

| Server | Shield | Latest Documented Patch | GRF Status | Entry Point |
|---|---|---|---|---|
| **RoRe : Rewrite The Story** (`rore-rewrite`) | `rog_shield.dll` (X25519 + ChaCha20-Poly1305 + HMAC + LiveProof VM) | **Patch 70** (`b1da3292`, `patch_id 0x46`, 2026-11-25) | **Solved** (v2/v3, Gravity DES + GRF Editor PRGA) | [`servers/rore-rewrite/README.md`](servers/rore-rewrite/README.md) |
