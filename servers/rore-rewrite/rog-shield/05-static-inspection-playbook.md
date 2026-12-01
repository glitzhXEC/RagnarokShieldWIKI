# 05 — Static Inspection Playbook (When a New `rog_shield.dll` Patch Drops)

> **Status:** `PROVEN (Binary / Offline)` — Verified across Baseline, Patch 42, Patch 57, Patch 70, and Patch 86.
> **Purpose:** Offline, read-only workflow for any AI agent or researcher to reverse-engineer a new `rog_shield.dll` patch without launching the game or touching the live server.

---

## 1. Golden Rules

1. **Binary First:** Always hash `rog_shield.dll`, `RoRe_Client.exe`, `rog_shield.grf`, and `rore.dat` before assuming anything stayed the same.
2. **Never Trust Old RVAs:** Whenever `.text` or `.ggk` grows, every RVA shifts. Locate functions via **string/constant/instruction anchors**.
3. **Separate Code Presence from Live Enforcement:** Finding a handler (e.g., `0x0C5B`) proves client support, not that the server actively sends it. *(Patch 86: `0x0C5B` was confirmed live on 2026-12-01 — 187 B on the map connection.)*
4. **Check Enforcing vs Report-Only:** Look for `REPORT ONLY` / `close is off` strings next to new forensics strings.

---

## 2. Eight-Step Inspection Checklist

1. **Identity & PE Layout:**
   - Check file size, SHA-256, PE `TimeDateStamp`, `rore.dat` `patch_id` (`tools/python/decode_rore_dat.py`), and PE sections (confirm `.ggk` is executable `0x20000000`).
2. **Handshake, KDF & Key Masking:**
   - Xref `rog_shield-noise-nk-v1` → `derive_keys`.
   - In Handshake / `setup`, check `send` / `recv` byte counts (`0x30` = 48 B in Patch 70+) and **`RSHS2` Key `A` (rotates per build — e.g. Patch 70 `865830d1…` vs Patch 86 `b22d4739…`)**.
   - Confirm `verify` runs two X25519 multiplies, verifies 16 B `server_tag` with empty plaintext + 9 B AAD, and calls `key_mask`.
3. **Record Layer (`seal` / `unseal`):**
   - Anchor on `expand 32-byte k` and slot stride `0x80F8` (`cmp dword ptr [esi+4], 2`).
   - Confirm `be32(len+16) || ct || tag`, `c2s` ctr init `0`, `s2c` ctr init `1`.
4. **`AttestKey` & `DllSelfHash`:**
   - Locate `RSDHASH1` in `.rdata` (72-byte slot). Verify `SHA256(file with 72 B zeroed) == slot[40:72] ^ slot[8:40]`.
   - Locate `AttestKey` in `.ggk`, check mode byte (`1` = tables only, `2` = XOR `.ggk` zeroed-reloc SHA-256, or new mode `3`?).
5. **Attestation Frame & `|q=` Quote:**
   - Search `.rdata` for `|sv=1`, `|lp=1`, `|id=1`, `|up=1`, `|mc=1`, `|relic=1`, `|lockdeal=1`, `|pramool=1` (and any new `|flag=1`).
   - Confirm proof HMAC length (`push 0xAF` = 175 B) and `u32(1)`.
   - Check `q` dispatcher jump table (**rotates per build**: 12 variants via `server_pub[0x17] % 12` in Patch 70 → 11 variants via `server_pub[0x0D] % 11` in Patch 86) and `GetModuleFileNameW(NULL)` slice tables `T1`/`T2` + `uses_B`. Patch 70 and Patch 86 are already implemented in [`../tools/python/patch70_q.py`](../tools/python/patch70_q.py) / [`../tools/python/patch86_q.py`](../tools/python/patch86_q.py); diff a new build's variant functions against them before re-extracting.
6. **`0x0C5x` Control Plane:**
   - Anchor on `RSHB` (`0x34` / 52 B, HMAC 183), `RSUP` (`0x64` / 100 B, HMAC 139), `RSMC` (`0x74` / 116 B, HMAC 155), `RSLP` (`0x74` / 116 B, HMAC 155).
   - Check dispatch switch for `0x0C50`..`0x0C65` (watch for new opcodes like `0x0C5C`).
   - Check `RSMC` `status` codes (`0 = ok`) and `kind=1` `GetModuleHandleExA` address.
7. **LiveProof VM (`0x0C5B`) & Anti-Headless Signals:**
   - Check max opcode (`cmp *, 0x1c` → 29 opcodes), step cap (`0x100` → 256), worker timeout (`0x3a98` → 15,000 ms), frame counter VA (`lock inc`), and `EnumWindows` renderer callback.
8. **String Diff (`patch_compare.py`):**
   - Run `python patch_compare.py --old <old.dll> --new <new.dll>` to surface new anti-cheat modules, webhooks, or feature flags.

---

## 3. Anchor Reference Table

| Subsystem | Binary / String Anchor | What to Verify |
|---|---|---|
| KDF / Handshake | `rog_shield-noise-nk-v1`, `rog_shield c2s\x01`, `rog_shield s2c\x01`, `RSHS2` | `send`/`recv` sizes (`0x30`), 2x X25519, `key_mask` |
| Record Layer | `expand 32-byte k`, stride `0x80F8` | ChaCha20-Poly1305, `be32(len+16)`, state `== 2` |
| Self-Hash | `RSDHASH1` | 72 B slot zeroed SHA-256 == `slot[40:72] ^ slot[8:40]` |
| AttestKey | `AttestKey:` or 32-byte XOR loop + `.ggk` hash | Mode byte (`1` / `2` / new?) |
| Attestation | `\|sv=1`, `\|lp=1`, `\|pramool=1` | 175 B HMAC, `q` jump table, new flags |
| `0x0C5x` | `RSHB`, `RSUP`, `RSMC`, `RSLP`, `0x0C54`..`0x0C5B` | Sizes, HMAC lengths, `RSMC` status/kind=1, new opcodes |
| LiveProof VM | `cmp *, 0x1c`, `cmp *, 0x100`, `0x3a98` | Opcode count, caps, timeout, frame counter VA |
| Forensics / Token | `dev_token.bin` (UTF-16), `ECDSA_P256` (UTF-16), `RSWEBHK`, `W15`, `REPORT ONLY` | New checks & enforcing vs report-only |

---

## 4. Quick Triage Script (Read-Only Python)

```python
import hashlib
from pathlib import Path
import pefile

dll = Path(r"path\to\rog_shield.dll")
data = dll.read_bytes()
pe = pefile.PE(data=data)
print("SIZE:", len(data), "SHA256:", hashlib.sha256(data).hexdigest())
print("SECTIONS:", [(s.Name.rstrip(b"\0").decode(), hex(s.VirtualAddress), hex(s.Misc_VirtualSize)) for s in pe.sections])

for marker in (
    b"rog_shield-noise-nk-v1", b"rog_shield c2s\x01", b"rog_shield s2c\x01",
    b"RSHS2", b"expand 32-byte k", b"RSDHASH1", b"|sv=1", b"|lp=1", b"|pramool=1",
    b"RSHB", b"RSUP", b"RSMC", b"RSLP", b"RSWEBHK1", b"W15 window messages", b"REPORT ONLY",
):
    print(f"  {marker!r:<28} -> {data.find(marker) >= 0}")
```

---

## 5. Step 9 — Recording Findings Back into This Wiki (For AI Agents)

After completing Steps 1–8 on a new patch, **do not dump raw scratch notes**. Follow the exact template and update checklist in [`../../../SCHEMA.md`](../../../SCHEMA.md) (§3):

1. Create `patches/patch-<num>-<sha8>.md` and **fill out the Discovery Trail table** (`Search Anchor → Found At RVA/Offset → Observed ASM/Bytes → Conclusion & Verification`) so the next AI knows *exactly* where each value came from.
2. Update [`../README.md`](../README.md) (timeline table + latest patch header).
3. Propagate any breaking changes to `01`..`04` and any disproved assumptions to [`06-corrections-and-pitfalls.md`](06-corrections-and-pitfalls.md).
4. Update root [`../../../INDEX.md`](../../../INDEX.md) and [`../../../LOG.md`](../../../LOG.md).
