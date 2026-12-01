# Patch Baseline (`9e480bbd`, `patch_id 0x29` / Manual Patch)

> **Status:** Historical baseline (`PROVEN (Binary + Live)` at the time). Superseded by Patch 42 → 57 → 70 → 86.
> This is the build where the core X25519 + HKDF-Expand + ChaCha20-Poly1305 + 175 B HMAC proof protocol was first completely solved and validated byte-for-byte against the real DLL.

---

## 1. Build Identity

| Field | Value |
|---|---|
| `rore.dat` `patch_id` | `0x29` (41) |
| `rog_shield.dll` Size | `1,169,408 B` |
| `rog_shield.dll` SHA-256 | `9e480bbd5a0772c68cf6cfc149d049b08cb2168c5314839395eca5f899265bf6` |
| PE Timestamp | `2026-11-14 10:53 UTC` |
| Build Path | `…\repos\rog_shield\gg_*.c` |
| Sections | `.text 0x1000 (0x8F2BC)`, `.rdata 0x91000`, `.data 0xCA000`, `.rsrc`, `.reloc` (**no `.ggk`**) |

---

## 2. Per-Build Crypto & Hashes

| Parameter | Value |
|---|---|
| Handshake Client Hello | **32 bytes** (raw X25519 `client_pub`) |
| `AttestKey` Mode | **Mode 1** (static tables only, mode byte at `0x97F68 = 1`) |
| `AttestKey` | `c9778dfc7f97321fb1e7c8e19817f332dc747c4d131d9c73e3ca88911a717317` |
| `DllSelfHash` (`RSDHASH1` at `0x97D28`) | `498387f5689835f6572d3b65f95812cab4bb34085cc280dae51270e92d6e435c` |
| `client_key` | `8932edac188375553146a10690b0f5f40151341efd62647cafad74f1035fb008` |
| `exe_hash` (`RoRe_Client.exe`) | `c867872634ca3401cefed53531d515d264b8df166e1d6d594e527c62d913d730` |
| `grf_hash` (`rog_shield.grf`) | `741f84fbd81a10508cf862afd2ead7aef593e8518d0264f29d7c0134531608a2` |

---

## 3. RVA Map (`9e480bbd`, ImageBase `0x10000000`)

| Function / Global | RVA | Notes |
|---|---:|---|
| `PacketCrypto_ClientHandshake` | `0x0089D0` | Handshake + attestation facade |
| `UiThrottle` setup | `0x01A1E0` | Patched to `ret` in offline harnesses |
| ChaCha20 block / XOR | `0x0261D0` / `0x0266E0` | RFC 8439, 20 rounds |
| Poly1305 init / update / final | `0x027180` / `0x0272D0` / `0x0273F0` | |
| `aead_seal` | `0x027590` | `ecx=out_ct, edx=out_tag` |
| HMAC-SHA256 wrapper | `0x028C80` | |
| `derive_keys` (KDF) | `0x028D50` | `noise` + HKDF-Expand (`0x01`) |
| `setup` / `verify` | `0x028E20` / `0x028FB0` | State `0 → 1 → 2` |
| `seal` / `unseal` | `0x0293A0` / `0x0295B0` | Record layer |
| `file_hasher` / `expected_decode` | `0x02FA40` / `0x030940` | Client key extractor |
| `DllSelfHash` / `AttestKey` | `0x049380` / `0x049630` | Mode 1 tables at `0x97EA8/EC8/EE8/F08` |
| `RSDHASH1` slot | `0x097D28` | File offset `0x96528` (72 B) |
| `critical_section` / `slot_array` | `0xA64384` / `0xA643A0` | 16 slots × stride `0x80F8` |
| Hash slots (`exe` / `dll` / `grf`) | `0xAA4D28` / `0xAA4D48` / `0xAA4D68` | Flags at `0xAA4D8C/90/94` |
| `send` / `recv` pointers | `0x0DB640` / `0x0DB530` | |

---

## 4. Attestation Frame (Baseline)

```text
<hwid>|1|<proof_hex_64>|1|p=<guid>,<vol>,<smbios>,<disk>,<mac>,<id8>,<vm>|s=<hex>|id=1|up=1|conn=1|mc=1|relic=1|lockdeal=1
```
- No `|lp=1`, no `|sv=1`, no `|q=`, no `|pramool=1`.
- Offline test vectors in [`tools/python/protocol_ref.py`](../../tools/python/protocol_ref.py) were built against this baseline.
