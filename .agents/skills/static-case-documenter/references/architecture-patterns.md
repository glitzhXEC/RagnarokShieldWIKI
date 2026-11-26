# Cross-Server Architecture Patterns & Triage Decision Tree

Use this reference during **Phase 1 & Phase 2** of `static-case-documenter` to classify an unknown Ragnarok Online client quickly and avoid common analysis traps.

---

## 1. Unknown Client Triage Flow

```text
[New Client Folder]
   │
   ├─► 1. Run triage_folder.py (2 sec, read-only)
   │      ├─ Disguised PE (.grf/.dat starting with "MZ")? ──► Disassemble DllMain first (startup worker / HWID / upload endpoint)
   │      ├─ Packed .exe (entropy > 7.5)? ──► DO NOT fight packer first; read Debug Dir TimeDateStamp + Ragexe.pdb for PACKETVER
   │      └─ Unpacked Shield DLLs? ──► Bucket imports (Socket / Crypto / Telemetry / Integrity)
   │
   ├─► 2. Audit DATA.INI + EVERY .grf individually
   │      ├─ Plain zlib entries (78 01/9c/da)? ──► Extract bind_ip.xml / clientinfo.xml for real endpoints
   │      ├─ Encrypted + __encryption.info? ──► Check cps.dll (+0x296A4) vs plain zlib bind.dll vs packed .exe VM
   │      └─ *.dat status file? ──► Test zlib.decompress(raw[10:], 15) for Thor patch_id
   │
   ├─► 3. Inspect Unpacked Shield DLL via High-Signal Anchors
   │      ├─ Count BCryptEncrypt / ChaCha20 / AES xrefs ──► Separates transport crypto vs plaintext game stream
   │      ├─ Search ntohs(6900/6121/5121) & inet_addr ──► Maps game IP/port allowlists
   │      ├─ Search opcode dispatch / hash mixers ──► Maps in-band control/challenge opcodes (e.g. 0x0C5x, 0x556x)
   │      └─ Trace WinHTTP / GdipSaveImageToStream ──► Maps secondary monitor/screenshot endpoints & trigger mode
   │
   └─► 4. Record Discovery Trail + Hand off to wiki-curator
```

---

## 2. Known Shield Archetypes (Reference Library)

| Archetype | Example in Wiki | Static Fingerprints | High-Value Questions to Answer First |
|---|---|---|---|
| **A. Transport-Crypto Shield** | `rog_shield.dll` (`rore-rewrite`) | Exports/hooks on `send`/`recv` calling X25519 + ChaCha20-Poly1305 / AES; `.ggk` or custom integrity sections; `0x0C5x` control opcodes | 1. Handshake length & key derivation (HKDF/salt)?<br>2. Per-build keys/hashes (`AttestKey`, `DllSelfHash`)?<br>3. Control-plane heartbeat/VM opcodes? |
| **B. In-Band Side-Channel Shield** | `PlayGuard.dll` (`eternal-origin`) | Hooks `ws2_32` (`connect`/`send`/`recv`); custom opcode family (`0x556x`) injected on game sockets; `BCryptEncrypt` **not** on game stream | 1. Are game packets plaintext?<br>2. What is each side-channel opcode's exact length & trigger?<br>3. Are secondary WebSocket/HTTP monitor threads server-on-demand or periodic? |
| **C. Disguised HWID / Telemetry DLL** | `map_cache.grf` (`eternal-origin`) | Non-DLL filename starting with `MZ`; PDB mentioning `Hwban`; `tbs.dll` (TPM), `SetupAPI`, `WinHTTP`, `GdipSaveImageToStream` | 1. Who loads it (`.nemo` table / IAT)?<br>2. Does `DllMain` spawn a worker immediately on attach?<br>3. What endpoints & data types (HWID, screenshots) does it send? |
| **D. Legacy / Gepard Shield** | `gepard.dll` (`rune-classic`) | `gepard.dll` + `gepard.grf` + `cps.dll`; `0x4753` init / `0x0825` login flow | 1. Does `cps.dll` hold a static GRF S-box (`+0x296A4`)?<br>2. What are the live endpoints, PIN gates, and `recvpackets` overrides? |

---

## 3. GRF Container Decision Tree

| Observation | Classification | Next Documentation Step |
|---|---|---|
| Entries start with `78 01` / `78 9c` / `78 da` | **Plain zlib** | Extract server-list XML (`bind_ip.xml` / `clientinfo.xml`) and document plain archive |
| Entries fail zlib; no `__encryption.info`; `flags & 2` or `flags & 4` | **Gravity keyless DES** | Document DES-ECB cycle rules (`data.grf` standard) |
| `__encryption.info` present (4-byte CRC32) + `cps.dll` exists | **GRF Editor PRGA (Static Key)** | Check `cps.dll+0x296A4` (260 B `*47` obfuscated S-box) and verify CRC32 match |
| `__encryption.info` present + no `cps.dll` + packed `Rag.exe` | **GRF Editor PRGA (VM-Protected Key)** | Document static boundary (`BLOCKED (Static)`), check if other GRFs share the same CRC32, and check for plain-GRF overlaps |

---

## 4. Common Pitfalls & False Leads (Lessons Learned)

1. **Buffer Size vs. Wire Size:** A builder allocating a `0xA0`-byte stack buffer may only transmit `0x8A` (138) bytes on the wire. Always check the length argument passed to `send()`.
2. **GRF File Count vs. Record Count:** GRF tables include directory entries (`flags == 0` or `0x02`). Always report both *files* and *total records* explicitly.
3. **"Broken Gzip" `.dat` Files:** Thor Patcher `StatusFile` (`rag.dat`, `rore.dat`) often has a 10-byte prefix followed by a standard zlib stream (`zlib.decompress(raw[10:], 15)`), not a standard gzip stream.
4. **Assuming `session_key` = Packet Encryption:** A shield can derive a `pkt_session_key` solely for its own control/heartbeat frames while leaving RO game packets completely plaintext. Always verify xrefs to the key buffer and to `BCryptEncrypt` / cipher primitives.
5. **Trusting One GRF for All GRFs:** Servers frequently mix plain zlib (`ro-patch.grf`, `ro-main.grf`) and encrypted PRGA (`data.grf`, `ro-style.grf`) in the same client folder. Inspect every archive individually.
6. **Stale RVAs Across Patches:** Never reuse RVAs or mode-byte offsets from a previous patch without verifying against the new binary's disassembly.
