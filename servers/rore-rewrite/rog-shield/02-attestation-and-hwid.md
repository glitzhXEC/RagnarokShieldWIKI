# 02 — Attestation, Proof, HWID, Patch 70 `|q=` & `dev_token.bin`

> **Status:** `PROVEN (Binary + Live)` through Patch 86 (`783a6b6f`) — the live login on 2026-12-01 accepted the attestation frame and the Patch 86 `|q=` model with a synthetic HWID.
> Immediately after the handshake finishes (`state = 2`), the client **must** send the attestation plaintext as `c2s` frame `counter = 0`. Sending any RO packet first causes the server to drop the connection silently.

---

## 1. Attestation Frame Format (Patch 70)

ASCII fields separated by `|` (buffer limit `0x165` = 357 bytes in Patch 70, up from `0x12D` = 301 in Patch 57):

```text
<hwid>|1|<proof_hex_64>|1|p=<guid>,<vol>,<smbios>,<disk>,<mac>,<id8>,<vm>|s=<byte>|q=<32 hex>|sv=1|lp=1|id=1|up=1|conn=1|mc=1|relic=1|lockdeal=1|pramool=1
```

| Field | Meaning | Patch Introduced / Notes |
|---|---|---|
| `<hwid>` | 16-char lowercase hex (8 bytes) | Computed from `RSID2\|smbios\|disk`; server recomputes (`code 16` on mismatch) |
| `1` | Attestation version | Constant `1` |
| `<proof_hex_64>` | 32-byte HMAC-SHA256 in hex | See §2 (does **not** cover `hwid` or `p=`) |
| `1` | Proof present flag | `1` = present |
| `p=<7 fields>` | `guid,vol,smbios,disk,mac,id8,vm` | See §4 |
| `s=<byte>` | Status byte (hex, e.g. `80`) | From HWID struct `+0x64` |
| `\|q=<32 hex>` | 16-byte channel/host quote (`-` on failure) | **New in Patch 70** — see §5 |
| `\|sv=1` | Unconditional version flag | **New in Patch 70** |
| `\|lp=1` | LiveProof (`0x0C5B`) capability flag | Patch 57+ |
| `\|id=1\|up=1\|conn=1\|mc=1` | Feature flags (ID, UnitPos, Conn, MemCheck) | Baseline / Patch 42+ |
| `\|relic=1\|lockdeal=1\|pramool=1` | Server feature flags (`pramool` = Auction UI `Alt+U`) | Read-only `.rdata` constants `= 1` in Patch 70 (`0x10131CCC`, `0x101295E4`, `0x101318C8`) |

---

## 2. 175-Byte Proof Algorithm (`PROVEN`)

Unchanged from Baseline through Patch 86:

```text
proof = HMAC-SHA256(
    key  = AttestKey,               # 32 bytes, per-build
    data = b"RS-ATTEST-1"           # 11 bytes (static salt)
        || client_public            # 32 bytes (slot+0x48)
        || server_public            # 32 bytes (slot+0x68)
        || u32le(1)                 #  4 bytes (version/type)
        || exe_hash                 # 32 bytes (SHA-256 of RoRe_Client.exe)
        || dll_hash                 # 32 bytes (DllSelfHash, NOT file SHA-256!)
        || grf_hash                 # 32 bytes (SHA-256 of rog_shield.grf)
)
# Total HMAC input = 11 + 32 + 32 + 4 + 32 + 32 + 32 = 175 bytes (0xAF)
```

---

## 3. Per-Build Keys & Hashes

### 3.1 `AttestKey` (Mode 1 vs Mode 2)

```python
# Mode 1 (Baseline 9e480bbd):
table_key[i] = table_a[i] ^ table_b[i] ^ sbox[table_idx[i]]

# Mode 2 (Patch 42, 57, 70 — code-bound to .ggk section):
ggk_hash = SHA256(.ggk section bytes with every IMAGE_REL_BASED_HIGHLOW target zeroed)
attest_key[i] = table_key[i] ^ ggk_hash[i]
```
Mode 2 prevents patching code inside `.ggk` without changing the key, but all tables and `.ggk` bytes sit in the DLL on disk, so `AttestKey` is 100% derivable offline without executing the DLL.

### 3.2 `DllSelfHash` (`RSDHASH1` Slot)

The DLL does **not** send its raw file SHA-256. It locates the 72-byte (`0x48`) `RSDHASH1` slot in `.rdata`:
```text
dll_hash = SHA-256(entire rog_shield.dll file with the 72-byte RSDHASH1 slot zeroed)
# Self-check stored inside the slot itself:
expected = slot[40:72] XOR slot[8:40]   # must equal dll_hash
```

### 3.3 Build Value Table

| Build | Mode | `AttestKey` | `DllSelfHash` |
|---|---|---|---|
| Baseline (`9e480bbd`) | 1 | `c9778dfc7f97321fb1e7c8e19817f332dc747c4d131d9c73e3ca88911a717317` | `498387f5689835f6572d3b65f95812cab4bb34085cc280dae51270e92d6e435c` |
| Patch 42 (`f492a0d4`) | 2 | `4577944a42f8966eef6634e84342a7c822508688263d8789ddfbbecbc50c209a` | `3e97db89cf49f8b753bbb2afa047af8dc368cf506413fe7ec90f5c3436217de4` |
| Patch 57 (`7e2c3890`) | 2 | `37b05db2e53735c08652cbd8e66475571a9c8d6b61067e73e0eee6f330cfe9f0` | `23f812e2f32ba5f221a7432d8751ff228b3b2cf9188dbef665f1f3434002c6d9` |
| Patch 70 (`b1da3292`) | 2 | `1b0a15db9ff228912d4a8164b3f6eddcdcfe09adc8e142c860618eb10baef33e` | `23cb125fa48f0c4fe176c1f9c03d79e4e60e629781fa0c10d35262cdb8a9fa0a` |
| **Patch 86 (`783a6b6f`)** | **2** | **`2a41b6fea1c26435d7cc62b2b2c8921ff7690d91105348b992f3cbefa5ab4ad2`** | **`9b63dd1b83afc3a7dfc0a997f1245f1d1e313b5e490345e9d7cfba4e4a448e98`** |

`exe_hash` (`c8678726…d730`) and `grf_hash` (`741f84fb…08a2`, `rog_shield.grf`) are unchanged across all five builds.

---

## 4. HWID & `p=` Conversion / Generation Guide (`PROVEN`)

The server **recomputes** `<hwid>` from the `p=` components and kicks with `0x0C57 code 16 ("hardware-id frame not made by rog_shield.dll")` if inconsistent. Random hex strings will **always** fail `code 16`.

### 4.1 Exact Byte-Level Formulas

Every `p=` sub-field uses `sha10(name, raw)` = first **10 lowercase hex chars** (5 bytes) of `SHA-256(name + "|" + raw)`:

```python
import hashlib, struct

def sha10(name: str, raw: bytes) -> str:
    return hashlib.sha256(name.encode("ascii") + b"|" + raw).hexdigest()[:10]
```

| Field | Exact Input Encoding (`raw`) | Output Length | Windows Source (in `rog_shield!0x2CC00` / `0x3AC50`) |
|---|---|---:|---|
| `p_guid` | `MachineGuid` ASCII string (e.g. `"xxxxxxxx-xxxx-..."`) | 10 hex | `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` |
| `p_vol` | `struct.pack("<I", volume_serial)` (**LE32**, 4 bytes) | 10 hex | `GetVolumeInformationW("C:\\")` volume serial |
| `p_smbios` | `smbios_uuid.bytes_le + b"\|\|" + board_serial.encode()` | 10 hex | `GetSystemFirmwareTable('RSMB')` UUID (little-endian 16 B) + `Win32_BaseBoard.SerialNumber` |
| `p_disk` | `disk_serial.encode() + b"\|\|" + disk_model.encode()` | 10 hex | `Win32_DiskDrive.SerialNumber` + `Model` |
| `p_mac` | 6 raw MAC bytes (e.g. `b"\xaa\xbb\xcc\xdd\xee\xff"`) | 10 hex | First physical adapter MAC *(skips `bluetooth`, `wan miniport`, `tunnel`, `wintun`, `npcaph`, `hamachi`, `zerotier`)* |
| `id8` | `SHA-256(MachineGuid.encode() + b"\x00" + LE32(vol) + cpuid0_16B + cpuid1_16B).hexdigest()[:16]` | 16 hex | `cpuid0` & `cpuid1` = 4×`u32le` (`EAX,EBX,ECX,EDX`), with **leaf 1 EBX bit 29 masked out**: `cpuid1[1] &= ~(1 << 29)` |
| `vm` | `"0"` (bare metal) or `"1"` (VM detected) | 1 char | VM check flag |
| `s` | `"80"` (hex byte from HWID struct `+0x64`) | 2 hex | Sent as `\|s=80` |

### 4.2 Deriving `<hwid>` from `p=` (`RSID2` Formula)

> **Critical Detail:** `hwid` hashes the **10-char hex strings** `p_smbios` and `p_disk` (the outputs of `sha10`, **not** the raw SMBIOS/disk strings):

```python
hwid  = hashlib.sha256(f"RSID2|{p_smbios}|{p_disk}".encode("ascii")).hexdigest()[:16]
parts = f"{p_guid},{p_vol},{p_smbios},{p_disk},{p_mac},{id8},0"
# Plug into attestation frame:
# f"{hwid}|1|{proof_hex}|1|p={parts}|s=80|q={q_hex}|sv=1|lp=1|id=1|up=1|conn=1|mc=1|relic=1|lockdeal=1|pramool=1"
```

### 4.3 Two Ways to Build a Valid HWID

1. **Convert a real Windows machine's hardware → `rog_shield` HWID:**
   - Run `python tools/python/hwid_from_machine.py` (reads MachineGuid, Volume, SMBIOS, Disk, MAC and computes `p_guid..p_mac` + `hwid`).
   - For `id8`, build and run `tools/c-probes/cpuid_probe.c` (or `hwid_probe.c` against a copy of `rog_shield.dll`) and pass `--id <id8>`.
2. **Generate a fresh synthetic HWID accepted by the server (no real machine IDs):**
   - Run `python tools/python/gen_synthetic_hwid.py --out hwid.json`
   - Produces a completely self-consistent `hwid`, `parts`, and `s_byte="80"` that passes the server's `code 16` recomputation check.

### 4.4 Operational Constraints on HWID
- **First-login binding:** Use a fresh synthetic HWID on a new/unbound account (or keep using the same HWID for that account).
- **No collision:** Never connect with the same HWID while the official client is online (kicks the live session).
- **`dev_token.bin` binding:** `token[24:40]` is bound to `<hwid>`; changing HWID invalidates any existing `dev_token.bin`.
- **Official-client DLL proxy spoofing is blocked:** Putting a `d3d9.dll` or `dinput.dll` proxy in `RoRe_v6/` to hook/spoof HWID inside the official client is detected and rejected by `rog_shield`'s module scan.

---

## 5. Patch 70 Quote `|q=` (12 Variants + Host-Exe Binding)

`rog_shield!0xE7080(ecx=server_pub, edx=client_pub, out=16B)` computes a 16-byte quote selected by bytes of `server_pub`:

```text
variant = server_pub[0x17] % 12         # 12 functions at 0x2D2B0 .. 0x2FB10 (jump table 0x100E7298)
nibble  = server_pub[3] & 0x0F          # 0..15
```

### 5.1 Host-Executable Slice `B` (`0xE6D50`)
**Critical:** Variants **`0, 1, 5, 7, 8, 10`** depend on a 16-byte value `B` hashed from the **process main-module file on disk** (`GetModuleFileNameW(NULL)` + `ReadFile`).
- In the official client, that file is **`RoRe_Client.exe`**.
- A standalone relay/tool **must** read `RoRe_Client.exe` from disk (not `python.exe` or its own binary).
- Variants **`2, 3, 4, 6, 9, 11`** do not use `B` (they use table constants only).

```text
T1 = [0x01af, 0x0120, 0x014f, 0x00f9, 0x008a, 0x0142, 0x00e4, 0x0083,
      0x01fa, 0x0066, 0x012f, 0x0157, 0x01a3, 0x01c7, 0x00cf, 0x0095]
T2 = [0x4dd6, 0x256b, 0x547d, 0x2a61, 0xed4b, 0xd250, 0x3d78, 0x9070,
      0xa7d6, 0x0a38, 0xab50, 0xc381, 0xb7c2, 0xa684, 0xd134, 0x8756]

offset = (T2[nibble] * len(host_exe)) >> 16
B      = SHA-256(host_exe[offset : offset + T1[nibble]])[:16]
```

### 5.2 Per-Variant Pipeline
Every variant follows the same structure:
1. Build an initial buffer from a 4-byte constant + `server_pub`, `client_pub`, `A` (16 B), and optionally `B` (16 B) (some reversed).
2. Hash with SHA-256 (`h1`), then 1–2 rounds of `SHA-256(prev || rotated_A || tail_byte)`.
3. Derive a 16-byte HMAC key `kb` from rotated `A` XORed with a per-variant mask.
4. Compute `HMAC-SHA256(kb, final_h || pub)` and slice 16 bytes for `q`.

All 12 variants and `B` are implemented in [`../tools/python/patch70_q.py`](../tools/python/patch70_q.py) and verified **16/16 B** + **24/24 q** against the real DLL (`tools/c-probes/patch70_q_probe.c`), and accepted by the live Patch 70 login server.

> **Patch 86 (`783a6b6f`) Rotation:** `|q=` is regenerated per build. Patch 86 (`0x0EF080`) uses **11 variants** (`server_pub[0x0D] % 11`), `B` nibble `server_pub[0x16] & 0x0F`, 9/11 host-exe bound variants (`0,1,2,3,4,6,8,9,10`), rotated `T1`/`T2` (`0x133A7C`/`0x133A9C`), and rotated key `A = b22d47395bb0b857b7b7f8e58ed90e57`. See [`patches/patch-86-783a6b6f.md`](patches/patch-86-783a6b6f.md).

### 5.3 Patch 86 Variant Parameters (Extracted & Verified)

Selector `server_pub[0x0D] % 11`, nibble `server_pub[0x16] & 0x0F`, same `B` formula with the Patch-86 `T1`/`T2`:

```text
T1 = [0x01A3,0x01EE,0x01F1,0x018F,0x013E,0x0117,0x01BA,0x0077,
      0x016E,0x01EF,0x006C,0x00AC,0x0050,0x00AF,0x0139,0x010D]
T2 = [0xF647,0xF829,0x8FA1,0x63E5,0x926E,0x0D1D,0x02AA,0x149C,
      0xED64,0x916E,0xF392,0xB971,0x68EE,0xCB99,0x3BF8,0xBC61]
uses_B = [1,1,1,1,1,0,1,0,1,1,1]
```

| # | Const | Buffer order (after const) | SHA rounds (A shift, tail) | HMAC key (shift, xor) | MAC slice |
|---:|---|---|---|---|---|
| 0 | `dbe01876` | `sp, A_rev, B_rev, cp_rev` | `-7/0x7C`, `6/0x53` | `1, 0x70` | `[15:31]` |
| 1 | `db781340` | `cp_rev, B, sp_rev, A_rev` | `-4/0xB3`, `-5/0xA8`, `-8/0xC7` | `8, 0xD4` | `[14:30]` |
| 2 | `f8f61e3c` | `sp, cp, A_rev, B_rev` | `-7/0x92`, `2/0xED`, `7/0x13` | `11, 0xF1` | `[1:17]` |
| 3 | `93f22552` | `A, sp, B, cp_rev` | `-4/0xB3`, `-1/0x5E` | `12, 0x59` | `[9:25]` |
| 4 | `9f9f5d50` | `A_rev, cp_rev, sp, B` | `4/0xC3`, `-5/0x6F`, `-2/0xFD`, `2/0x68` | `9, 0xE2` | `[0:16]` |
| 5 | `7a69b010` | `A_rev, sp_rev, cp` | `-1/0x61` | `15, 0x90` | `[13:29]` |
| 6 | `4011614b` | `sp, cp_rev, B, A` | `-3/0xA9`, `-6/0xAD` | `15, 0xBB` | `[5:21]` |
| 7 | `d08d6c91` | `A, sp, cp_rev` | `3/0xFF`, `2/0x77`, `-6/0x86`, `6/0x3A` | `3, 0x6E` | `[14:30]` |
| 8 | `33ca1b52` | `sp, B, cp_rev, A` | `-5/0xF1`, `-7/0x12`, `2/0x11`, `1/0x98` | `14, 0x34` | `[4:20]` |
| 9 | `12206c0b` | `B_rev, sp_rev, cp_rev, A` | `2/0x52`, `-3/0xD7` | `11, 0xEE` | `[0:16]` |
| 10 | `16e6ddff` | `sp_rev, B, cp, A` | `-1/0x87` | `10, 0xD3` | `[1:17]` |

`sp` = `server_pub`, `cp` = `client_pub`, `A` = shared key above, `B` = host slice. Implemented in [`../tools/python/patch86_q.py`](../tools/python/patch86_q.py) and verified **352/352** oracle vectors against the real DLL through [`../tools/c-probes/q86_probe.c`](../tools/c-probes/q86_probe.c) (`PROVEN (Binary / Offline)`). The same model was accepted by the **live login server on 2026-12-01** (synthetic HWID, no `0x0C57 code 4`), so Patch 86 `|q=` is now `PROVEN (Binary + Live)`.

---

## 6. Device Token (`rog_shield\dev_token.bin`)

`rog_shield!0x3B0D0` reads an optional 104-byte file at `<game_dir>\rog_shield\dev_token.bin`:

```text
[0:8]     magic      5b d2 07 9e 31 c4 6a e8
[8:12]    version    u32le == 1
[12:16]   flags      u32le (bit 0 = "allowed", bit 1 = "as patched")
[16:24]   expiry     u64le Unix seconds (checked against GetSystemTimeAsFileTime)
[24:40]   hwid       16 ASCII hex chars (must match local login HWID from 0x3AC50)
[40:104]  signature  64-byte ECDSA P-256 (r || s) over SHA-256(token[0:40])
```

- Verified against static `ECS1` P-256 public key blob (`0x1012B1E0` Patch 70 / `0x10135288` Patch 86).
- **Client is read-only:** No shipped component (Patcher, Client, DLL, or `.thor` packages) creates `dev_token.bin`; it is a manual dev/GM artifact.
- **Not needed for login:** Its only observed runtime gate is `0x52311` (requires `bit 1` to open/rotate `rog_shield.log`). Without `dev_token.bin`, `rog_shield.log` is never opened and login succeeds normally.
