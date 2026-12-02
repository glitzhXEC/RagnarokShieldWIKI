# 01 — Rog Shield Architecture, Handshake & Record Layer

> **Status:** `PROVEN (Binary + Live)` across Baseline (`9e480bbd`), Patch 42 (`f492a0d4`), Patch 57 (`7e2c3890`), Patch 70 (`b1da3292`), and Patch 86 (`783a6b6f` — live handshake + login on 2026-12-01).
> **Patch 70 Critical Change:** Client hello changed from **32 bytes → 48 bytes** (`RSHS2` token appended). Server ignores bare 32-byte hellos.

---

## 1. Three-Layer Protocol Stack

Rog Shield wraps every Ragnarok Online TCP connection (Login, Char, and Map — each opens a fresh TCP connection and repeats all 3 layers):

```text
TCP Stream (Login :22093 -> Char :22592/:28313 -> Map :23684)
 └─ Layer 1: Handshake (X25519 + RSHS2 Client Token [Patch 70] + Server AEAD Tag)
     └─ Layer 2: Record Layer (RFC 8439 ChaCha20-Poly1305)
         frame = be32(plaintext_len + 16) || ciphertext || tag(16)
         └─ Layer 3: Application Plaintext
             ├─ Layer 3a: Attestation Frame (MUST be first sealed frame, c2s ctr=0)
             ├─ Layer 3b: 0x0C5x Control Plane & Raw RSHB/RSUP/RSMC/RSLP Answers
             └─ Layer 3c: Standard RO Packets (0x0064/0x0ACF, 0x0065, 0x0436, ...)
```

### Separation of Concerns (Why Handshake and Record Layer Are Not Redundant)

| Layer | Security Goal | State Required | Independent? |
|---|---|---|---|
| **Layer 1: Handshake** | Key agreement + server authenticity | Ephemeral private scalar, static `client_key`, `server_pub` | Transitions slot `state 0 → 1 → 2` |
| **Layer 2: Record Layer** | Confidentiality, integrity, anti-replay/reflection | `state == 2`, `c2s`/`s2c` 32 B keys, 64-bit send/recv counters | **Yes** — `seal()`/`unseal()` work on a synthetic `state=2` slot without ever calling `setup()`/`verify()` |
| **Layer 3a: Attestation** | Client/build authorization & HWID binding | `AttestKey`, `client_pub`, `server_pub`, 3 build hashes, `RoRe_Client.exe` slice `B` (Patch 70) | Pure application payload inside `c2s` frame 0 |

---

## 2. Layer 1 — Handshake

### 2.1 Client Hello

#### Patch 70+ (48 bytes — CURRENT)
```text
client_private  = 32-byte random scalar (ephemeral per TCP connection)
client_public   = X25519(client_private, basepoint=9)           # 32 bytes
shared1         = X25519(client_private, compiled_client_key)   # 32 bytes

A               = 865830d1385d27e87d516492bca9dd9c              # 16 bytes (Patch 70)
                  b22d47395bb0b857b7b7f8e58ed90e57              # 16 bytes (Patch 86 — rotated per build)
token           = HMAC-SHA256(A, "RSHS2" || client_public || shared1)[:16]

client_hello    = client_public || token                        # 48 bytes
```
- Sending the old 32-byte client hello (or a stale per-build Key `A`) causes silent timeout (no reply).

#### Patch 57 and Older (32 bytes — LEGACY)
```text
client_hello    = client_public                                 # 32 bytes
```

### 2.2 Server Hello (48 bytes — All Patches)
```text
server_public   = reply[0:32]
server_tag      = reply[32:48]
```

### 2.3 Key Agreement & HKDF-Expand Schedule

`compiled_client_key` is a static 32-byte Curve25519 **public point** embedded in `rog_shield.dll` (client never needs its private scalar):
```text
client_key = 8932edac188375553146a10690b0f5f40151341efd62647cafad74f1035fb008
```
*(Unchanged from Baseline through Patch 86, but always re-extract on new builds.)*

```text
shared1 = X25519(client_private, client_key)
shared2 = X25519(client_private, server_public)
# Both shared1 and shared2 must be non-zero

noise   = HMAC-SHA256(key = b"rog_shield-noise-nk-v1", data = shared1 || shared2)
c2s     = HMAC-SHA256(key = noise, data = b"rog_shield c2s\x01")
s2c     = HMAC-SHA256(key = noise, data = b"rog_shield s2c\x01")
```
> **Critical:** The trailing `0x01` byte is the RFC 5869 HKDF-Expand block counter. Omitting it produces wrong keys and fails server tag verification.

### 2.4 Server Tag Verification
`server_tag` is the 16-byte Poly1305 tag of an **empty-plaintext** ChaCha20-Poly1305 encryption under `s2c`:
```text
nonce      = 00 00 00 00 00 00 00 00 00 00 00 00    (12 zero bytes)
aad        = 01 00 00 00 00 00 00 00 00             (9 bytes: dir=0x01 || be64(0))
server_tag = ChaCha20-Poly1305(key=s2c, nonce=nonce, plaintext=b"", aad=aad)[-16:]
```
If `server_tag` mismatches, `verify()` zeroes the slot and sets `state = 0`.

### 2.5 In-Memory Key Masking (Patch 57+) — Exact Algorithm

After `verify()` succeeds the slot stores `c2s`/`s2c` **already masked**, and every `seal()`/`unseal()` calls a `key_mask` helper (`0x9E0F0` Patch 57, `0xF26F0` Patch 70, `0x0FB220` Patch 86) before using them. Reconstructed from the Patch 70 binary and confirmed against live Patch 86 RAM (`PROVEN (Binary + Live / decrypted)`, 2026-12-02):

- A per-slot **64-byte random mask** is produced with `BCryptGenRandom(NULL, buf, 0x40, BCRYPT_USE_SYSTEM_PREFERRED_RNG)` into a lazily allocated `0x3000`-byte buffer (`VirtualAlloc(0, 0x3000, MEM_COMMIT, PAGE_READWRITE)`) whose pointer lives at `[slot_array - 0x1C]` (`0x10B569D4` Patch 70 / `0x10B6928C` Patch 86, preferred-base VAs).
- Mask block for slot `i` is `buffer + i*0x40`.
- Every call toggles the stored key by the mask **delta**:

```text
stored_key[i] ^= new_mask[i] ^ old_mask[i]
# invariant: true_key = stored_key ^ current_mask
# c2s uses mask[0x00:0x20], s2c uses mask[0x20:0x40]
```

- The mask is regenerated only when the per-slot timestamp is at least 1000 ticks old, so it rotates roughly once per second while packets flow.
- `+0x08` (ephemeral private scalar) and `+0x28` (compiled `client_key`) are **zeroed** as soon as the keys are derived.

Consequences: a post-handshake dump yields **no private scalar**, and `+0x88`/`+0xA8` yield `stored_key`, not `true_key`. Recovering a live session requires the current mask block from the *same consistent* snapshot — procedure and validation in [`08-runtime-memory-and-key-recovery.md`](08-runtime-memory-and-key-recovery.md). This does not change the wire protocol.

---

## 3. Layer 2 — Record Layer (RFC 8439 ChaCha20-Poly1305)

### 3.1 Wire Frame Layout
```text
uint32be  total_len   = len(plaintext) + 16
uint8     ciphertext[len(plaintext)]
uint8     tag[16]     (Poly1305 tag — ALWAYS AT THE END)
```

### 3.2 Nonce, AAD & Counters

| Direction | Key | Direction Byte | Initial Counter | Counter Increment |
|---|---|---|---|---|
| Client → Server (`c2s`) | `c2s` (`slot+0x88`) | `0x00` | **`0`** | `+1` after every `seal` |
| Server → Client (`s2c`) | `s2c` (`slot+0xA8`) | `0x01` | **`1`** | `+1` after every `unseal` |

```text
nonce = b"\x00\x00\x00\x00" || be64(counter)      # 12 bytes
aad   = bytes([direction])  || be64(counter)      # 9 bytes
```
*(Server counter starts at `1` because counter `0` with `dir=0x01` was consumed by `server_tag` during handshake.)*

### 3.3 Reference Implementation (Python)

```python
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

def seal_frame(key: bytes, counter: int, direction: int, plaintext: bytes) -> bytes:
    nonce = b"\x00\x00\x00\x00" + counter.to_bytes(8, "big")
    aad   = bytes([direction]) + counter.to_bytes(8, "big")
    ct_tag = ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)
    return (len(plaintext) + 16).to_bytes(4, "big") + ct_tag

def open_frame(key: bytes, counter: int, direction: int, frame: bytes) -> bytes:
    total = int.from_bytes(frame[:4], "big")
    ct_tag = frame[4 : 4 + total]
    nonce = b"\x00\x00\x00\x00" + counter.to_bytes(8, "big")
    aad   = bytes([direction]) + counter.to_bytes(8, "big")
    return ChaCha20Poly1305(key).decrypt(nonce, ct_tag, aad)
```

---

## 4. DLL Session Slot State Machine

```text
[state 0: free]
   ── setup(sock, client_key, out) ──► [state 1: handshake begun]
                                         +0x08 ephemeral_priv (32)
                                         +0x28 client_key     (32)
                                         +0x48 client_pub     (32)
   ── verify(sock, server_hello48) ──► [state 2: keys ready]
                                         +0x68 server_pub     (32)
                                         +0x88 c2s_key        (32)
                                         +0xA8 s2c_key        (32)
                                         +0xC8 send_ctr = 0   (u64)
                                         +0xD0 recv_ctr = 1   (u64)
   ── seal() / unseal() ─────────────► [state 2: counter++ per frame]
```

**Slot Layout (Stride = `0x80F8`, unchanged across all patches):**

| Offset | Size | Field |
|---:|---:|---|
| `+0x00` | 4 | `socket` |
| `+0x04` | 4 | `state` (`0` free, `1` setup, `2` established) |
| `+0x08` | 32 | Ephemeral private scalar |
| `+0x28` | 32 | Compiled `client_key` point |
| `+0x48` | 32 | Client ephemeral public key |
| `+0x68` | 32 | Server ephemeral public key |
| `+0x88` | 32 | `c2s` key |
| `+0xA8` | 32 | `s2c` key |
| `+0xC8` | 8 | `send_counter` (u64, init `0`) |
| `+0xD0` | 8 | `recv_counter` (u64, init `1`) |
| `+0xD8` | `0x4000` | Receive wire buffer |
| `+0x40D8` | 4 | Receive wire length |
| `+0x40DC` | `0x4000` | Decrypted plaintext ring buffer |
| `+0x80E0` | 4 | Decrypted length |

> **Runtime caveats (measured on live Patch 86, 2026-12-02):**
> - The VAs above assume `ImageBase 0x10000000`. The real client may be **rebased**: a live `RSMC` reported `module_base = 0x68B30000`, so only the RVAs are portable (the live slot array was at `0x68B30000 + 0x0B692A8`).
> - After `verify()` a live slot shows `state = 2`, both public keys at `+0x48`/`+0x68`, masked keys at `+0x88`/`+0xA8` and live counters at `+0xC8`/`+0xD0` — but `+0x08` and `+0x28` read as all-zero. Do not plan a key dump around those two fields (§2.5).

---

## 5. Known-Answer Test Vectors (`PROVEN`)

### 5.1 Deterministic Handshake Vector
```text
client_private = 404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f
client_key     = 8932edac188375553146a10690b0f5f40151341efd62647cafad74f1035fb008
server_private = 808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f
server_public  = 493e82fc74464a59268817623d2053c5eb8e2cc4a988b4fee179ec6b010d531d

shared1        = b6bcd9d145f9d344cd283217c8bee66ba42eb355917075223bd77eded7fdec3e
shared2        = dcd77236231add34de0561c47859a65d304f2a8550e8df98df053cf5dfabea0b
noise          = be0a0ae652bda37041fb32737849a6155bfa57b0210572dee879f2c8a10b535a
c2s            = e113f4ac8c026a8dfb20c6847b0b0c4bfcf805ee8072f3aaa064d4de63cca703
s2c            = 0203587a5bef4691ef69aa5e85d8d0d2184383f50d341cbc9e6a11483691c7d5
server_tag     = 9d79d30fb07ffa690c9cf9afc50ee94a
```

### 5.2 Record Frame Vector (`c2s`, `counter=0`, `dir=0`)
```text
plaintext = "RECASE-HANDSHAKE-RECORD-VECTOR"  (30 bytes)
frame     = 0000002e
            861b2f6d6f11ebe8e0df54236172a816aa1c57c5856510a6d13230349f64  (ct, 30 B)
            eab599ef8332744449714a0cfaa86275                              (tag, 16 B)
```

### 5.3 Standalone Seal Vector (`key = 10..2f`, `counter=0`, `dir=0`)
```text
plaintext = "RECASE-RECORD-LAYER-PROBE"  (25 bytes)
frame     = 00000029
            5a5f5753bd37ccd6592905494fe02c5f602927f20b6ca5bc57            (ct, 25 B)
            d676ee238d05ba14b8b5dac8c162c62b                              (tag, 16 B)
```
