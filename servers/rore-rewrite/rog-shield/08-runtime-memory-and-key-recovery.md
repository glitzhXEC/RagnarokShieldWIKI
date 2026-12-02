# 08 — Runtime Memory & Session-Key Recovery (Live Client)

> **Status:** `PROVEN (Binary + Live / decrypted)` — 2026-12-02, real `RoRe_Client.exe` on Patch 86 (`783a6b6f`), map connection `35.186.213.204:23684`.
> **Purpose:** document how the live record-layer keys sit in memory, why the obvious `+0x08` read fails, and the exact procedure that recovered `c2s`/`s2c` and decrypted a real session.
> **Related:** [`01-architecture-and-protocol.md`](01-architecture-and-protocol.md) §2.5 (mask algorithm) and §4 (slot layout); [`03-control-plane-0c5x.md`](03-control-plane-0c5x.md) §7 (decrypted `0x0C5x` samples).

---

## 1. Why a naive memory dump does not work

`01` §4 lists the slot as `+0x08 ephemeral_priv`, `+0x28 client_key`, `+0x48 client_pub`,
`+0x68 server_pub`, `+0x88 c2s`, `+0xA8 s2c`. That layout is correct, but two fields are
gone by the time a connection is usable:

| Field | After `verify()` | Consequence |
|---|---|---|
| `+0x08` ephemeral private scalar | **zeroed** | Cannot recompute `shared1`/`shared2` from a dump |
| `+0x28` compiled `client_key` | **zeroed** (the static constant also does not appear anywhere in 8 GB of guest RAM) | Nothing to pair with a captured public key |
| `+0x88` / `+0xA8` | present but **masked** (`stored = true ^ mask64`) | `record_seal`/`record_unseal` key is not the stored bytes |

A live Patch 86 slot measured during a map session:

```text
+0x00 socket            +0x04 state = 2
+0x08 00…00 (32)        +0x28 00…00 (32)
+0x48 client_pub (32)   +0x68 server_pub (32)
+0x88 stored c2s (32)   +0xA8 stored s2c (32)
+0xC8 send_ctr (u64)    +0xD0 recv_ctr (u64)
```

The slot was located by searching for the session's `client_pub` (taken from the 48-byte
hello on the wire) and keeping the hit whose `+0x04 == 2` — wire/plaintext buffers also
contain the same public key and must be rejected by the state field.

---

## 2. The mask, as it is used

`key_mask` (see `01` §2.5) keeps a per-slot 64-byte block of `BCryptGenRandom` output and
toggles the stored keys by `new_mask ^ old_mask` on every call, so:

```text
true_c2s = stored_c2s ^ mask[0x00:0x20]
true_s2c = stored_s2c ^ mask[0x20:0x40]
```

The mask buffer is `VirtualAlloc(0, 0x3000)` → **page-aligned base**, 64 bytes per slot.
It rotates roughly once per second while traffic flows, so the stored key is a moving
target: a *single* dump only works if the slot and the mask block are read from the same
instant.

---

## 3. Recovery procedure (no VA→PA translation needed)

1. **Capture** the handshake and keep the client alive (the session keys never change for
   the life of the TCP connection).
2. **Freeze the guest** (VM suspend) so RAM, the slot and the mask block are a consistent
   snapshot. Read the `.vmem` directly on the host — this touches no process, so the
   shield's `PROCESS_VM_READ` / handle auditing is never triggered.
3. **Find the slot** by searching for `client_pub` and selecting `state == 2` (§1).
4. **Find the mask** without knowing any virtual address: scan every page-aligned 64-byte
   block and test its second half as a candidate `s2c` mask with a cryptographic oracle —
   the 16-byte `server_tag` the server sent in its hello (`01` §2.4):

   ```text
   ChaCha20-Poly1305(key = stored_s2c ^ cand[0x20:0x40],
                     nonce = 12×0x00, aad = 0x01 || be64(0), plaintext = "")
       [-16:] == server_tag          # 2^-128 false positive
   ```

5. **Unmask and verify**: `true_s2c` from the same block; `true_c2s` from `cand[0:0x20]`.
   The `c2s` key is confirmed by decrypting frame 0 — the attestation must come out as ASCII
   `<hwid>|1|<proof>|1|p=…`.

Because the check is cryptographic, a match is the real key regardless of offsets or build
particulars. A live run found the mask at one page-aligned address and both keys verified on
the first try.

Reference implementation: [`../tools/python/rog_runtime_keys.py`](../tools/python/rog_runtime_keys.py)

```powershell
python python\rog_runtime_keys.py --vmem <guest.vmem> --pub <client_pub_hex> --tag <server_tag_hex>
```

Always run it against a **suspended** image; on a live image the stored key can be read from one
mask generation and the mask block from the next, which is exactly why the first attempt fails.

---

## 4. Validation

The recovered keys decrypted a real, unmodified client session end to end:

- frame 0 (252 B) → `<hwid>|1|<64 hex proof>|1|p=<7 fields>|s=…|q=<32 hex>|sv=1|lp=1|…`
- server frames → `0x008E "RoRe Classic Rewrite"`, `0x0091 "prontera.gat"`, `0x0C59`
  character/map info, and normal RO gameplay packets.
- `0x0C54/0x0C58/0x0C5A/0x0C5B` questions and their `RSHB/RSUP/RSMC/RSLP` answers (field samples
  in `03` §7), all with `status = 0`.

If nonce/AAD/tag placement or the counters were wrong, nothing would decrypt; coherent RO
payloads are therefore proof that the record layer model in `01` §3 is correct.

---

## 5. Limits and cautions

- **Per connection.** Login, char and map each run their own handshake, so each needs its own
  slot. A login slot is freed when `0x0064` is answered, so login plaintext must be captured
  while that slot is alive.
- **Snapshot required.** The mask rotates ~1/s; reading a live (unfrozen) image can mix
  `stored` from one mask generation with the mask of another. Suspend, read, resume.
- **No key material in this wiki.** Recovered keys, the real HWID and the attestation `p=`
  values are intentionally not recorded (SCHEMA §1, Sanitization).
- **Read-only.** Nothing here requires writing to guest memory or touching the game process.

---

## 6. Rebased DLL (affects every absolute VA in this wiki)

The live client reported `RSMC kind=1 module_base = 0x68B30000` with `SizeOfImage = 0x1CBA000`.
The documented `ImageBase` is `0x10000000`, so the DLL was **rebased** in that process:
absolute VAs such as `slot_array 0x10B692A8` or the frame counter `0x1098BE6C` do not apply
live — use the RVAs and add the reported `module_base`. The slot search above works by
content precisely because the base is not fixed.

---

## 7. Open questions

1. ~~`RSLP` HMAC input~~ — **resolved 2026-12-02**: `K2 = HMAC-SHA256(AttestKey, "RS-LP-K2"||c2s||s2c)`,
   tag = `HMAC-SHA256(K2, "RS-LP-2"||cpub||spub||answer[0:84])`; verified 2/2 on live `RSLP` and recovered from
   `rog_shield!0x0FBE80` (the `"RS-LP-1"`/`AttestKey` form is the binary's unused sync branch). See `03` §5.4.
2. Whether the mask buffer size (`0x3000`) or the per-slot stride (`0x40`) changed in
   Patch 86 — the page-aligned scan makes this irrelevant for recovery, but the exact
   constants were only disassembled on Patch 70.
