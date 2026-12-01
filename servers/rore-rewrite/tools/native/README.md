# native/ — C port of `../python/rore_proto.py`

> **Patch 70 / 86 note (2026-12-01):** this C port is still patch-57 era. It does
> not build the 48 B `RSHS2` hello or `|sv=1` / `|q=` attestation fields. Do not
> use it against the live server until [`patch-70-b1da3292.md`](../../rog-shield/patches/patch-70-b1da3292.md)
> and [`patch-86-783a6b6f.md`](../../rog-shield/patches/patch-86-783a6b6f.md) are ported here.

Self-contained implementation of the RoRe / Rog Shield client protocol. No DLL,
no OpenSSL, no third-party library.

## Build

```powershell
cd servers\rore-rewrite\tools\native
.\build.bat
```

`build.bat` calls `vcvars64.bat` and then:

```bat
cl /nologo /O2 /W3 rore_proto.c rore_proto_cli.c /Fe:rore_proto.exe /link ws2_32.lib
```

## Test

```powershell
.\rore_proto.exe --selftest
```

`--selftest` checks known-answer vectors:

- SHA-256 / HMAC-SHA256
- RFC 8439 ChaCha20 block, Poly1305, and AEAD tag
- X25519 public keys and shared secrets
- RoRe KDF (`shared1/shared2/noise/c2s/s2c`)
- server hello tag
- record frames (`c2s` counter 0, `s2c` counter 1)
- attestation proof

`rore_native_test.py` runs the native client against the pure-Python server and
compares the attestation proof and the record layer in both directions.

## Per-build values (patch 42+)

```powershell
.\rore_proto.exe --build <CLIENT_DIR>\rog_shield.dll <CLIENT_DIR>\RoRe_Client.exe <CLIENT_DIR>\rog_shield.grf
```

Offline, no `LoadLibrary`, no network. It prints:

- `mode` — AttestKey mode byte (1 = static tables, 2 = code-bound)
- `attest_key` — mode 1 `table_a ^ table_b ^ sbox[idx]`; mode 2 also XORs
  `sha256(.ggk with HIGHLOW relocation targets zeroed)`
- `dll_hash` — `RSDHASH1` self-hash: `sha256(file with the 0x48-byte slot
  zeroed)`; the slot stores `expected = slot[40:72] ^ slot[8:40]`
- `exe_hash` / `grf_hash` — plain SHA-256 of those files

The finders mirror `../python/rore_build.py` (instruction patterns, not hard-coded
RVAs), so replacing the game files is enough for a new shield build.

Historical sample output (Patch 42 `f492a0d4`; Patch 70/86 derive their own keys):

```
mode       2
attest_key 4577944a42f8966eef6634e84342a7c822508688263d8789ddfbbecbc50c209a
dll_hash   3e97db89cf49f8b753bbb2afa047af8dc368cf506413fe7ec90f5c3436217de4
exe_hash   c867872634ca3401cefed53531d515d264b8df166e1d6d594e527c62d913d730
grf_hash   741f84fbd81a10508cf862afd2ead7aef593e8518d0264f29d7c0134531608a2
```

## Socket client

```powershell
.\rore_proto.exe --client 127.0.0.1 54321 [client-priv-hex] `
    --dll <CLIENT_DIR>\rog_shield.dll --exe <CLIENT_DIR>\RoRe_Client.exe --grf <CLIENT_DIR>\rog_shield.grf
```

With `--dll` the client derives AttestKey (mode 1/2) and the dll hash from the
installed build; without it the legacy 9e480bbd constants are used (only good
for the offline vectors). `--exe` / `--grf` re-hash those files. The client:

1. sends its 32-byte X25519 public key
2. verifies the 48-byte server hello tag
3. derives `c2s`/`s2c`
4. sends the attestation record (counter 0)
5. decrypts one server frame (counter 1) and prints it
6. sends `RECASE-NATIVE-CLIENT-OK` (counter 1)

## Challenge answers

`rore_heartbeat_answer`, `rore_unitpos_answer` and `rore_memcheck_answer` build
the plaintext payloads for `0x0C54` / `0x0C58` / `0x0C5A`. They are transport
data inside the sealed record layer, not RO packets. The memcheck body layout
([0:4] magic, [4:8] seq, [8] kind, [9] status, [12:16] rva, [16:20] size,
[20:24] module base, [24:28] SizeOfImage, [28:44] nonce, [44:76] SHA-256,
[76:80] flags, [80:84] elapsed, [84:116] HMAC) is documented in
[`../../rog-shield/03-control-plane-0c5x.md`](../../rog-shield/03-control-plane-0c5x.md);
`rore_sha256_pe_range` produces the digest from a PE file for kind 0 (exe) or kind 1 (shield).

## API

See `rore_proto.h`. The main entry points mirror `../python/rore_proto.py`:

| C | Python |
|---|---|
| `rore_pub` | `pub` |
| `rore_x25519` | `dh` |
| `rore_derive_keys` | `derive_keys` |
| `rore_server_hello_tag` | `server_hello_tag` |
| `rore_seal_frame` / `rore_open_frame` | `seal_frame` / `open_frame` |
| `rore_attest_proof` | `attest_proof` |
| `rore_attestation_plaintext` | `attestation_plaintext` |
| `rore_attest_key_from_dll` | `rore_build.attest_key_from_dll` |
| `rore_self_hash_from_dll` | `rore_build.self_hash_from_dll` |
| `rore_heartbeat_answer` | `heartbeat_answer` |
| `rore_unitpos_answer` | `unitpos_answer` |
| `rore_memcheck_answer` | `memcheck_answer` |
| `rore_sha256_pe_range` | `rore_build.client_image(...).sha256_at` |

## Notes

- `rore_proto.exe` is the built artifact; it is not needed by the OpenKore
  proxy path (`../python/rore_proxy3.py` still uses the Python reference).
- The port is the crypto/record/attestation/challenge core only. RO packet
  parsing and the three-listener proxy remain in Python.
- This revision was edited offline and was **not** rebuilt in the analysis
  session; run `native\build.bat` and `--selftest` before using the exe.
