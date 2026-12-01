/* ReCase native RoRe / Rog Shield protocol (C port of tools/rore_proto.py).
 *
 * Self-contained: SHA-256, HMAC, HKDF-Expand, ChaCha20-Poly1305 (RFC 8439),
 * X25519, and the RoRe handshake / record / attestation layer.
 * No OpenSSL, no DLL, no external dependency.
 */
#ifndef RORE_PROTO_H
#define RORE_PROTO_H

#include <stddef.h>
#include <stdint.h>

#define RORE_KEY_LEN 32
#define RORE_TAG_LEN 16
#define RORE_PUB_LEN 32
#define RORE_HASH_LEN 32
#define RORE_ATTEST_BLOCK_LEN 175
#define RORE_DIR_C2S 0
#define RORE_DIR_S2C 1

typedef struct {
    uint8_t c2s[32];
    uint8_t s2c[32];
    uint8_t shared1[32];
    uint8_t shared2[32];
    uint8_t noise[32];
} rore_keys;

/* --- primitives ---------------------------------------------------------- */
void rore_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
void rore_hmac_sha256(const uint8_t *key, size_t keylen,
                      const uint8_t *data, size_t len, uint8_t out[32]);
void rore_hkdf_expand(const uint8_t prk[32], const uint8_t *info,
                      size_t info_len, uint8_t *out, size_t out_len);
void rore_chacha20_xor(const uint8_t key[32], uint32_t counter,
                       const uint8_t nonce[12], const uint8_t *in,
                       uint8_t *out, size_t len);
void rore_poly1305(const uint8_t key[32], const uint8_t *msg, size_t len,
                   uint8_t tag[16]);
/* out must hold pt_len + 16 bytes (ciphertext || tag) */
int rore_aead_seal(const uint8_t key[32], const uint8_t nonce[12],
                   const uint8_t *aad, size_t aad_len,
                   const uint8_t *pt, size_t pt_len, uint8_t *out);
/* ct includes the trailing 16-byte tag; out holds ct_len - 16 bytes */
int rore_aead_open(const uint8_t key[32], const uint8_t nonce[12],
                   const uint8_t *aad, size_t aad_len,
                   const uint8_t *ct, size_t ct_len, uint8_t *out);
int rore_x25519(uint8_t out[32], const uint8_t scalar[32],
                const uint8_t point[32]);
void rore_x25519_base(uint8_t out[32], const uint8_t scalar[32]);

/* --- RoRe protocol ------------------------------------------------------- */
void rore_pub(const uint8_t priv[32], uint8_t out[32]);
void rore_derive_keys(const uint8_t client_priv[32],
                      const uint8_t client_key[32],
                      const uint8_t server_pub[32], rore_keys *keys);
void rore_server_hello_tag(const uint8_t s2c[32], uint8_t tag[16]);
/* out must hold 4 + len + 16 bytes; returns 4 + len + 16 */
size_t rore_seal_frame(const uint8_t key[32], uint64_t counter, int direction,
                       const uint8_t *plain, size_t len, uint8_t *out);
int rore_open_frame(const uint8_t key[32], uint64_t counter, int direction,
                    const uint8_t *frame, size_t frame_len, uint8_t *out,
                    size_t *out_len);
void rore_attest_proof(const uint8_t attest_key[32],
                       const uint8_t client_pub[32],
                       const uint8_t server_pub[32],
                       const uint8_t exe_hash[32], const uint8_t dll_hash[32],
                       const uint8_t grf_hash[32], uint8_t proof[32]);
size_t rore_attestation_plaintext(char *out, size_t cap,
                                  const uint8_t proof[32], const char *hwid,
                                  const char *parts, const char *s_byte);

/* --- per-build values read from rog_shield.dll --------------------------
 *
 * Patch 42 (build f492a0d4) makes AttestKey code-bound:
 *
 *   mode 1: key = table_a ^ table_b ^ sbox[idx]
 *   mode 2: key = table_a ^ table_b ^ sbox[idx] ^ sha256(.ggk with the
 *                  IMAGE_REL_BASED_HIGHLOW targets in that section zeroed)
 *
 * The tables, the mode byte and the code-bound section are located by the
 * same instruction patterns tools/rore_build.py uses, so a new shield build
 * only needs its file replaced.  All functions are offline: they read the
 * file, no LoadLibrary, no network.
 *
 * rore_sha256_file        - plain SHA-256 of a file (exe / grf hash)
 * rore_self_hash_from_dll - RSDHASH1 slot hash (dll hash the proof carries):
 *                           sha256(file with the 0x48-byte slot zeroed); the
 *                           slot stores expected = slot[40:72] ^ slot[8:40]
 * rore_attest_key_from_dll- AttestKey for this build (mode 1 or 2)
 * rore_attest_mode_from_dll - 0/1/2 build mode byte
 * rore_sha256_pe_range    - sha256 of `size` bytes at `rva` as they would be
 *                           mapped (file-backed bytes; zero for uninitialised)
 * rore_pe_image_info      - ImageBase and SizeOfImage of a PE32 file
 *
 * Return 1 on success, 0 on failure (unknown layout / stale slot / I/O).
 */
int rore_sha256_file(const char *path, uint8_t out[32]);
int rore_self_hash_from_dll(const char *path, uint8_t out[32]);
int rore_attest_key_from_dll(const char *path, uint8_t out[32]);
int rore_attest_mode_from_dll(const char *path, int *mode);
int rore_sha256_pe_range(const char *path, uint32_t rva, uint32_t size,
                         uint8_t out[32]);
int rore_pe_image_info(const char *path, uint32_t *image_base,
                       uint32_t *image_size);

/* --- 0x0C5x challenge answers (build f492a0d4) ---------------------------
 *
 * All three are plaintext payloads carried inside the sealed record layer;
 * they are not RO packets.  Every MAC uses the per-build AttestKey plus the
 * two handshake public keys.
 *
 *   heartbeat (0x0C54): "RSHB" + challenge(16) + HMAC("RS-HB-1" ...)  = 52 B
 *   unitpos   (0x0C58): "RSUP" + ... + HMAC("RS-UP-1", body[0:68])   = 100 B
 *   memcheck  (0x0C5A): "RSMC" + ... + HMAC("RS-MC-1", body[0:84])   = 116 B
 *
 * memcheck body (all little-endian):
 *   [0:4] RSMC   [4:8] seq   [8] kind   [9] status (0 ok / 1 default / 2 no mod / 3 read fail)
 *   [10:12] zero [12:16] rva [16:20] size (<= 0x1000)
 *   [20:24] module base  [24:28] module SizeOfImage
 *   [28:44] nonce [44:76] sha256(module_base + rva, size)
 *   [76:80] flags (1 d3d9, 2 ddraw, 4 visible window, 8 iconic)
 *   [80:84] elapsed ms
 * `rore_memcheck_answer` only builds the packet; the caller supplies the
 * digest (use rore_sha256_pe_range on the module file for kind 0/1).
 * Evidence 2026-11-17: the server accepted module base/image size/status as
 * sent (kind=1 digest from the exe also passed), so seq, HMAC, flags and timing
 * are the enforced fields. Keep kind=0 digests truthful; a negative test for a
 * wrong kind=0 digest is still missing.
 */
size_t rore_heartbeat_answer(const uint8_t attest_key[32],
                             const uint8_t client_pub[32],
                             const uint8_t server_pub[32],
                             const uint8_t challenge[16],
                             const uint8_t exe_hash[32],
                             const uint8_t dll_hash[32],
                             const uint8_t grf_hash[32], uint8_t out[52]);
size_t rore_unitpos_answer(const uint8_t attest_key[32],
                           const uint8_t client_pub[32],
                           const uint8_t server_pub[32], uint32_t question_id,
                           uint32_t unit_id, const uint8_t nonce[16],
                           uint8_t status, uint32_t elapsed_ms,
                           uint32_t counter, uint8_t out[100]);
size_t rore_memcheck_answer(const uint8_t attest_key[32],
                            const uint8_t client_pub[32],
                            const uint8_t server_pub[32], uint32_t seq,
                            uint8_t kind, uint8_t status, uint32_t rva,
                            uint32_t size, uint32_t module_base,
                            uint32_t image_size, const uint8_t nonce[16],
                            const uint8_t digest[32], uint32_t flags,
                            uint32_t elapsed_ms, uint8_t out[116]);

/* --- misc --------------------------------------------------------------- */
int rore_hex_decode(const char *hex, uint8_t *out, size_t cap);
void rore_hex_encode(const uint8_t *in, size_t len, char *out);

#endif /* RORE_PROTO_H */
