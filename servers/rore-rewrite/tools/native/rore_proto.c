/* ReCase native RoRe / Rog Shield protocol — implementation. */
#define _CRT_SECURE_NO_WARNINGS
#include "rore_proto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ======================================================================= */
/* byte helpers                                                             */
/* ======================================================================= */
static uint32_t rd32le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}
static void wr32le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}
static uint32_t rd32be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static void wr32be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}
static uint64_t rd64be(const uint8_t *p) {
    return ((uint64_t)rd32be(p) << 32) | rd32be(p + 4);
}
static void wr64be(uint8_t *p, uint64_t v) {
    wr32be(p, (uint32_t)(v >> 32));
    wr32be(p + 4, (uint32_t)v);
}
static void wr64le(uint8_t *p, uint64_t v) {
    wr32le(p, (uint32_t)v);
    wr32le(p + 4, (uint32_t)(v >> 32));
}
static int ct_equal(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t d = 0;
    size_t i;
    for (i = 0; i < n; i++) d |= (uint8_t)(a[i] ^ b[i]);
    return d == 0;
}

/* ======================================================================= */
/* SHA-256                                                                  */
/* ======================================================================= */
typedef struct {
    uint32_t h[8];
    uint64_t total;
    uint8_t buf[64];
    size_t fill;
} sha256_ctx;

static const uint32_t SHA_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu,
    0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u,
    0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u,
    0xc19bf174u, 0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau, 0x983e5152u,
    0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
    0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu,
    0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u,
    0xd6990624u, 0xf40e3585u, 0x106aa070u, 0x19a4c116u, 0x1e376c08u,
    0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu,
    0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};

static uint32_t rotr32(uint32_t x, int n) {
    return (x >> n) | (x << (32 - n));
}

static void sha256_block(sha256_ctx *c, const uint8_t *p) {
    uint32_t w[64], a, b, cc, d, e, f, g, h, t1, t2;
    int i;
    for (i = 0; i < 16; i++) w[i] = rd32be(p + 4 * i);
    for (i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^
                      (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^
                      (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3];
    e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];
    for (i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & cc) ^ (b & cc);
        t1 = h + S1 + ch + SHA_K[i] + w[i];
        t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = cc; cc = b; b = a; a = t1 + t2;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
    c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}

static void sha256_init(sha256_ctx *c) {
    c->h[0] = 0x6a09e667u; c->h[1] = 0xbb67ae85u;
    c->h[2] = 0x3c6ef372u; c->h[3] = 0xa54ff53au;
    c->h[4] = 0x510e527fu; c->h[5] = 0x9b05688cu;
    c->h[6] = 0x1f83d9abu; c->h[7] = 0x5be0cd19u;
    c->total = 0;
    c->fill = 0;
}

static void sha256_update(sha256_ctx *c, const uint8_t *p, size_t n) {
    c->total += n;
    while (n) {
        size_t take = 64 - c->fill;
        if (take > n) take = n;
        memcpy(c->buf + c->fill, p, take);
        c->fill += take;
        p += take;
        n -= take;
        if (c->fill == 64) {
            sha256_block(c, c->buf);
            c->fill = 0;
        }
    }
}

static void sha256_final(sha256_ctx *c, uint8_t out[32]) {
    uint64_t bits = c->total * 8;
    uint8_t pad[72];
    size_t padlen;
    int i;
    pad[0] = 0x80;
    padlen = (c->fill < 56) ? (56 - c->fill) : (120 - c->fill);
    memset(pad + 1, 0, padlen - 1);
    sha256_update(c, pad, padlen);
    wr64be(pad, bits);
    sha256_update(c, pad, 8);
    for (i = 0; i < 8; i++) wr32be(out + 4 * i, c->h[i]);
    memset(c, 0, sizeof(*c));
}

void rore_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    sha256_ctx c;
    sha256_init(&c);
    sha256_update(&c, data, len);
    sha256_final(&c, out);
}

void rore_hmac_sha256(const uint8_t *key, size_t keylen,
                      const uint8_t *data, size_t len, uint8_t out[32]) {
    uint8_t k[64], ipad[64], opad[64], inner[32];
    sha256_ctx c;
    size_t i;
    memset(k, 0, sizeof(k));
    if (keylen > 64) {
        rore_sha256(key, keylen, k);
    } else {
        memcpy(k, key, keylen);
    }
    for (i = 0; i < 64; i++) {
        ipad[i] = (uint8_t)(k[i] ^ 0x36);
        opad[i] = (uint8_t)(k[i] ^ 0x5c);
    }
    sha256_init(&c);
    sha256_update(&c, ipad, 64);
    sha256_update(&c, data, len);
    sha256_final(&c, inner);
    sha256_init(&c);
    sha256_update(&c, opad, 64);
    sha256_update(&c, inner, 32);
    sha256_final(&c, out);
    memset(k, 0, sizeof(k));
}

void rore_hkdf_expand(const uint8_t prk[32], const uint8_t *info,
                      size_t info_len, uint8_t *out, size_t out_len) {
    uint8_t t[32], in[512];
    size_t tlen = 0, done = 0;
    uint8_t counter = 1;
    if (info_len > sizeof(in) - 33 || out_len > 255 * 32) {
        memset(out, 0, out_len);
        return;
    }
    while (done < out_len) {
        size_t n = 0, take;
        memcpy(in + n, t, tlen); n += tlen;
        memcpy(in + n, info, info_len); n += info_len;
        in[n++] = counter;
        rore_hmac_sha256(prk, 32, in, n, t);
        tlen = 32;
        take = out_len - done;
        if (take > 32) take = 32;
        memcpy(out + done, t, take);
        done += take;
        counter++;
    }
    memset(t, 0, sizeof(t));
    memset(in, 0, sizeof(in));
}

/* ======================================================================= */
/* ChaCha20 (RFC 8439)                                                      */
/* ======================================================================= */
static uint32_t rotl32(uint32_t x, int n) {
    return (x << n) | (x >> (32 - n));
}
#define QR(a, b, c, d)            \
    do {                          \
        a += b; d ^= a; d = rotl32(d, 16); \
        c += d; b ^= c; b = rotl32(b, 12); \
        a += b; d ^= a; d = rotl32(d, 8);  \
        c += d; b ^= c; b = rotl32(b, 7);  \
    } while (0)

static void chacha20_block(const uint8_t key[32], uint32_t counter,
                           const uint8_t nonce[12], uint8_t out[64]) {
    uint32_t s[16], x[16];
    int i;
    s[0] = 0x61707865u; s[1] = 0x3320646eu;
    s[2] = 0x79622d32u; s[3] = 0x6b206574u;
    for (i = 0; i < 8; i++) s[4 + i] = rd32le(key + 4 * i);
    s[12] = counter;
    s[13] = rd32le(nonce + 0);
    s[14] = rd32le(nonce + 4);
    s[15] = rd32le(nonce + 8);
    memcpy(x, s, sizeof(x));
    for (i = 0; i < 10; i++) {
        QR(x[0], x[4], x[8], x[12]);
        QR(x[1], x[5], x[9], x[13]);
        QR(x[2], x[6], x[10], x[14]);
        QR(x[3], x[7], x[11], x[15]);
        QR(x[0], x[5], x[10], x[15]);
        QR(x[1], x[6], x[11], x[12]);
        QR(x[2], x[7], x[8], x[13]);
        QR(x[3], x[4], x[9], x[14]);
    }
    for (i = 0; i < 16; i++) wr32le(out + 4 * i, x[i] + s[i]);
    memset(x, 0, sizeof(x));
}
#undef QR

void rore_chacha20_xor(const uint8_t key[32], uint32_t counter,
                       const uint8_t nonce[12], const uint8_t *in,
                       uint8_t *out, size_t len) {
    uint8_t block[64];
    while (len) {
        size_t i, take = len > 64 ? 64 : len;
        chacha20_block(key, counter, nonce, block);
        for (i = 0; i < take; i++) out[i] = (uint8_t)(in[i] ^ block[i]);
        in += take; out += take; len -= take; counter++;
    }
    memset(block, 0, sizeof(block));
}

/* ======================================================================= */
/* Poly1305 (5 x 26-bit limbs)                                              */
/* ======================================================================= */
typedef struct {
    uint32_t r[5], h[5], pad[4];
} poly1305_state;

static void poly1305_init(poly1305_state *st, const uint8_t key[32]) {
    st->r[0] = rd32le(key + 0) & 0x3ffffffu;
    st->r[1] = (rd32le(key + 3) >> 2) & 0x3ffff03u;
    st->r[2] = (rd32le(key + 6) >> 4) & 0x3ffc0ffu;
    st->r[3] = (rd32le(key + 9) >> 6) & 0x3f03fffu;
    st->r[4] = (rd32le(key + 12) >> 8) & 0x00fffffu;
    st->h[0] = st->h[1] = st->h[2] = st->h[3] = st->h[4] = 0;
    st->pad[0] = rd32le(key + 16);
    st->pad[1] = rd32le(key + 20);
    st->pad[2] = rd32le(key + 24);
    st->pad[3] = rd32le(key + 28);
}

static void poly1305_blocks(poly1305_state *st, const uint8_t *m,
                            uint32_t hibit) {
    uint32_t r0 = st->r[0], r1 = st->r[1], r2 = st->r[2], r3 = st->r[3],
             r4 = st->r[4];
    uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
    uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3],
             h4 = st->h[4];
    uint64_t d0, d1, d2, d3, d4;
    uint32_t c;

    h0 += rd32le(m + 0) & 0x3ffffffu;
    h1 += (rd32le(m + 3) >> 2) & 0x3ffffffu;
    h2 += (rd32le(m + 6) >> 4) & 0x3ffffffu;
    h3 += (rd32le(m + 9) >> 6) & 0x3ffffffu;
    h4 += (rd32le(m + 12) >> 8) | hibit;

    d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 +
         (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
    d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 +
         (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
    d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 +
         (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
    d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 +
         (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
    d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 +
         (uint64_t)h3 * r1 + (uint64_t)h4 * r0;

    c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffffu;
    d1 += c; c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffffu;
    d2 += c; c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffffu;
    d3 += c; c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffffu;
    d4 += c; c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffffu;
    h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffffu; h1 += c;

    st->h[0] = h0; st->h[1] = h1; st->h[2] = h2;
    st->h[3] = h3; st->h[4] = h4;
}

static void poly1305_finish(poly1305_state *st, uint8_t tag[16]) {
    uint32_t h0, h1, h2, h3, h4, g0, g1, g2, g3, g4, c, mask;
    uint64_t f;

    h0 = st->h[0]; h1 = st->h[1]; h2 = st->h[2];
    h3 = st->h[3]; h4 = st->h[4];

    c = h1 >> 26; h1 &= 0x3ffffffu; h2 += c;
    c = h2 >> 26; h2 &= 0x3ffffffu; h3 += c;
    c = h3 >> 26; h3 &= 0x3ffffffu; h4 += c;
    c = h4 >> 26; h4 &= 0x3ffffffu; h0 += c * 5;
    c = h0 >> 26; h0 &= 0x3ffffffu; h1 += c;

    g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffffu;
    g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffffu;
    g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffffu;
    g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffffu;
    g4 = h4 + c - (1u << 26);

    mask = (g4 >> 31) - 1;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    h0 = (h0 | (h1 << 26)) & 0xffffffffu;
    h1 = ((h1 >> 6) | (h2 << 20)) & 0xffffffffu;
    h2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffffu;
    h3 = ((h3 >> 18) | (h4 << 8)) & 0xffffffffu;

    f = (uint64_t)h0 + st->pad[0]; h0 = (uint32_t)f;
    f = (uint64_t)h1 + st->pad[1] + (f >> 32); h1 = (uint32_t)f;
    f = (uint64_t)h2 + st->pad[2] + (f >> 32); h2 = (uint32_t)f;
    f = (uint64_t)h3 + st->pad[3] + (f >> 32); h3 = (uint32_t)f;

    wr32le(tag + 0, h0);
    wr32le(tag + 4, h1);
    wr32le(tag + 8, h2);
    wr32le(tag + 12, h3);
    memset(st, 0, sizeof(*st));
}

void rore_poly1305(const uint8_t key[32], const uint8_t *msg, size_t len,
                   uint8_t tag[16]) {
    poly1305_state st;
    poly1305_init(&st, key);
    while (len >= 16) {
        poly1305_blocks(&st, msg, 1u << 24);
        msg += 16;
        len -= 16;
    }
    if (len) {
        uint8_t last[16];
        memset(last, 0, sizeof(last));
        memcpy(last, msg, len);
        last[len] = 1;
        poly1305_blocks(&st, last, 0);
    }
    poly1305_finish(&st, tag);
}

/* ======================================================================= */
/* ChaCha20-Poly1305 AEAD (RFC 8439)                                        */
/* ======================================================================= */
static void aead_mac_data(uint8_t *out, const uint8_t *aad, size_t aad_len,
                          const uint8_t *ct, size_t ct_len) {
    size_t n = 0;
    size_t pad;
    memcpy(out + n, aad, aad_len); n += aad_len;
    pad = (16 - (aad_len & 15)) & 15;
    memset(out + n, 0, pad); n += pad;
    memcpy(out + n, ct, ct_len); n += ct_len;
    pad = (16 - (ct_len & 15)) & 15;
    memset(out + n, 0, pad); n += pad;
    wr64le(out + n, (uint64_t)aad_len); n += 8;
    wr64le(out + n, (uint64_t)ct_len); n += 8;
}

int rore_aead_seal(const uint8_t key[32], const uint8_t nonce[12],
                   const uint8_t *aad, size_t aad_len,
                   const uint8_t *pt, size_t pt_len, uint8_t *out) {
    uint8_t block0[64], otk[32], *mac;
    size_t mac_len = aad_len + ((16 - (aad_len & 15)) & 15) + pt_len +
                     ((16 - (pt_len & 15)) & 15) + 16;
    chacha20_block(key, 0, nonce, block0);
    memcpy(otk, block0, 32);
    rore_chacha20_xor(key, 1, nonce, pt, out, pt_len);
    mac = (uint8_t *)malloc(mac_len ? mac_len : 1);
    if (!mac) return 0;
    aead_mac_data(mac, aad, aad_len, out, pt_len);
    rore_poly1305(otk, mac, mac_len, out + pt_len);
    free(mac);
    memset(block0, 0, sizeof(block0));
    memset(otk, 0, sizeof(otk));
    return 1;
}

int rore_aead_open(const uint8_t key[32], const uint8_t nonce[12],
                   const uint8_t *aad, size_t aad_len,
                   const uint8_t *ct, size_t ct_len, uint8_t *out) {
    uint8_t block0[64], otk[32], tag[16], *mac;
    size_t pt_len, mac_len;
    if (ct_len < 16) return 0;
    pt_len = ct_len - 16;
    mac_len = aad_len + ((16 - (aad_len & 15)) & 15) + pt_len +
              ((16 - (pt_len & 15)) & 15) + 16;
    chacha20_block(key, 0, nonce, block0);
    memcpy(otk, block0, 32);
    mac = (uint8_t *)malloc(mac_len ? mac_len : 1);
    if (!mac) return 0;
    aead_mac_data(mac, aad, aad_len, ct, pt_len);
    rore_poly1305(otk, mac, mac_len, tag);
    free(mac);
    if (!ct_equal(tag, ct + pt_len, 16)) {
        memset(block0, 0, sizeof(block0));
        memset(otk, 0, sizeof(otk));
        return 0;
    }
    rore_chacha20_xor(key, 1, nonce, ct, out, pt_len);
    memset(block0, 0, sizeof(block0));
    memset(otk, 0, sizeof(otk));
    return 1;
}

/* ======================================================================= */
/* X25519 (TweetNaCl-compatible 16x16-bit limbs)                            */
/* ======================================================================= */
typedef int64_t gf[16];

static const gf GF_121665 = {0xDB41, 1};

static void car25519(gf o) {
    int i;
    int64_t c;
    for (i = 0; i < 16; i++) {
        o[i] += (int64_t)1 << 16;
        c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c << 16;
    }
}
static void sel25519(gf p, gf q, int b) {
    int64_t t, i, c = ~(int64_t)(b - 1);
    for (i = 0; i < 16; i++) {
        t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}
static void pack25519(uint8_t *o, const gf n) {
    int i, j, b;
    gf m, t;
    for (i = 0; i < 16; i++) t[i] = n[i];
    car25519(t); car25519(t); car25519(t);
    for (j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        b = (int)((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        sel25519(t, m, 1 - b);
    }
    for (i = 0; i < 16; i++) {
        o[2 * i] = (uint8_t)(t[i] & 0xff);
        o[2 * i + 1] = (uint8_t)(t[i] >> 8);
    }
}
static void unpack25519(gf o, const uint8_t *n) {
    int i;
    for (i = 0; i < 16; i++)
        o[i] = n[2 * i] + ((int64_t)n[2 * i + 1] << 8);
    o[15] &= 0x7fff;
}
static void gf_add(gf o, const gf a, const gf b) {
    int i;
    for (i = 0; i < 16; i++) o[i] = a[i] + b[i];
}
static void gf_sub(gf o, const gf a, const gf b) {
    int i;
    for (i = 0; i < 16; i++) o[i] = a[i] - b[i];
}
static void gf_mul(gf o, const gf a, const gf b) {
    int64_t i, j, t[31];
    for (i = 0; i < 31; i++) t[i] = 0;
    for (i = 0; i < 16; i++)
        for (j = 0; j < 16; j++) t[i + j] += a[i] * b[j];
    for (i = 0; i < 15; i++) t[i] += 38 * t[i + 16];
    for (i = 0; i < 16; i++) o[i] = t[i];
    car25519(o);
    car25519(o);
}
static void gf_sq(gf o, const gf a) { gf_mul(o, a, a); }
static void gf_inv(gf o, const gf i) {
    gf c;
    int a;
    for (a = 0; a < 16; a++) c[a] = i[a];
    for (a = 253; a >= 0; a--) {
        gf_sq(c, c);
        if (a != 2 && a != 4) gf_mul(c, c, i);
    }
    for (a = 0; a < 16; a++) o[a] = c[a];
}
static void gf_cswap(gf p, gf q, int b) { sel25519(p, q, b); }

int rore_x25519(uint8_t out[32], const uint8_t scalar[32],
                const uint8_t point[32]) {
    uint8_t z[32];
    gf x, a, b, c, d, e, f;
    int i, r;
    for (i = 0; i < 31; i++) z[i] = scalar[i];
    z[31] = (uint8_t)((scalar[31] & 127) | 64);
    z[0] &= 248;
    unpack25519(x, point);
    for (i = 0; i < 16; i++) {
        b[i] = x[i];
        c[i] = 0;
        d[i] = 0;
        a[i] = 0;
    }
    a[0] = 1;
    d[0] = 1;
    for (i = 254; i >= 0; --i) {
        r = (z[i >> 3] >> (i & 7)) & 1;
        gf_cswap(a, b, r);
        gf_cswap(c, d, r);
        gf_add(e, a, c);
        gf_sub(a, a, c);
        gf_add(c, b, d);
        gf_sub(b, b, d);
        gf_sq(d, e);
        gf_sq(f, a);
        gf_mul(a, c, a);
        gf_mul(c, b, e);
        gf_add(e, a, c);
        gf_sub(a, a, c);
        gf_sq(b, a);
        gf_sub(c, d, f);
        gf_mul(a, c, GF_121665);
        gf_add(a, a, d);
        gf_mul(c, c, a);
        gf_mul(a, d, f);
        gf_mul(d, b, x);
        gf_sq(b, e);
        gf_cswap(a, b, r);
        gf_cswap(c, d, r);
    }
    gf_inv(c, c);
    gf_mul(a, a, c);
    pack25519(out, a);
    memset(z, 0, sizeof(z));
    memset(x, 0, sizeof(x));
    memset(a, 0, sizeof(a));
    memset(b, 0, sizeof(b));
    memset(c, 0, sizeof(c));
    memset(d, 0, sizeof(d));
    memset(e, 0, sizeof(e));
    memset(f, 0, sizeof(f));
    return 1;
}

void rore_x25519_base(uint8_t out[32], const uint8_t scalar[32]) {
    uint8_t base[32];
    memset(base, 0, sizeof(base));
    base[0] = 9;
    rore_x25519(out, scalar, base);
}

/* ======================================================================= */
/* RoRe protocol                                                           */
/* ======================================================================= */
#define LABEL_NOISE "rog_shield-noise-nk-v1"
#define LABEL_C2S "rog_shield c2s"
#define LABEL_S2C "rog_shield s2c"

void rore_pub(const uint8_t priv[32], uint8_t out[32]) {
    rore_x25519_base(out, priv);
}

void rore_derive_keys(const uint8_t client_priv[32],
                      const uint8_t client_key[32],
                      const uint8_t server_pub[32], rore_keys *keys) {
    uint8_t cat[64];
    rore_x25519(keys->shared1, client_priv, client_key);
    rore_x25519(keys->shared2, client_priv, server_pub);
    memcpy(cat, keys->shared1, 32);
    memcpy(cat + 32, keys->shared2, 32);
    rore_hmac_sha256((const uint8_t *)LABEL_NOISE, sizeof(LABEL_NOISE) - 1,
                     cat, 64, keys->noise);
    rore_hkdf_expand(keys->noise, (const uint8_t *)LABEL_C2S,
                     sizeof(LABEL_C2S) - 1, keys->c2s, 32);
    rore_hkdf_expand(keys->noise, (const uint8_t *)LABEL_S2C,
                     sizeof(LABEL_S2C) - 1, keys->s2c, 32);
    memset(cat, 0, sizeof(cat));
}

void rore_server_hello_tag(const uint8_t s2c[32], uint8_t tag[16]) {
    uint8_t nonce[12], aad[9];
    memset(nonce, 0, sizeof(nonce));
    memset(aad, 0, sizeof(aad));
    aad[0] = 0x01;
    rore_aead_seal(s2c, nonce, aad, sizeof(aad), NULL, 0, tag);
}

static void rore_nonce(uint8_t nonce[12], uint64_t counter) {
    memset(nonce, 0, 4);
    wr64be(nonce + 4, counter);
}
static void rore_aad(uint8_t aad[9], uint64_t counter, int direction) {
    aad[0] = (uint8_t)direction;
    wr64be(aad + 1, counter);
}

size_t rore_seal_frame(const uint8_t key[32], uint64_t counter, int direction,
                       const uint8_t *plain, size_t len, uint8_t *out) {
    uint8_t nonce[12], aad[9];
    rore_nonce(nonce, counter);
    rore_aad(aad, counter, direction);
    wr32be(out, (uint32_t)(len + 16));
    rore_aead_seal(key, nonce, aad, sizeof(aad), plain, len, out + 4);
    return len + 20;
}

int rore_open_frame(const uint8_t key[32], uint64_t counter, int direction,
                    const uint8_t *frame, size_t frame_len, uint8_t *out,
                    size_t *out_len) {
    uint32_t total;
    uint8_t nonce[12], aad[9];
    if (frame_len < 20) return 0;
    total = rd32be(frame);
    if ((size_t)total + 4 != frame_len || total < 16) return 0;
    rore_nonce(nonce, counter);
    rore_aad(aad, counter, direction);
    if (!rore_aead_open(key, nonce, aad, sizeof(aad), frame + 4, total, out))
        return 0;
    *out_len = total - 16;
    return 1;
}

void rore_attest_proof(const uint8_t attest_key[32],
                       const uint8_t client_pub[32],
                       const uint8_t server_pub[32],
                       const uint8_t exe_hash[32], const uint8_t dll_hash[32],
                       const uint8_t grf_hash[32], uint8_t proof[32]) {
    static const uint8_t salt[11] = {'R','S','-','A','T','T','E','S','T','-','1'};
    uint8_t data[175];
    size_t n = 0;
    memcpy(data + n, salt, sizeof(salt)); n += sizeof(salt);
    memcpy(data + n, client_pub, 32); n += 32;
    memcpy(data + n, server_pub, 32); n += 32;
    wr32le(data + n, 1); n += 4;
    memcpy(data + n, exe_hash, 32); n += 32;
    memcpy(data + n, dll_hash, 32); n += 32;
    memcpy(data + n, grf_hash, 32); n += 32;
    /* n == 175 */
    rore_hmac_sha256(attest_key, 32, data, sizeof(data), proof);
    memset(data, 0, sizeof(data));
}

size_t rore_attestation_plaintext(char *out, size_t cap,
                                  const uint8_t proof[32], const char *hwid,
                                  const char *parts, const char *s_byte) {
    char hex[65];
    int n;
    rore_hex_encode(proof, 32, hex);
    n = snprintf(out, cap,
                 "%s|1|%s|1|p=%s|s=%s|id=1|up=1|conn=1|mc=1|relic=1|lockdeal=1",
                 hwid, hex, parts, s_byte);
    if (n < 0) return 0;
    return (size_t)n < cap ? (size_t)n : cap - 1;
}

/* ======================================================================= */
/* per-build values from rog_shield.dll (offline, no LoadLibrary)           */
/* ======================================================================= */
#define RORE_SLOT_MAGIC "RSDHASH1"
#define RORE_SLOT_SIZE 0x48

typedef struct {
    uint8_t name[8];
    uint32_t vsize;
    uint32_t va;
    uint32_t rawsize;
    uint32_t raw;
    uint32_t chars;
} rore_section;

typedef struct {
    const uint8_t *data;
    size_t len;
    uint32_t image_base;
    uint32_t image_size;
    uint16_t nsec;
    uint32_t reloc_rva;
    uint32_t reloc_size;
    rore_section sec[32];
} rore_pe;

static uint8_t *rore_read_file(const char *path, size_t *out_len) {
    FILE *f;
    long n;
    uint8_t *buf;
    f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    n = ftell(f);
    if (n <= 0 || fseek(f, 0, SEEK_SET) != 0) { fclose(f); return NULL; }
    buf = (uint8_t *)malloc((size_t)n);
    if (!buf) { fclose(f); return NULL; }
    if (fread(buf, 1, (size_t)n, f) != (size_t)n) {
        free(buf);
        fclose(f);
        return NULL;
    }
    fclose(f);
    *out_len = (size_t)n;
    return buf;
}

int rore_sha256_file(const char *path, uint8_t out[32]) {
    FILE *f;
    sha256_ctx c;
    uint8_t buf[65536];
    size_t n;
    f = fopen(path, "rb");
    if (!f) return 0;
    sha256_init(&c);
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) sha256_update(&c, buf, n);
    if (ferror(f)) { fclose(f); return 0; }
    fclose(f);
    sha256_final(&c, out);
    memset(buf, 0, sizeof(buf));
    return 1;
}

static int rore_pe_load(const uint8_t *d, size_t n, rore_pe *p) {
    uint32_t lfanew, opt, sec_off;
    uint16_t nsec, opt_size, magic;
    int i;
    memset(p, 0, sizeof(*p));
    if (n < 0x40 || d[0] != 'M' || d[1] != 'Z') return 0;
    lfanew = rd32le(d + 0x3C);
    if (lfanew + 24 > n || memcmp(d + lfanew, "PE\0\0", 4) != 0) return 0;
    nsec = (uint16_t)(d[lfanew + 6] | ((uint16_t)d[lfanew + 7] << 8));
    opt_size = (uint16_t)(d[lfanew + 20] | ((uint16_t)d[lfanew + 21] << 8));
    if (nsec == 0 || nsec > 32) return 0;
    opt = lfanew + 24;
    if ((size_t)opt + 0x90 > n) return 0;
    magic = (uint16_t)(d[opt] | ((uint16_t)d[opt + 1] << 8));
    if (magic != 0x10B) return 0; /* PE32 */
    p->data = d;
    p->len = n;
    p->nsec = nsec;
    p->image_base = rd32le(d + opt + 0x1C);
    p->image_size = rd32le(d + opt + 0x38);
    p->reloc_rva = rd32le(d + opt + 0x88);
    p->reloc_size = rd32le(d + opt + 0x8C);
    sec_off = opt + opt_size;
    if ((size_t)sec_off + (size_t)nsec * 40u > n) return 0;
    for (i = 0; i < nsec; i++) {
        const uint8_t *s = d + sec_off + (uint32_t)i * 40u;
        memcpy(p->sec[i].name, s, 8);
        p->sec[i].vsize = rd32le(s + 8);
        p->sec[i].va = rd32le(s + 12);
        p->sec[i].rawsize = rd32le(s + 16);
        p->sec[i].raw = rd32le(s + 20);
        p->sec[i].chars = rd32le(s + 36);
    }
    return 1;
}

static int rore_pe_ptr(const rore_pe *p, uint32_t rva, size_t n,
                       const uint8_t **out) {
    int i;
    for (i = 0; i < p->nsec; i++) {
        const rore_section *s = &p->sec[i];
        uint32_t span = s->vsize > s->rawsize ? s->vsize : s->rawsize;
        if (rva < s->va || rva >= s->va + span) continue;
        if (rva - s->va >= s->rawsize) return 0; /* not file-backed */
        if ((size_t)(rva - s->va) + n > s->rawsize) return 0;
        if ((size_t)s->raw + (rva - s->va) + n > p->len) return 0;
        *out = p->data + s->raw + (rva - s->va);
        return 1;
    }
    return 0;
}

static int rore_pe_read_va(const rore_pe *p, uint32_t va, uint8_t *out,
                           size_t n) {
    const uint8_t *ptr;
    if (va < p->image_base) return 0;
    if (!rore_pe_ptr(p, va - p->image_base, n, &ptr)) return 0;
    memcpy(out, ptr, n);
    return 1;
}

static int rore_find_mode(const rore_pe *p, int *mode) {
    size_t i;
    const uint8_t *d = p->data;
    for (i = 0; i + 10 <= p->len; i++) {
        uint32_t va = 0;
        if (d[i] == 0x8A && d[i + 1] == 0x1D && d[i + 6] == 0x84 &&
            d[i + 7] == 0xDB) {
            va = rd32le(d + i + 2);
        } else if (d[i] == 0x80 && d[i + 1] == 0x3D && d[i + 6] == 0x00 &&
                   d[i + 7] == 0x0F && d[i + 8] == 0x57 && d[i + 9] == 0xC0) {
            va = rd32le(d + i + 2);
        }
        if (va) {
            uint8_t m;
            if (rore_pe_read_va(p, va, &m, 1) && m <= 2) {
                *mode = (int)m;
                return 1;
            }
        }
    }
    return 0;
}

/* table_a / table_b / table_idx / sbox, located from the AttestKey loop */
static int rore_find_tables(const rore_pe *p, uint32_t *a_va, uint32_t *b_va,
                            uint32_t *idx_va, uint32_t *sbox_va) {
    size_t i, j;
    const uint8_t *d = p->data;
    for (i = 0; i + 56 <= p->len; i++) {
        uint32_t sbox = 0, b = 0, a = 0;
        if (!(d[i] == 0x0F && d[i + 1] == 0xB6 && d[i + 2] == 0x8A)) continue;
        if (!(d[i + 7] == 0x83 && d[i + 8] == 0xF9 && d[i + 9] == 0x60)) continue;
        for (j = i + 10; j + 6 <= i + 50 && j + 6 <= p->len; j++) {
            if (d[j] == 0x8A && d[j + 1] == 0x89) sbox = rd32le(d + j + 2);
            else if (d[j] == 0x32 && d[j + 1] == 0x8A) b = rd32le(d + j + 2);
            else if (d[j] == 0x8A && d[j + 1] == 0x82) a = rd32le(d + j + 2);
        }
        if (sbox && b && a) {
            *a_va = a;
            *b_va = b;
            *idx_va = rd32le(d + i + 3);
            *sbox_va = sbox;
            return 1;
        }
    }
    return 0;
}

/* executable section the mode-2 key term hashes (name compared in the DLL) */
static int rore_find_code_section(const rore_pe *p, int *si) {
    size_t i;
    const uint8_t *d = p->data;
    for (i = 0; i + 8 <= p->len; i++) {
        uint8_t name[8];
        int s;
        if (!(d[i] == 0x3B && d[i + 1] == 0x05 && d[i + 6] == 0x0F &&
              d[i + 7] == 0x85))
            continue;
        if (!rore_pe_read_va(p, rd32le(d + i + 2), name, 8)) continue;
        for (s = 0; s < p->nsec; s++) {
            if (memcmp(p->sec[s].name, name, 8) == 0 &&
                (p->sec[s].chars & 0x20000000u)) {
                *si = s;
                return 1;
            }
        }
    }
    return 0;
}

static int rore_code_bound_hash(const rore_pe *p, uint8_t out[32]) {
    int si, ok = 0;
    size_t size;
    uint8_t *buf = NULL;
    uint32_t start, end;
    const uint8_t *reloc = NULL;
    size_t off = 0;
    if (!rore_find_code_section(p, &si)) return 0;
    size = p->sec[si].vsize < p->sec[si].rawsize ? p->sec[si].vsize
                                                 : p->sec[si].rawsize;
    if (size == 0 || (size_t)p->sec[si].raw + size > p->len) return 0;
    buf = (uint8_t *)malloc(size);
    if (!buf) return 0;
    memcpy(buf, p->data + p->sec[si].raw, size);
    start = p->sec[si].va;
    end = start + (uint32_t)size;
    if (p->reloc_rva && p->reloc_size &&
        rore_pe_ptr(p, p->reloc_rva, p->reloc_size, &reloc)) {
        while (off + 8 <= p->reloc_size) {
            uint32_t page = rd32le(reloc + off);
            uint32_t bsize = rd32le(reloc + off + 4);
            uint32_t k;
            if (bsize < 8 || off + bsize > p->reloc_size) break;
            for (k = 8; k + 2 <= bsize; k += 2) {
                uint16_t e = (uint16_t)(reloc[off + k] |
                                        ((uint16_t)reloc[off + k + 1] << 8));
                uint32_t tgt, m;
                if ((e & 0xF000) != 0x3000) continue; /* HIGHLOW */
                tgt = page + (e & 0x0FFF);
                for (m = 0; m < 4; m++) {
                    if (tgt + m >= start && tgt + m < end)
                        buf[tgt + m - start] = 0;
                }
            }
            off += bsize;
        }
    }
    rore_sha256(buf, size, out);
    memset(buf, 0, size);
    free(buf);
    ok = 1;
    return ok;
}

int rore_attest_mode_from_dll(const char *path, int *mode) {
    uint8_t *data;
    size_t len;
    rore_pe pe;
    int ok;
    data = rore_read_file(path, &len);
    if (!data) return 0;
    ok = rore_pe_load(data, len, &pe) && rore_find_mode(&pe, mode);
    free(data);
    return ok;
}

int rore_attest_key_from_dll(const char *path, uint8_t out[32]) {
    uint8_t *data;
    size_t len, i;
    rore_pe pe;
    uint32_t a_va, b_va, idx_va, sbox_va;
    uint8_t a[32], b[32], idx[32], sbox[0x60], key1[32], bound[32];
    int mode, ok = 0;
    data = rore_read_file(path, &len);
    if (!data) return 0;
    if (!rore_pe_load(data, len, &pe) || !rore_find_mode(&pe, &mode) ||
        !rore_find_tables(&pe, &a_va, &b_va, &idx_va, &sbox_va))
        goto done;
    if (!rore_pe_read_va(&pe, a_va, a, 32) ||
        !rore_pe_read_va(&pe, b_va, b, 32) ||
        !rore_pe_read_va(&pe, idx_va, idx, 32) ||
        !rore_pe_read_va(&pe, sbox_va, sbox, 0x60))
        goto done;
    for (i = 0; i < 32; i++) {
        if (idx[i] >= 0x60) goto done;
        key1[i] = (uint8_t)(a[i] ^ b[i] ^ sbox[idx[i]]);
    }
    if (mode == 2) {
        if (!rore_code_bound_hash(&pe, bound)) goto done;
        for (i = 0; i < 32; i++) key1[i] ^= bound[i];
        memset(bound, 0, sizeof(bound));
    }
    memcpy(out, key1, 32);
    ok = 1;
done:
    memset(a, 0, sizeof(a));
    memset(b, 0, sizeof(b));
    memset(idx, 0, sizeof(idx));
    memset(sbox, 0, sizeof(sbox));
    memset(key1, 0, sizeof(key1));
    free(data);
    return ok;
}

int rore_self_hash_from_dll(const char *path, uint8_t out[32]) {
    uint8_t *data;
    size_t len, off, i;
    uint8_t expected[32], actual[32];
    int ok = 0;
    data = rore_read_file(path, &len);
    if (!data) return 0;
    for (off = 0; off + RORE_SLOT_SIZE <= len; off++) {
        if (memcmp(data + off, RORE_SLOT_MAGIC, 8) == 0) break;
    }
    if (off + RORE_SLOT_SIZE > len) goto done;
    for (i = 0; i < 32; i++)
        expected[i] = (uint8_t)(data[off + 0x28 + i] ^ data[off + 8 + i]);
    memset(data + off, 0, RORE_SLOT_SIZE);
    rore_sha256(data, len, actual);
    if (ct_equal(expected, actual, 32)) {
        memcpy(out, actual, 32);
        ok = 1;
    }
done:
    memset(expected, 0, sizeof(expected));
    memset(actual, 0, sizeof(actual));
    free(data);
    return ok;
}

int rore_pe_image_info(const char *path, uint32_t *image_base,
                       uint32_t *image_size) {
    uint8_t *data;
    size_t len;
    rore_pe pe;
    int ok;
    data = rore_read_file(path, &len);
    if (!data) return 0;
    ok = rore_pe_load(data, len, &pe);
    if (ok) {
        if (image_base) *image_base = pe.image_base;
        if (image_size) *image_size = pe.image_size;
    }
    free(data);
    return ok;
}

int rore_sha256_pe_range(const char *path, uint32_t rva, uint32_t size,
                         uint8_t out[32]) {
    uint8_t *data;
    size_t len;
    rore_pe pe;
    uint8_t *buf;
    int i, ok = 0;
    if (size == 0 || size > 0x100000 || rva > UINT32_MAX - size) return 0;
    data = rore_read_file(path, &len);
    if (!data) return 0;
    if (!rore_pe_load(data, len, &pe)) goto done;
    buf = (uint8_t *)calloc(1, size);
    if (!buf) goto done;
    for (i = 0; i < pe.nsec; i++) {
        const rore_section *s = &pe.sec[i];
        uint32_t s_start, s_end, want_start, want_end, n;
        if (rva >= s->va + s->vsize) continue;
        s_start = s->va;
        s_end = s->va + (s->vsize < s->rawsize ? s->vsize : s->rawsize);
        want_start = rva > s_start ? rva : s_start;
        want_end = (rva + size) < s_end ? (rva + size) : s_end;
        if (want_start >= want_end) continue;
        n = want_end - want_start;
        if ((size_t)s->raw + (want_start - s_start) + n > pe.len) continue;
        memcpy(buf + (want_start - rva), data + s->raw + (want_start - s_start),
               n);
    }
    rore_sha256(buf, size, out);
    memset(buf, 0, size);
    free(buf);
    ok = 1;
done:
    free(data);
    return ok;
}

/* ======================================================================= */
/* 0x0C5x challenge answers (plaintext inside the sealed record layer)      */
/* ======================================================================= */
#define RORE_HB_LABEL "RS-HB-1"
#define RORE_UP_LABEL "RS-UP-1"
#define RORE_MC_LABEL "RS-MC-1"

size_t rore_heartbeat_answer(const uint8_t attest_key[32],
                             const uint8_t client_pub[32],
                             const uint8_t server_pub[32],
                             const uint8_t challenge[16],
                             const uint8_t exe_hash[32],
                             const uint8_t dll_hash[32],
                             const uint8_t grf_hash[32], uint8_t out[52]) {
    uint8_t data[183];
    uint8_t mac[32];
    size_t n = 0;
    memcpy(data + n, RORE_HB_LABEL, 7); n += 7;
    memcpy(data + n, client_pub, 32); n += 32;
    memcpy(data + n, server_pub, 32); n += 32;
    memcpy(data + n, challenge, 16); n += 16;
    memcpy(data + n, exe_hash, 32); n += 32;
    memcpy(data + n, dll_hash, 32); n += 32;
    memcpy(data + n, grf_hash, 32); n += 32;
    rore_hmac_sha256(attest_key, 32, data, sizeof(data), mac);
    memcpy(out, "RSHB", 4);
    memcpy(out + 4, challenge, 16);
    memcpy(out + 20, mac, 32);
    memset(data, 0, sizeof(data));
    memset(mac, 0, sizeof(mac));
    return 52;
}

size_t rore_unitpos_answer(const uint8_t attest_key[32],
                           const uint8_t client_pub[32],
                           const uint8_t server_pub[32], uint32_t question_id,
                           uint32_t unit_id, const uint8_t nonce[16],
                           uint8_t status, uint32_t elapsed_ms,
                           uint32_t counter, uint8_t out[100]) {
    uint8_t data[7 + 32 + 32 + 68];
    uint8_t mac[32];
    memset(out, 0, 100);
    memcpy(out, "RSUP", 4);
    wr32le(out + 4, question_id);
    wr32le(out + 8, unit_id);
    memcpy(out + 12, nonce, 16);
    out[28] = status;
    wr32le(out + 32, elapsed_ms);
    wr32le(out + 64, counter);
    memcpy(data, RORE_UP_LABEL, 7);
    memcpy(data + 7, client_pub, 32);
    memcpy(data + 39, server_pub, 32);
    memcpy(data + 71, out, 68);
    rore_hmac_sha256(attest_key, 32, data, sizeof(data), mac);
    memcpy(out + 68, mac, 32);
    memset(data, 0, sizeof(data));
    memset(mac, 0, sizeof(mac));
    return 100;
}

size_t rore_memcheck_answer(const uint8_t attest_key[32],
                            const uint8_t client_pub[32],
                            const uint8_t server_pub[32], uint32_t seq,
                            uint8_t kind, uint8_t status, uint32_t rva,
                            uint32_t size, uint32_t module_base,
                            uint32_t image_size, const uint8_t nonce[16],
                            const uint8_t digest[32], uint32_t flags,
                            uint32_t elapsed_ms, uint8_t out[116]) {
    uint8_t data[7 + 32 + 32 + 84];
    uint8_t mac[32];
    memset(out, 0, 116);
    memcpy(out, "RSMC", 4);
    wr32le(out + 4, seq);
    out[8] = kind;
    out[9] = status;
    wr32le(out + 12, rva);
    wr32le(out + 16, size);
    wr32le(out + 20, module_base);
    wr32le(out + 24, image_size);
    memcpy(out + 28, nonce, 16);
    memcpy(out + 44, digest, 32);
    wr32le(out + 76, flags);
    wr32le(out + 80, elapsed_ms);
    memcpy(data, RORE_MC_LABEL, 7);
    memcpy(data + 7, client_pub, 32);
    memcpy(data + 39, server_pub, 32);
    memcpy(data + 71, out, 84);
    rore_hmac_sha256(attest_key, 32, data, sizeof(data), mac);
    memcpy(out + 84, mac, 32);
    memset(data, 0, sizeof(data));
    memset(mac, 0, sizeof(mac));
    return 116;
}

/* ======================================================================= */
/* hex                                                                      */
/* ======================================================================= */
static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
int rore_hex_decode(const char *hex, uint8_t *out, size_t cap) {
    size_t n = 0;
    while (hex[0] && hex[1] && n < cap) {
        int a = hexval((unsigned char)hex[0]);
        int b = hexval((unsigned char)hex[1]);
        if (a < 0 || b < 0) break;
        out[n++] = (uint8_t)((a << 4) | b);
        hex += 2;
    }
    return (int)n;
}
void rore_hex_encode(const uint8_t *in, size_t len, char *out) {
    static const char *d = "0123456789abcdef";
    size_t i;
    for (i = 0; i < len; i++) {
        out[2 * i] = d[in[i] >> 4];
        out[2 * i + 1] = d[in[i] & 15];
    }
    out[2 * len] = 0;
}
