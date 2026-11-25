/* ReCase native RoRe protocol CLI: known-answer self-test, offline build
 * inspection and socket client.
 *
 * Build (x64):
 *   cl /nologo /O2 /W3 native\rore_proto.c native\rore_proto_cli.c \
 *      /Fe:native\rore_proto.exe /link ws2_32.lib
 *
 * Run:
 *   native\rore_proto.exe --selftest
 *   native\rore_proto.exe --build <rog_shield.dll> [RoRe_Client.exe] [rog_shield.grf]
 *   native\rore_proto.exe --client 127.0.0.1 54321 [priv-hex] \
 *       [--dll <rog_shield.dll>] [--exe <RoRe_Client.exe>] [--grf <rog_shield.grf>]
 *
 * --build is fully offline (no LoadLibrary, no network) and derives the
 * per-build AttestKey (mode 1/2) plus the RSDHASH1 dll hash the proof needs.
 */
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#include "rore_proto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
typedef SOCKET rore_sock;
#define RORE_INVALID INVALID_SOCKET
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int rore_sock;
#define RORE_INVALID (-1)
#endif

/* --- constants from the RoRe case (patch build 9e480bbd) ---------------- */
static const char *DEFAULT_CLIENT_KEY_HEX =
    "8932edac188375553146a10690b0f5f40151341efd62647cafad74f1035fb008";
static const char *DEFAULT_ATTEST_KEY_HEX =
    "c9778dfc7f97321fb1e7c8e19817f332dc747c4d131d9c73e3ca88911a717317";
static const char *DEFAULT_EXE_HASH_HEX =
    "c867872634ca3401cefed53531d515d264b8df166e1d6d594e527c62d913d730";
static const char *DEFAULT_DLL_HASH_HEX =
    "498387f5689835f6572d3b65f95812cab4bb34085cc280dae51270e92d6e435c";
static const char *DEFAULT_GRF_HASH_HEX =
    "741f84fbd81a10508cf862afd2ead7aef593e8518d0264f29d7c0134531608a2";
static const char *DEFAULT_HWID = "cc8db00d01327571";
static const char *DEFAULT_PARTS =
    "05a64f3120,8842e7bf10,452a71392d,a08ef51801,30ea28c18b,afbebf24db98532d,0";
static const char *DEFAULT_S = "80";

/* --- helper: compare hex string with bytes ------------------------------- */
static int hex_is(const uint8_t *buf, size_t len, const char *hex) {
    char tmp[512];
    rore_hex_encode(buf, len, tmp);
    return strcmp(tmp, hex) == 0;
}

static int same_bytes(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t d = 0;
    size_t i;
    for (i = 0; i < n; i++) d |= (uint8_t)(a[i] ^ b[i]);
    return d == 0;
}

static void print_hex32(const char *label, const uint8_t b[32]) {
    char h[65];
    rore_hex_encode(b, 32, h);
    printf("%s %s\n", label, h);
}

static int kat(const char *name, int ok) {
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    return ok ? 1 : 0;
}

/* --- known-answer self-test --------------------------------------------- */
static int selftest(void) {
    static const char *CLIENT_PRIV_HEX =
        "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f";
    static const char *SERVER_PRIV_HEX =
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f";
    uint8_t client_priv[32], server_priv[32], client_key[32];
    uint8_t client_pub[32], server_pub[32];
    uint8_t out[512];
    rore_keys keys;
    int pass = 1;
    int n;

    /* primitives */
    rore_sha256((const uint8_t *)"abc", 3, out);
    pass &= kat("sha256(abc)", hex_is(out, 32,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    rore_hmac_sha256((const uint8_t *)"key", 3,
                     (const uint8_t *)"The quick brown fox jumps over the lazy dog",
                     43, out);
    pass &= kat("hmac-sha256(key, fox)", hex_is(out, 32,
        "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"));

    /* RFC 8439 ChaCha20 block vector: counter=1, nonce 00000009 0000004a 00000000 */
    {
        uint8_t key[32], nonce[12], zeros[64], ks[64];
        int i;
        for (i = 0; i < 32; i++) key[i] = (uint8_t)i;
        memset(nonce, 0, sizeof(nonce));
        nonce[3] = 9; nonce[7] = 0x4a;
        memset(zeros, 0, sizeof(zeros));
        rore_chacha20_xor(key, 1, nonce, zeros, ks, 64);
        pass &= kat("rfc8439 chacha20 block", hex_is(ks, 16,
            "10f1e7e4d13b5915500fdd1fa32071c4"));
    }

    /* RFC 8439 Poly1305 vector */
    {
        uint8_t pkey[32], ptag[16];
        rore_hex_decode("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b", pkey, 32);
        rore_poly1305(pkey,
            (const uint8_t *)"Cryptographic Forum Research Group", 34, ptag);
        pass &= kat("rfc8439 poly1305", hex_is(ptag, 16,
            "a8061dc1305136c6c22b8baf0c0127a9"));
    }

    /* RFC 8439 AEAD vector */
    {
        uint8_t akey[32], anonce[12], aad[12], pt[114], ct[130];
        rore_hex_decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f", akey, 32);
        rore_hex_decode("070000004041424344454647", anonce, 12);
        rore_hex_decode("50515253c0c1c2c3c4c5c6c7", aad, 12);
        memcpy(pt, "Ladies and Gentlemen of the class of '99: If I could offer you "
                   "only one tip for the future, sunscreen would be it.", 114);
        rore_aead_seal(akey, anonce, aad, 12, pt, 114, ct);
        pass &= kat("rfc8439 aead tag", hex_is(ct + 114, 16,
            "1ae10b594f09e26a7e902ecbd0600691"));
        pass &= kat("rfc8439 aead ct[0:16]", hex_is(ct, 16,
            "d31a8d34648e60db7b86afbc53ef7ec2"));
    }

    /* parsed constants */
    rore_hex_decode(CLIENT_PRIV_HEX, client_priv, 32);
    rore_hex_decode(SERVER_PRIV_HEX, server_priv, 32);
    rore_hex_decode(DEFAULT_CLIENT_KEY_HEX, client_key, 32);

    rore_pub(client_priv, client_pub);
    pass &= kat("x25519 client_pub", hex_is(client_pub, 32,
        "79a631eede1bf9c98f12032cdeadd0e7a079398fc786b88cc846ec89af85a51a"));
    rore_pub(server_priv, server_pub);
    pass &= kat("x25519 server_pub", hex_is(server_pub, 32,
        "493e82fc74464a59268817623d2053c5eb8e2cc4a988b4fee179ec6b010d531d"));

    rore_derive_keys(client_priv, client_key, server_pub, &keys);
    pass &= kat("shared1", hex_is(keys.shared1, 32,
        "b6bcd9d145f9d344cd283217c8bee66ba42eb355917075223bd77eded7fdec3e"));
    pass &= kat("shared2", hex_is(keys.shared2, 32,
        "dcd77236231add34de0561c47859a65d304f2a8550e8df98df053cf5dfabea0b"));
    pass &= kat("noise", hex_is(keys.noise, 32,
        "be0a0ae652bda37041fb32737849a6155bfa57b0210572dee879f2c8a10b535a"));
    pass &= kat("c2s", hex_is(keys.c2s, 32,
        "e113f4ac8c026a8dfb20c6847b0b0c4bfcf805ee8072f3aaa064d4de63cca703"));
    pass &= kat("s2c", hex_is(keys.s2c, 32,
        "0203587a5bef4691ef69aa5e85d8d0d2184383f50d341cbc9e6a11483691c7d5"));

    rore_server_hello_tag(keys.s2c, out);
    pass &= kat("server_hello_tag", hex_is(out, 16,
        "9d79d30fb07ffa690c9cf9afc50ee94a"));

    n = (int)rore_seal_frame(keys.c2s, 0, RORE_DIR_C2S,
                             (const uint8_t *)"RECASE-HANDSHAKE-RECORD-VECTOR",
                             strlen("RECASE-HANDSHAKE-RECORD-VECTOR"), out);
    (void)n;
    pass &= kat("frame_c2s_0", hex_is(out, n,
        "0000002e861b2f6d6f11ebe8e0df54236172a816aa1c57c5856510a6d1323034"
        "9f64eab599ef8332744449714a0cfaa86275"));

    {
        const char *fhex =
            "00000025c412a58a760507e43c2d0c75cb49f6c35b228146bf7de8f4f2a599d786"
            "04d28f48776320ff";
        uint8_t frame[64];
        size_t flen = 0, plen = 0;
        int got = rore_hex_decode(fhex, frame, sizeof(frame));
        int ok = rore_open_frame(keys.s2c, 1, RORE_DIR_S2C, frame, (size_t)got,
                                 out, &plen);
        pass &= kat("open_frame s2c_1", ok && plen == strlen("RECASE-SERVER-CONTROL") &&
                    memcmp(out, "RECASE-SERVER-CONTROL", plen) == 0);
        (void)flen;
    }

    /* attestation vector (different client/server pubs than handshake) */
    {
        uint8_t attest_key[32], apub[32], spub2[32], proof[32];
        uint8_t aexe[32], adll[32], agrf[32];
        rore_hex_decode(DEFAULT_ATTEST_KEY_HEX, attest_key, 32);
        rore_hex_decode("fe0068451759a00c7f4f8b71747d704831dea73fb33987528a75c8af3a41a217", apub, 32);
        rore_hex_decode("42373282b433ad6dbbd4cd2b2c0bdb3ea38efb80c252b33170af38d96a840824", spub2, 32);
        rore_hex_decode(DEFAULT_EXE_HASH_HEX, aexe, 32);
        rore_hex_decode(DEFAULT_DLL_HASH_HEX, adll, 32);
        rore_hex_decode(DEFAULT_GRF_HASH_HEX, agrf, 32);
        rore_attest_proof(attest_key, apub, spub2, aexe, adll, agrf, proof);
        pass &= kat("attest_proof", hex_is(proof, 32,
            "de6db381324a451f6b5ad2bf45eee1dabdb7578c4ecff721fc8ea4462f1c2133"));
    }

    printf("SELFTEST_PASS=%s\n", pass ? "True" : "False");
    return pass ? 0 : 1;
}

/* --- socket client ------------------------------------------------------ */
#ifdef _WIN32
static int recv_exact(rore_sock s, uint8_t *buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        int r = recv(s, (char *)buf + got, (int)(n - got), 0);
        if (r <= 0) return 0;
        got += (size_t)r;
    }
    return 1;
}
static int send_all(rore_sock s, const uint8_t *buf, size_t n) {
    size_t sent = 0;
    while (sent < n) {
        int r = send(s, (const char *)buf + sent, (int)(n - sent), 0);
        if (r <= 0) return 0;
        sent += (size_t)r;
    }
    return 1;
}
#endif

static int client_mode(const char *host, int port, const char *priv_hex,
                       const char *dll_path, const char *exe_path,
                       const char *grf_path) {
#ifdef _WIN32
    WSADATA wsa;
    rore_sock s = RORE_INVALID;
    struct sockaddr_in sa;
    uint8_t priv[32], pub[32], client_key[32], attest_key[32];
    uint8_t exe[32], dll[32], grf[32], reply[48], tag[16];
    uint8_t frame[4096], plain[4096], proof[32];
    char text[1024];
    size_t plen = 0;
    rore_keys keys;
    int mode = 0;

    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        printf("WSAStartup failed\n");
        return 2;
    }
    if (priv_hex && *priv_hex) {
        if (rore_hex_decode(priv_hex, priv, 32) != 32) {
            printf("bad private key\n");
            return 2;
        }
    } else {
        int i;
        for (i = 0; i < 32; i++) priv[i] = (uint8_t)(0x40 + i);
    }
    rore_hex_decode(DEFAULT_CLIENT_KEY_HEX, client_key, 32);
    if (dll_path && *dll_path) {
        /* Every value that changed in patch 42 comes from the installed DLL. */
        if (!rore_attest_mode_from_dll(dll_path, &mode) ||
            !rore_attest_key_from_dll(dll_path, attest_key) ||
            !rore_self_hash_from_dll(dll_path, dll)) {
            printf("build values from %s failed (unknown shield layout)\n",
                   dll_path);
            return 2;
        }
        printf("build mode=%d\n", mode);
        print_hex32("attest_key", attest_key);
        print_hex32("dll_hash", dll);
    } else {
        rore_hex_decode(DEFAULT_ATTEST_KEY_HEX, attest_key, 32);
        rore_hex_decode(DEFAULT_DLL_HASH_HEX, dll, 32);
        printf("build mode=1 (legacy default values; use --dll for this build)\n");
    }
    if (exe_path && *exe_path) {
        if (!rore_sha256_file(exe_path, exe)) {
            printf("cannot hash exe %s\n", exe_path);
            return 2;
        }
    } else {
        rore_hex_decode(DEFAULT_EXE_HASH_HEX, exe, 32);
    }
    if (grf_path && *grf_path) {
        if (!rore_sha256_file(grf_path, grf)) {
            printf("cannot hash grf %s\n", grf_path);
            return 2;
        }
    } else {
        rore_hex_decode(DEFAULT_GRF_HASH_HEX, grf, 32);
    }
    print_hex32("exe_hash", exe);
    print_hex32("grf_hash", grf);

    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == RORE_INVALID) {
        printf("socket failed\n");
        return 2;
    }
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((unsigned short)port);
    if (inet_pton(AF_INET, host, &sa.sin_addr) != 1) {
        printf("bad host\n");
        return 2;
    }
    if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        printf("connect failed\n");
        return 2;
    }

    rore_pub(priv, pub);
    if (!send_all(s, pub, 32)) return 2;
    if (!recv_exact(s, reply, 48)) return 2;
    rore_derive_keys(priv, client_key, reply, &keys);
    rore_server_hello_tag(keys.s2c, tag);
    if (!same_bytes(tag, reply + 32, 16)) {
        printf("server tag mismatch\n");
        return 3;
    }
    rore_hex_encode(pub, 32, text);
    printf("handshake_ok client_pub=%s ", text);
    rore_hex_encode(reply, 32, text);
    printf("server_pub=%s\n", text);

    rore_attest_proof(attest_key, pub, reply, exe, dll, grf, proof);
    rore_attestation_plaintext(text, sizeof(text), proof, DEFAULT_HWID,
                               DEFAULT_PARTS, DEFAULT_S);
    {
        size_t n = rore_seal_frame(keys.c2s, 0, RORE_DIR_C2S,
                                   (const uint8_t *)text, strlen(text), frame);
        if (!send_all(s, frame, n)) return 2;
    }
    printf("attestation_sent len=%d\n", (int)strlen(text));

    {
        uint32_t total;
        uint8_t hdr[4];
        if (!recv_exact(s, hdr, 4)) return 2;
        total = ((uint32_t)hdr[0] << 24) | ((uint32_t)hdr[1] << 16) |
                ((uint32_t)hdr[2] << 8) | hdr[3];
        if (total + 4 > sizeof(frame)) return 2;
        memcpy(frame, hdr, 4);
        if (!recv_exact(s, frame + 4, total)) return 2;
        if (!rore_open_frame(keys.s2c, 1, RORE_DIR_S2C, frame, total + 4,
                             plain, &plen)) {
            printf("server frame decrypt failed\n");
            return 3;
        }
        printf("server_frame len=%d text=", (int)plen);
        fwrite(plain, 1, plen, stdout);
        printf("\n");
    }

    {
        const char *note = "RECASE-NATIVE-CLIENT-OK";
        size_t n = rore_seal_frame(keys.c2s, 1, RORE_DIR_C2S,
                                   (const uint8_t *)note, strlen(note), frame);
        if (!send_all(s, frame, n)) return 2;
        printf("client_reply sent=%s\n", note);
    }

    closesocket(s);
    WSACleanup();
    return 0;
#else
    (void)host; (void)port; (void)priv_hex;
    (void)dll_path; (void)exe_path; (void)grf_path;
    printf("socket client requires winsock build\n");
    return 2;
#endif
}

/* --- offline build check ------------------------------------------------- */
static int dump_build(const char *dll_path, const char *exe_path,
                      const char *grf_path) {
    uint8_t attest[32], self[32], h[32];
    int mode = 0;
    if (!dll_path || !*dll_path) {
        printf("usage: --build <rog_shield.dll> [RoRe_Client.exe] [rog_shield.grf]\n");
        return 2;
    }
    if (!rore_attest_mode_from_dll(dll_path, &mode)) {
        printf("mode byte not found in %s\n", dll_path);
        return 2;
    }
    if (!rore_attest_key_from_dll(dll_path, attest)) {
        printf("AttestKey tables not found in %s\n", dll_path);
        return 2;
    }
    if (!rore_self_hash_from_dll(dll_path, self)) {
        printf("RSDHASH1 slot is stale or missing in %s\n", dll_path);
        return 2;
    }
    printf("dll        %s\n", dll_path);
    printf("mode       %d\n", mode);
    print_hex32("attest_key", attest);
    print_hex32("dll_hash", self);
    if (exe_path && *exe_path) {
        if (!rore_sha256_file(exe_path, h)) {
            printf("cannot hash exe %s\n", exe_path);
            return 2;
        }
        print_hex32("exe_hash", h);
    }
    if (grf_path && *grf_path) {
        if (!rore_sha256_file(grf_path, h)) {
            printf("cannot hash grf %s\n", grf_path);
            return 2;
        }
        print_hex32("grf_hash", h);
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--selftest") == 0) {
        return selftest();
    }
    if (argc >= 3 && strcmp(argv[1], "--build") == 0) {
        return dump_build(argv[2], argc > 3 ? argv[3] : NULL,
                          argc > 4 ? argv[4] : NULL);
    }
    if (argc >= 4 && strcmp(argv[1], "--client") == 0) {
        const char *priv = NULL, *dll = NULL, *exe = NULL, *grf = NULL;
        int i = 4;
        if (i < argc && strncmp(argv[i], "--", 2) != 0) priv = argv[i++];
        for (; i < argc; i++) {
            if (strcmp(argv[i], "--dll") == 0 && i + 1 < argc) dll = argv[++i];
            else if (strcmp(argv[i], "--exe") == 0 && i + 1 < argc) exe = argv[++i];
            else if (strcmp(argv[i], "--grf") == 0 && i + 1 < argc) grf = argv[++i];
        }
        return client_mode(argv[2], atoi(argv[3]), priv, dll, exe, grf);
    }
    printf("usage: %s --selftest\n", argv[0]);
    printf("       %s --build <rog_shield.dll> [RoRe_Client.exe] [rog_shield.grf]\n", argv[0]);
    printf("       %s --client <host> <port> [client-priv-hex] [--dll <dll>] [--exe <exe>] [--grf <grf>]\n", argv[0]);
    return 2;
}
