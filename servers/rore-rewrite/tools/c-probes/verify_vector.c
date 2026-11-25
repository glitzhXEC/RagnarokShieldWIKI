// ReCase // Offline handshake + record-layer conformance harness.
//
// Feeds a synthetic server hello (built by handshake_vector.py with the same
// KDF) into the shield's verify(), then seals/seals a known plaintext and
// unseals a server frame. No TCP, no login, no game client.
//
// Build (32-bit):
//   cl /nologo /O2 /Fe:verify_vector.exe verify_vector.c
// Run:
//   verify_vector.exe <rog_shield.dll> <client_priv_hex> <client_key_hex> \
//                     <server_pub_hex> <server_tag_hex> <server_frame_hex>

#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

typedef int(__fastcall *verify_fn)(void *sock, void *reply48);
typedef int(__fastcall *seal_fn)(void *sock, void *plain, int len,
                                 void *out, int cap, int *outlen);
typedef int(__fastcall *unseal_fn)(void *session);

static const uint32_t OFF_CRITSECT = 0x0a64384;
static const uint32_t OFF_SLOTS = 0x0a643a0;
static const uint32_t SLOT_STRIDE = 0x80f8;

static int fromhex(const char *s, unsigned char *out, int max) {
    int n = 0;
    while (s[0] && s[1] && n < max) {
        unsigned v;
        if (sscanf(s, "%2x", &v) != 1) break;
        out[n++] = (unsigned char)v;
        s += 2;
    }
    return n;
}

static void dump(const char *tag, const unsigned char *p, int n) {
    printf("%s=", tag);
    for (int i = 0; i < n; i++) printf("%02x", p[i]);
    printf("\n");
}

int main(int argc, char **argv) {
    if (argc < 7) {
        printf("usage: %s <dll> <client_priv> <client_key> <server_pub> <server_tag> <server_frame>\n", argv[0]);
        return 2;
    }
    HMODULE mod = LoadLibraryA(argv[1]);
    if (!mod) { printf("LoadLibrary failed: %lu\n", GetLastError()); return 3; }
    unsigned char *base = (unsigned char *)mod;
    printf("base=%p\n", base);

    unsigned char client_priv[32], client_key[32], reply[48], frame[8192];
    if (fromhex(argv[2], client_priv, 32) != 32) { printf("bad client_priv\n"); return 4; }
    if (fromhex(argv[3], client_key, 32) != 32) { printf("bad client_key\n"); return 4; }
    if (fromhex(argv[4], reply, 32) != 32) { printf("bad server_pub\n"); return 4; }
    if (fromhex(argv[5], reply + 32, 16) != 16) { printf("bad server_tag\n"); return 4; }
    int framelen = fromhex(argv[6], frame, sizeof(frame));

    InitializeCriticalSection((CRITICAL_SECTION *)(base + OFF_CRITSECT));
    unsigned char *slot = base + OFF_SLOTS;
    memset(slot, 0, SLOT_STRIDE);
    void *fake_sock = (void *)(uintptr_t)0x1234;
    *(uint32_t *)(slot + 0x00) = (uint32_t)(uintptr_t)fake_sock;
    *(uint32_t *)(slot + 0x04) = 1;
    memcpy(slot + 0x08, client_priv, 32);
    memcpy(slot + 0x28, client_key, 32);

    verify_fn verify = (verify_fn)(base + 0x00028fb0);
    int vr = 0;
    __try { vr = verify(fake_sock, reply); }
    __except (EXCEPTION_EXECUTE_HANDLER) { printf("verify SEH=%08lx\n", GetExceptionCode()); return 5; }
    printf("verify_ret=%d state=%u\n", vr, *(uint32_t *)(slot + 4));
    dump("c2s", slot + 0x88, 32);
    dump("s2c", slot + 0xa8, 32);
    if (!vr) return 6;

    const char *plain = "RECASE-HANDSHAKE-RECORD-VECTOR";
    unsigned char wire[8192];
    int wlen = 0;
    seal_fn seal = (seal_fn)(base + 0x000293a0);
    int sr = 0;
    __try { sr = seal(fake_sock, (void *)plain, (int)strlen(plain), wire, (int)sizeof(wire), &wlen); }
    __except (EXCEPTION_EXECUTE_HANDLER) { printf("seal SEH=%08lx\n", GetExceptionCode()); return 7; }
    printf("seal_ret=%d plain=%s\n", sr, plain);
    dump("wire", wire, wlen);

    if (framelen > 0) {
        memcpy(slot + 0xd8, frame, framelen);
        *(uint32_t *)(slot + 0x40d8) = (uint32_t)framelen;
        *(uint32_t *)(slot + 0x80dc) = 0;
        *(uint32_t *)(slot + 0x80e0) = 0;
        unseal_fn unseal = (unseal_fn)(base + 0x000295b0);
        int ur = 0;
        __try { ur = unseal(slot); }
        __except (EXCEPTION_EXECUTE_HANDLER) { printf("unseal SEH=%08lx\n", GetExceptionCode()); return 8; }
        printf("unseal_ret=%d rx_counter=%llu plainlen=%u\n", ur,
               (unsigned long long)(*(uint64_t *)(slot + 0xd0)),
               *(uint32_t *)(slot + 0x80e0));
        dump("rx_buf_dc", slot + 0xdc, 32);
        dump("rx_ring_80dc", slot + 0x80dc, 32);
        dump("rx_ring_40dc", slot + 0x40dc, 32);
        dump("rx_plain", slot + 0x80dc, *(uint32_t *)(slot + 0x80e0) > 64 ? 64 : *(uint32_t *)(slot + 0x80e0));
    }
    return 0;
}
