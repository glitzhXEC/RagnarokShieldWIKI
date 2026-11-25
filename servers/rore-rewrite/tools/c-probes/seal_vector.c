// ReCase // RoRe record-layer probe: synthesize one session slot and call the
// shield's seal()/unseal() without any handshake or network connection.
//
// This is the decisive test for "are handshake and record layer independent?".
// It writes a fake slot at the shield's global slot array, sets state=2 and a
// known key, then seals a known plaintext. No TCP, no login, no client.
//
// Build (32-bit):
//   cl /nologo /O2 /Fe:seal_vector.exe seal_vector.c
// Run:
//   seal_vector.exe <path-to-rog_shield.dll> [counter] [plaintext]
//
// Patch DLL used by the case: 9e480bbd... (1,169,408 B). Offsets are per build.

#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

typedef int(__fastcall *seal_fn)(void *sock, void *plain, int len,
                                 void *out, int cap, int *outlen);
typedef int(__fastcall *unseal_fn)(void *session);

static const uint32_t OFF_CRITSECT = 0x0a64384;
static const uint32_t OFF_SLOTS = 0x0a643a0;
static const uint32_t SLOT_STRIDE = 0x80f8;

static void hexdump(const char *tag, const unsigned char *p, int n) {
    printf("%s (%d): ", tag, n);
    for (int i = 0; i < n; i++) printf("%02x", p[i]);
    printf("\n");
}

int main(int argc, char **argv) {
    if (argc < 2) {
        printf("usage: %s <rog_shield.dll> [counter] [plaintext]\n", argv[0]);
        return 2;
    }
    const char *dll = argv[1];
    unsigned long long counter = argc > 2 ? _strtoui64(argv[2], NULL, 0) : 0;
    const char *text = argc > 3 ? argv[3] : "RECASE-RECORD-LAYER-PROBE";

    HMODULE mod = LoadLibraryA(dll);
    if (!mod) {
        printf("LoadLibrary failed: %lu\n", GetLastError());
        return 3;
    }
    unsigned char *base = (unsigned char *)mod;
    printf("base=%p image=%s\n", base, dll);

    CRITICAL_SECTION *cs = (CRITICAL_SECTION *)(base + OFF_CRITSECT);
    InitializeCriticalSection(cs);

    // 32-byte c2s key and s2c key, deliberately readable test values.
    unsigned char c2s[32], s2c[32];
    for (int i = 0; i < 32; i++) {
        c2s[i] = (unsigned char)(0x10 + i);
        s2c[i] = (unsigned char)(0xa0 + i);
    }

    unsigned char *slot = base + OFF_SLOTS;
    void *fake_sock = (void *)(uintptr_t)0x1234;
    memset(slot, 0, SLOT_STRIDE);
    *(uint32_t *)(slot + 0x00) = (uint32_t)(uintptr_t)fake_sock;
    *(uint32_t *)(slot + 0x04) = 2; // state = keys ready
    memcpy(slot + 0x88, c2s, 32);
    memcpy(slot + 0xa8, s2c, 32);
    *(uint32_t *)(slot + 0xc8) = (uint32_t)counter;
    *(uint32_t *)(slot + 0xcc) = (uint32_t)(counter >> 32);
    *(uint32_t *)(slot + 0xd0) = 1; // observed verify() initial value
    *(uint32_t *)(slot + 0xd4) = 0;
    *(uint32_t *)(slot + 0x40d8) = 0;

    unsigned char out[0x4000];
    int outlen = 0;
    int len = (int)strlen(text);
    seal_fn seal = (seal_fn)(base + 0x000293a0);
    int r = 0;
    __try {
        r = seal(fake_sock, (void *)text, len, out, (int)sizeof(out), &outlen);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        printf("seal SEH=%08lx\n", GetExceptionCode());
        return 4;
    }
    printf("seal ret=%d inlen=%d outlen=%d counter_after=%llu\n", r, len,
           outlen, (unsigned long long)(*(uint64_t *)(slot + 0xc8)));
    hexdump("plain", (const unsigned char *)text, len);
    hexdump("wire", out, outlen);
    hexdump("c2s", c2s, 32);

    if (outlen > 0 && outlen <= (int)sizeof(out)) {
        // Round-trip is covered by verify_vector/handshake_vector (direction 1,
        // receive counter 1). A seal() frame is direction 0, so unseal() would
        // correctly reject it; do not confuse the evidence with that.
        printf("roundtrip=see verify_vector/handshake_vector (direction 1, counter 1)\n");
    }
    return 0;
}
